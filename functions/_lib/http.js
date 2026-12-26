// HTTP helpers, Basic Auth, WebDAV path normalization, ETag/Range, and XML responses.

const dec = new TextDecoder("utf-8", { fatal: true });

export class HttpError extends Error {
  constructor(status, message, headers = {}) {
    super(message);
    this.name = "HttpError";
    this.status = status;
    this.headers = headers;
  }
}

export function response(body, status = 200, headers = {}) {
  return new Response(body, { status, headers: { "Cache-Control": "no-store", ...headers } });
}

export function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...headers,
    },
  });
}

export function unauthorizedResponse() {
  return response("Unauthorized", 401, {
    "WWW-Authenticate": 'Basic realm="edav", charset="UTF-8"',
    "Cache-Control": "no-store",
  });
}

export function parseBasicAuth(request) {
  const header = request.headers.get("Authorization") || "";
  if (!/^Basic +/i.test(header)) return null;
  try {
    const binary = atob(header.slice(6).trim());
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    const decoded = dec.decode(bytes);
    const sep = decoded.indexOf(":");
    if (sep <= 0) return null;
    return { username: decoded.slice(0, sep), password: decoded.slice(sep + 1) };
  } catch {
    return null;
  }
}

/**
 * Normalizes a `/dav` or `/dav/...` pathname into a canonical vault path (`/` or `/a/b`).
 * Returns `null` if outside `/dav`, containing invalid percent-encoding, null bytes, or `..`.
 */
export function normalizeDavPath(pathname) {
  if (pathname !== "/dav" && !pathname.startsWith("/dav/")) return null;
  const rawSuffix = pathname.slice(4) || "/";
  let decoded;
  try {
    decoded = decodeURIComponent(rawSuffix);
  } catch {
    return null;
  }
  return normalizeVaultPath(decoded.startsWith("/") ? decoded : `/${decoded}`);
}

/**
 * Normalizes a vault path string (must start with `/`, no `..` or null bytes).
 */
export function normalizeVaultPath(rawPath) {
  if (typeof rawPath !== "string" || !rawPath.startsWith("/") || /[\x00-\x1f\x7f\ufffe\uffff\ud800-\udfff]/u.test(rawPath)) {
    return null;
  }
  const segments = [];
  for (const part of rawPath.split("/")) {
    if (part === "" || part === ".") continue;
    if (part === "..") return null;
    segments.push(part);
  }
  return "/" + segments.join("/");
}

export function parseDestinationPath(destHeader, requestUrl) {
  if (!destHeader || !/^(?:https?:\/\/|\/)/i.test(destHeader) ||
      /[\\?#]/.test(destHeader) || /\/(?:\.|%2e){2}(?:\/|$)/i.test(destHeader)) return null;
  let destUrl;
  try {
    destUrl = new URL(destHeader, requestUrl.origin);
  } catch {
    return null;
  }
  if (destUrl.username || destUrl.password || destUrl.origin !== requestUrl.origin) return null;
  return normalizeDavPath(destUrl.pathname);
}

export function parentOf(path) {
  if (path === "/") return "/";
  const idx = path.lastIndexOf("/");
  return idx <= 0 ? "/" : path.slice(0, idx);
}

export function nameOf(path) {
  if (path === "/") return "";
  return path.slice(path.lastIndexOf("/") + 1);
}

export function xmlEscape(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

export function encodeHref(path, isDir) {
  if (path === "/") return "/dav/";
  const encoded = path.split("/").map(encodeURIComponent).join("/");
  return `/dav${encoded}${isDir ? "/" : ""}`;
}

export function etagMatches(headerValue, blobId, { weak = false } = {}) {
  if (!headerValue) return false;
  const trimmed = headerValue.trim();
  if (trimmed === "*") return true;
  if (!blobId) return false;
  const target = `"${blobId}"`;
  for (const part of trimmed.split(",")) {
    const token = part.trim();
    if (token === target) return true;
    if (weak && token === `W/${target}`) return true;
  }
  return false;
}

/**
 * Parses a single HTTP `Range: bytes=...` header per RFC 9110 §14.1.2.
 * Returns `null` when no single bytes range is requested, `{ unsatisfiable: true }` for 416,
 * or `{ start, end }` for 206.
 */
export function parseByteRange(rangeHeader, totalLength) {
  if (!rangeHeader) return null;
  const match = rangeHeader.trim().match(/^bytes=(\d*)-(\d*)$/i);
  if (!match) return null;
  const [, startStr, endStr] = match;
  if (!startStr && !endStr) return { unsatisfiable: true };
  if (totalLength === 0) return { unsatisfiable: true };

  if (!startStr) {
    const suffix = Number(endStr);
    if (suffix <= 0) return { unsatisfiable: true };
    return { start: Math.max(0, totalLength - suffix), end: totalLength - 1 };
  }

  const start = Number(startStr);
  if (!Number.isSafeInteger(start) || start >= totalLength) return { unsatisfiable: true };

  const end = endStr ? Math.min(Number(endStr), totalLength - 1) : totalLength - 1;
  if (!Number.isSafeInteger(end) || start > end) return { unsatisfiable: true };

  return { start, end };
}

// Reuse bytes on transaction retries without cloning an unbounded request stream.
const bodies = new WeakMap();

export async function readBody(request, limit = 65536) {
  if (bodies.has(request)) return bodies.get(request);
  const length = request.headers.get("Content-Length");
  if (length !== null && !/^\d+$/.test(length)) throw new HttpError(400, "Invalid Content-Length");
  if (Number(length) > limit) throw new HttpError(413, "Request body too large");
  const reader = request.body?.getReader();
  let data = new Uint8Array(Number(length));
  let size = 0;
  if (reader) {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const nextSize = size + value.byteLength;
      if (nextSize > limit || (length !== null && nextSize > data.length)) {
        void reader.cancel().catch(() => {});
        throw new HttpError(nextSize > limit ? 413 : 400, "Request body exceeds limit or declared length");
      }
      if (nextSize > data.length) {
        const next = new Uint8Array(Math.min(limit, Math.max(8192, nextSize, data.length * 2)));
        next.set(data);
        data = next;
      }
      data.set(value, size);
      size = nextSize;
    }
  }
  if (length !== null && size !== data.length) throw new HttpError(400, "Incomplete request body");
  const content = data.subarray(0, size);
  bodies.set(request, content);
  return content;
}

export async function readTextBody(request) {
  const content = await readBody(request);
  try {
    return dec.decode(content);
  } catch {
    throw new HttpError(400, "Invalid UTF-8");
  }
}

export async function readJsonBody(request, optional = false) {
  const text = await readTextBody(request);
  if (optional && !text.trim()) return {};
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    throw new HttpError(400, "Invalid JSON body");
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new HttpError(400, "JSON object body required");
  }
  return body;
}

export function checkPreconditions(request, entry) {
  const match = request.headers.get("If-Match");
  const none = request.headers.get("If-None-Match");
  if (match !== null && (!entry || !etagMatches(match, entry.blob_id))) {
    throw new HttpError(412, "Precondition failed");
  }
  if (entry && none !== null && etagMatches(none, entry.blob_id, { weak: true })) {
    if (["GET", "HEAD"].includes(request.method)) return false;
    throw new HttpError(412, "Precondition failed");
  }
  return true;
}
