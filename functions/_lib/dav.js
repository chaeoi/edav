import { getLimits } from "./config.js";
import {
  buildAppendVersionStmt, buildSoftDeleteStmt, buildUpsertEntryStmt, checkQuota, collectSubtree,
  commit, getEntry, getLatestVersionHash, getUsage, listDirectChildren, loadFileContent, storeFileBlobs,
} from "./db.js";
import {
  checkPreconditions, HttpError, encodeHref, nameOf, normalizeDavPath, parentOf, parseByteRange,
  parseDestinationPath, readBody, response, xmlEscape,
} from "./http.js";
import { handleLock, loadLocks } from "./locks.js";
import { findProperties, loadProperties, patchProperties, propertyStatement, XML_HEADERS } from "./properties.js";

const METHODS = ["OPTIONS", "PROPFIND", "GET", "HEAD", "PUT", "DELETE", "MKCOL", "MOVE", "COPY", "LOCK", "UNLOCK", "PROPPATCH"];
const DAV_ALLOW = METHODS.join(", ");

export async function handleDavRequest(request, env, url, { db, username, vault }) {
  const path = normalizeDavPath(url.pathname);
  if (!path) throw new HttpError(400, "Bad path");
  const method = request.method.toUpperCase();
  if (method === "OPTIONS") {
    return response(null, 204, { DAV: "1, 2", Allow: DAV_ALLOW, "MS-Author-Via": "DAV" });
  }
  if (!METHODS.includes(method)) return response("Method not allowed", 405, { Allow: DAV_ALLOW });
  const entry = await getEntry(db, username, vault, path);
  const modified = checkPreconditions(request, entry);
  const read = method === "GET" || method === "HEAD";
  const locks = !read || request.headers.has("If") ? await loadLocks(request, db, username, vault, path) : null;
  if (!modified) return response(null, 304, entry.blob_id ? { ETag: `"${entry.blob_id}"` } : {});
  if (!entry && !["PUT", "MKCOL", "LOCK", "UNLOCK"].includes(method)) {
    throw new HttpError(404, "Not found");
  }
  const limits = getLimits(env);
  const ctx = { db, username, vault, path, entry, locks, limits };
  switch (method) {
    case "LOCK":
    case "UNLOCK":
      return handleLock(request, db, username, vault, path, entry, locks, async () => {
        await checkParent(ctx);
        return (await preparePut(ctx, new Uint8Array())).statements;
      });
    case "PROPPATCH": {
      locks.require(path);
      const { stmt, result } = await patchProperties(request, db, username, vault, entry);
      if (stmt) await commit(db, username, vault, [stmt]);
      return result;
    }
    case "PROPFIND":
      return handlePropfind(request, ctx);
    case "GET":
    case "HEAD":
      return handleGetOrHead(request, ctx);
    case "PUT": {
      if (entry?.is_dir) throw new HttpError(405, "Target is a collection");
      if (request.headers.has("Content-Range")) throw new HttpError(400, "Partial PUT unsupported");
      await checkParent(ctx);
      const content = await readBody(request, limits.maxFile);
      const { blobId, statements } = await preparePut(ctx, content);
      await commit(db, username, vault, statements);
      return response(null, entry ? 204 : 201, { ETag: `"${blobId}"` });
    }
    case "MKCOL": {
      if (entry) throw new HttpError(405, "Already exists");
      if ((await readBody(request)).length) throw new HttpError(415, "Unsupported MKCOL body");
      await checkParent(ctx);
      const { stmt, pathHash } = await buildUpsertEntryStmt(db, username, vault, {
        path, isDir: true, mtime: vault.timestamp,
      });
      await commit(db, username, vault, [stmt, await propertyStatement(db, username, vault, pathHash, [])]);
      return response(null, 201);
    }
    case "DELETE": {
      if (path === "/") throw new HttpError(403, "Cannot delete root");
      if ((request.headers.get("Depth") ?? "infinity").toLowerCase() !== "infinity") {
        throw new HttpError(400, "DELETE requires infinite depth");
      }
      locks.require(path, { membership: true, tree: true });
      const targets = await collectSubtree(db, username, vault, entry);
      const statements = targets.map(item => buildSoftDeleteStmt(db, username, item.path_hash, vault.timestamp));
      await commit(db, username, vault, [...statements, ...locks.release(path)]);
      return response(null, 204);
    }
    case "MOVE":
    case "COPY":
      return handleMoveOrCopy(request, url, ctx);
  }
}

async function checkParent({ db, username, vault, path, entry, locks }) {
  locks.require(path, { membership: !entry });
  const parent = await getEntry(db, username, vault, parentOf(path));
  if (!parent?.is_dir) throw new HttpError(409, "Parent collection missing");
}

async function handlePropfind(request, { db, username, vault, entry, path, locks, limits }) {
  const depth = (request.headers.get("Depth") ?? "1").toLowerCase();
  if (depth === "infinity") {
    return response('<D:error xmlns:D="DAV:"><D:propfind-finite-depth/></D:error>', 403, XML_HEADERS);
  }
  if (depth !== "0" && depth !== "1") throw new HttpError(400, "Invalid Depth header");
  const items = [entry];
  if (entry.is_dir && depth === "1") items.push(...await listDirectChildren(db, username, vault, path));
  let quota = null;
  if (path === "/") {
    const { total } = await getUsage(db, username);
    quota = { used: total, avail: Math.max(0, limits.maxTotal - total) };
  }
  return findProperties(request, db, username, vault, items, quota, locks);
}

async function handleGetOrHead(request, { db, username, vault, entry }) {
  if (entry.is_dir) {
    const children = await listDirectChildren(db, username, vault, entry.path);
    const links = children.map(child => {
      const label = nameOf(child.path) + (child.is_dir ? "/" : "");
      return `<li><a href="${xmlEscape(encodeHref(child.path, child.is_dir))}">${xmlEscape(label)}</a></li>`;
    }).join("");
    const title = entry.path === "/" ? "WebDAV" : nameOf(entry.path);
    const html = `<!doctype html><meta charset="utf-8"><title>${xmlEscape(title)}</title>` +
      `<h1>${xmlEscape(entry.path)}</h1><ul>${links || "<li>(empty)</li>"}</ul>`;
    return response(request.method === "HEAD" ? null : html, 200, {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Length": String(new TextEncoder().encode(html).length),
      "X-Content-Type-Options": "nosniff",
    });
  }
  const headers = {
    "Content-Type": "application/octet-stream",
    "Content-Length": String(entry.size),
    ETag: `"${entry.blob_id}"`,
    "Last-Modified": new Date(entry.mtime).toUTCString(),
    "Accept-Ranges": "bytes",
    "Cache-Control": "private, no-cache",
    "X-Content-Type-Options": "nosniff",
  };
  if (request.method === "HEAD") return response(null, 200, headers);
  const ifRange = request.headers.get("If-Range");
  const range = ifRange && ifRange !== headers.ETag && ifRange !== headers["Last-Modified"]
    ? null : parseByteRange(request.headers.get("Range"), entry.size);
  if (range?.unsatisfiable) {
    return response("Range not satisfiable", 416, { "Content-Range": `bytes */${entry.size}` });
  }
  const data = await loadFileContent(db, username, vault, entry, range);
  if (!data) throw new HttpError(500, "File data unavailable");
  if (range) {
    headers["Content-Range"] = `bytes ${range.start}-${range.end}/${entry.size}`;
    headers["Content-Length"] = String(data.length);
  }
  return response(data, range ? 206 : 200, headers);
}

async function preparePut({ db, username, vault, path, entry, limits }, content) {
  const size = content.length;
  await checkQuota(db, username, limits, [{ size }], entry ? [entry] : []);
  const mtime = vault.timestamp;
  const { blobId, chunked } = await storeFileBlobs(db, username, vault, content, mtime);
  const file = { path, isDir: false, blobId, size, chunked, mtime };
  const { stmt, pathHash } = await buildUpsertEntryStmt(db, username, vault, file);
  const prevHash = await getLatestVersionHash(db, username, pathHash);
  const version = await buildAppendVersionStmt(db, username, vault, { ...file, pathHash, prevHash });
  const statements = [stmt, version.stmt];
  if (!entry) statements.push(await propertyStatement(db, username, vault, pathHash, []));
  return { blobId, statements };
}

async function handleMoveOrCopy(request, url, { db, username, vault, path, entry, locks, limits }) {
  const move = request.method === "MOVE";
  const dest = parseDestinationPath(request.headers.get("Destination"), url);
  if (path === "/") throw new HttpError(403, "Cannot move or copy root");
  if (!dest || dest === "/") throw new HttpError(400, "Bad destination");
  if (dest === path || dest.startsWith(path + "/") || path.startsWith(dest + "/")) {
    throw new HttpError(403, "Overlapping source and destination");
  }
  const depth = (request.headers.get("Depth") ?? "infinity").toLowerCase();
  const overwrite = (request.headers.get("Overwrite") ?? "T").toUpperCase();
  if (depth !== "infinity" && (move || depth !== "0")) throw new HttpError(400, "Invalid Depth");
  if (!["T", "F"].includes(overwrite)) throw new HttpError(400, "Invalid Overwrite");
  const parent = await getEntry(db, username, vault, parentOf(dest));
  if (!parent?.is_dir) throw new HttpError(409, "Parent collection missing");
  const target = await getEntry(db, username, vault, dest);
  if (target && overwrite === "F") throw new HttpError(412, "Destination exists");
  if (move) locks.require(path, { tree: true, membership: true });
  locks.require(dest, { tree: true, membership: true });
  const source = depth === "0" ? [entry] : await collectSubtree(db, username, vault, entry, { decryptPaths: true });
  const removed = target ? await collectSubtree(db, username, vault, target) : [];
  if (!move) await checkQuota(db, username, limits, source, removed);
  const mtime = vault.timestamp;
  const statements = removed.map(item => buildSoftDeleteStmt(db, username, item.path_hash, mtime));
  statements.push(...locks.release(dest, false));
  if (move) statements.push(...locks.release(path));
  const properties = await loadProperties(db, username, vault, source);
  const files = [];
  for (const item of source) {
    const file = { path: dest + item.path.slice(path.length), isDir: Boolean(item.is_dir),
      blobId: item.blob_id, size: item.size, chunked: item.chunked, mtime };
    const { stmt, pathHash } = await buildUpsertEntryStmt(db, username, vault, file);
    statements.push(stmt, await propertyStatement(db, username, vault, pathHash, properties.get(item.path_hash)));
    if (!item.is_dir) files.push({ ...file, pathHash });
    if (move) statements.push(buildSoftDeleteStmt(db, username, item.path_hash, mtime));
  }
  // The destination has its own version chain, including when a client uses atomic rename.
  for (let i = 0; i < files.length; i += 90) {
    const group = files.slice(i, i + 90);
    const { results } = await db.prepare(`SELECT path_hash, version_hash, MAX(id) FROM versions
      WHERE username = ? AND path_hash IN (${group.map(() => "?")}) GROUP BY path_hash`)
      .bind(username, ...group.map(file => file.pathHash)).all();
    const previous = new Map(results.map(row => [row.path_hash, row.version_hash]));
    for (const file of group) {
      const prevHash = previous.get(file.pathHash) ?? null;
      const version = await buildAppendVersionStmt(db, username, vault, { ...file, prevHash });
      statements.push(version.stmt);
    }
  }
  await commit(db, username, vault, statements);
  return response(null, target ? 204 : 201);
}
