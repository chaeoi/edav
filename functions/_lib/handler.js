// Main Cloudflare Pages Functions request router and authentication boundary.

import { handleApiRequest, handleSetup } from "./api.js";
import { handleDavRequest } from "./dav.js";
import { authenticateUser, WriteConflict } from "./db.js";
import {
  HttpError,
  json,
  parseBasicAuth,
  response,
  unauthorizedResponse,
} from "./http.js";

// Store IDs published at https://www.tampermonkey.net/faq.php?locale=en&q=Q406
const TAMPERMONKEY_ORIGINS = new Set([
  "chrome-extension://dhdgffkkebhmkfjojejmpbldmpobfkfo", // Chrome
  "chrome-extension://gcalenpjmijncebpfijmoaglllgpjagf", // Chrome Beta
  "chrome-extension://iikmkjmpaadaobahmlepeloendndfphd", // Edge
  "chrome-extension://fcmfnpggmnlmfebfghbfnillijihnkoh", // Edge Beta
  "chrome-extension://mfdhdgbonjidekjkjmjaneanmdmpmidf", // Opera Add-ons
]);

// Firefox and Safari assign a different extension UUID to each installation.
const UUID_ORIGIN = /^(?:moz|safari-web)-extension:\/\/[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}$/i;

function isDavExtension(origin, configured) {
  if (TAMPERMONKEY_ORIGINS.has(origin)) return true;
  if (typeof configured !== "string") return false;
  if (!UUID_ORIGIN.test(origin) && !/^chrome-extension:\/\/[a-p]{32}$/.test(origin)) return false;
  const expected = origin.toLowerCase();
  return configured.split(",").some(value => value.trim().toLowerCase().replace(/\/$/, "") === expected);
}

function isLocalhost(hostname) {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]";
}

export async function handleRequest(context) {
  const result = await route(context);
  if (context.request.method !== "HEAD" || !result.body) return result;
  return new Response(null, { status: result.status, headers: result.headers });
}

async function route(context) {
  const { request, env } = context;

  try {
    const url = new URL(request.url);

    if (url.protocol !== "https:" && !isLocalhost(url.hostname)) {
      return response("HTTPS required", 400);
    }

    const isApi = url.pathname.startsWith("/api/");
    const isDav = url.pathname === "/dav" || url.pathname.startsWith("/dav/");
    if (!isApi && !isDav) {
      return response("Not found", 404);
    }

    const db = env?.edav ?? env?.DB;
    if (typeof db?.prepare !== "function" || typeof db.batch !== "function") {
      return json({ code: "missing_db", error: "Bind a D1 database as 'edav'" }, 500);
    }

    const origin = request.headers.get("Origin");
    if (origin && origin !== url.origin && !["GET", "HEAD", "PROPFIND", "OPTIONS"].includes(request.method)) {
      if (!isDav || !isDavExtension(origin, env.DAV_EXTENSION_ORIGINS)) {
        return json({ error: "Cross-origin write rejected" }, 403);
      }
    }

    if (url.pathname === "/api/setup" || url.pathname === "/api/bootstrap") {
      return await handleSetup(request, db, url);
    }

    const auth = parseBasicAuth(request);
    if (!auth) return unauthorizedResponse();

    for (let attempt = 0; attempt < 4; attempt++) {
      const vault = await authenticateUser(db, auth.username, auth.password);
      if (!vault) return unauthorizedResponse();
      const session = { db, username: auth.username, vault };
      try {
        const handle = isApi ? handleApiRequest : handleDavRequest;
        return await handle(request, env, url, session);
      } catch (err) {
        if (!(err instanceof WriteConflict)) throw err;
      }
    }
    return json({ error: "Concurrent update, retry request" }, 409);
  } catch (err) {
    if (err instanceof HttpError) {
      return json({ error: err.message }, err.status, err.headers);
    }
    console.error("edav request error:", err.name);
    return json({ error: "Internal server error" }, 500);
  }
}
