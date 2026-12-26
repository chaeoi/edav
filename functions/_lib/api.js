// Management JSON APIs: bootstrap, password rotation, trash, versions, and GC.

import { getLimits, MIN_PASSWORD_LENGTH } from "./config.js";
import { loadLocks } from "./locks.js";
import { timingSafeEqualStrings } from "./crypto.js";
import {
  getEntry,
  bootstrapUser,
  prepareSetup,
  setupState,
  changeUserPassword,
  listPathVersions,
  listTrash,
  restoreFromTrash,
  restorePathVersion,
  runGc,
} from "./db.js";
import {
  HttpError,
  json,
  normalizeVaultPath,
  readJsonBody,
} from "./http.js";

function parseNonNegNumber(value, fallback, name) {
  if (value === undefined) return fallback;
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0 || value > Number.MAX_SAFE_INTEGER) {
    throw new HttpError(400, `${name} must be a non-negative number`);
  }
  return value;
}

function readBoolean(value, fallback, name) {
  if (value === undefined) return fallback;
  if (typeof value !== "boolean") throw new HttpError(400, `${name} must be boolean`);
  return value;
}

function validPassword(value) {
  return typeof value === "string" && !/[\x00-\x1f\x7f\ud800-\udfff]/u.test(value) &&
    [...value].length >= MIN_PASSWORD_LENGTH;
}

export async function handleSetup(request, db, url) {
  if (request.method !== "POST") {
    return json({ error: "Method not allowed" }, 405, { Allow: "POST" });
  }
  if (url.pathname === "/api/setup") {
    const initialized = await prepareSetup(db, url.origin);
    return json({ ok: true, initialized });
  }
  const code = request.headers.get("X-Setup-Code") || "";
  if (!/^[A-Za-z0-9_-]{43}$/.test(code)) return json({ error: "Invalid setup link" }, 403);
  const { password } = await readJsonBody(request);
  if (typeof password !== "string" || !/^[A-Za-z0-9_-]{32}$/.test(password)) {
    return json({ error: "Invalid generated password" }, 400);
  }
  const state = await setupState(db);
  if (state.initialized) return json({ error: "Account already initialized" }, 409);
  if (!state.link || !timingSafeEqualStrings(state.link, `${url.origin}/setup#${code}`)) {
    return json({ error: "Invalid setup link" }, 403);
  }
  if (Date.now() >= state.expires_at) return json({ error: "Setup link expired" }, 410);
  const { created } = await bootstrapUser(db, "admin", password, state.link);
  if (!created) {
    if ((await setupState(db)).initialized) return json({ error: "Account already initialized" }, 409);
    return json({ error: "Setup link expired" }, 410);
  }
  return json({ ok: true, username: "admin" }, 201);
}

export async function handleApiRequest(request, env, url, { db, username, vault }) {
  const { pathname } = url;

  if (pathname === "/api/password") {
    if (request.method !== "POST") {
      return json({ error: "Method not allowed" }, 405, { Allow: "POST" });
    }
    const { newPassword } = await readJsonBody(request);
    if (!validPassword(newPassword)) {
      return json({ error: `newPassword must be at least ${MIN_PASSWORD_LENGTH} characters` }, 400);
    }
    await changeUserPassword(db, username, vault, newPassword);
    return json({ ok: true });
  }

  if (pathname === "/api/gc") {
    if (request.method !== "POST") {
      return json({ error: "Method not allowed" }, 405, { Allow: "POST" });
    }
    const body = await readJsonBody(request, true);
    const dryRun = readBoolean(body.dryRun, true, "dryRun");
    const graceDays = parseNonNegNumber(body.graceDays, 7, "graceDays");
    const keepVersions = parseNonNegNumber(body.keepVersions, 10, "keepVersions");
    if (!Number.isSafeInteger(keepVersions)) throw new HttpError(400, "Invalid keepVersions");
    const trashDays = parseNonNegNumber(body.trashDays, 30, "trashDays");

    const report = await runGc(db, username, vault, {
      dryRun,
      graceDays,
      keepVersions,
      trashDays,
    });
    return json(report);
  }

  if (pathname === "/api/trash") {
    if (request.method !== "GET") {
      return json({ error: "Method not allowed" }, 405, { Allow: "GET" });
    }
    const items = await listTrash(db, username, vault);
    return json({ ok: true, items });
  }

  if (pathname === "/api/trash/restore") {
    if (request.method !== "POST") {
      return json({ error: "Method not allowed" }, 405, { Allow: "POST" });
    }
    const body = await readJsonBody(request);
    const path = normalizeVaultPath(body.path);
    if (!path || path === "/") {
      return json({ error: "Valid non-root path required" }, 400);
    }
    const locks = await loadLocks(request, db, username, vault, path);
    locks.require(path, { membership: true, tree: true });
    const result = await restoreFromTrash(db, username, vault, path, {
      recursive: readBoolean(body.recursive, false, "recursive"),
      limits: getLimits(env),
    });
    if (result.error) return json({ error: result.error }, result.status);
    return json(result);
  }

  if (pathname === "/api/versions") {
    if (request.method !== "GET") {
      return json({ error: "Method not allowed" }, 405, { Allow: "GET" });
    }
    const path = normalizeVaultPath(url.searchParams.get("path"));
    if (!path || path === "/") {
      return json({ error: "Query parameter 'path' must be a valid non-root path" }, 400);
    }
    const result = await listPathVersions(db, username, vault, path);
    return json({ ok: true, ...result });
  }

  if (pathname === "/api/versions/restore") {
    if (request.method !== "POST") {
      return json({ error: "Method not allowed" }, 405, { Allow: "POST" });
    }
    const body = await readJsonBody(request);
    const path = normalizeVaultPath(body.path);
    if (!path || path === "/") {
      return json({ error: "Valid non-root path required" }, 400);
    }
    if (!Number.isSafeInteger(body.versionId) || body.versionId <= 0) {
      return json({ error: "Positive integer versionId required" }, 400);
    }
    const locks = await loadLocks(request, db, username, vault, path);
    locks.require(path, { membership: !await getEntry(db, username, vault, path) });
    const result = await restorePathVersion(db, username, vault, path, body.versionId, getLimits(env));
    if (result.error) return json({ error: result.error }, result.status);
    return json(result);
  }

  return json({ error: "Not found" }, 404);
}
