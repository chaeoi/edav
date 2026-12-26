// Pure D1 storage layer: users, content-addressed blobs (raw + chunked),
// directory-indexed entries, version hash chain, trash, and mark-and-sweep GC.

import { CHUNK_SIZE, HARD_MAX_FILE_BYTES, GC_DELETE_BATCH_SIZE } from "./config.js";
import {
  b64uEncode,
  generateVaultKey,
  openVault,
  unwrapVaultKey,
  wrapVaultKey,
} from "./crypto.js";
import { HttpError, parentOf } from "./http.js";

const enc = new TextEncoder();
const dec = new TextDecoder();

// ---------- Users & Vault ----------

const usersTable = `CREATE TABLE IF NOT EXISTS users (
    username    TEXT PRIMARY KEY,
    salt        TEXT NOT NULL,
    wrapped_key TEXT NOT NULL,
    wrap_nonce  TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    revision    INTEGER NOT NULL DEFAULT 0 CONSTRAINT edav_write_conflict CHECK (revision >= 0)
  )`;

const schema = [
  `CREATE TABLE IF NOT EXISTS blobs (
    username    TEXT NOT NULL,
    blob_id     TEXT NOT NULL,
    is_manifest INTEGER NOT NULL DEFAULT 0,
    nonce       BLOB NOT NULL,
    data        BLOB NOT NULL,
    size        INTEGER NOT NULL,
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (username, blob_id)
  )`,
  `CREATE TABLE IF NOT EXISTS entries (
    username    TEXT NOT NULL,
    path_hash   TEXT NOT NULL,
    parent_hash TEXT NOT NULL,
    path_enc    TEXT NOT NULL,
    is_dir      INTEGER NOT NULL,
    blob_id     TEXT,
    size        INTEGER NOT NULL DEFAULT 0,
    chunked     INTEGER NOT NULL DEFAULT 0,
    mtime       INTEGER NOT NULL,
    deleted_at  INTEGER,
    PRIMARY KEY (username, path_hash)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_entries_parent
    ON entries (username, parent_hash, deleted_at)`,
  `CREATE INDEX IF NOT EXISTS idx_entries_user_live
    ON entries (username, deleted_at, is_dir)`,
  `CREATE TABLE IF NOT EXISTS versions (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    username     TEXT NOT NULL,
    path_hash    TEXT NOT NULL,
    blob_id      TEXT NOT NULL,
    size         INTEGER NOT NULL,
    chunked      INTEGER NOT NULL DEFAULT 0,
    mtime        INTEGER NOT NULL,
    prev_hash    TEXT,
    version_hash TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_versions_user_path
    ON versions (username, path_hash, id DESC)`,
  `CREATE TABLE IF NOT EXISTS dav_locks (
    username TEXT NOT NULL,
    token TEXT NOT NULL,
    details_enc TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (username, token)
  )`,
  `CREATE TABLE IF NOT EXISTS dav_properties (
    username TEXT NOT NULL,
    path_hash TEXT NOT NULL,
    properties_enc TEXT NOT NULL,
    PRIMARY KEY (username, path_hash)
  )`,
];

export async function setupState(db) {
  try {
    if (await db.prepare("SELECT 1 FROM users LIMIT 1").first()) return { initialized: true };
    return await db.prepare("SELECT link, expires_at FROM setup WHERE id = 1").first() || {};
  } catch (err) {
    if (/no such table: (?:main\.)?(users|setup)\b/i.test(err.message)) return {};
    throw err;
  }
}

export async function prepareSetup(db, origin) {
  const state = await setupState(db);
  if (state.initialized) return true;
  const now = Date.now();
  if (state.expires_at > now) return false;

  const code = b64uEncode(crypto.getRandomValues(new Uint8Array(32)));
  const link = `${origin}/setup#${code}`;
  // Concurrent visits must keep the first valid link, even across deployments.
  await db.batch([
    db.prepare(usersTable),
    db.prepare(`CREATE TABLE IF NOT EXISTS setup (
      id INTEGER PRIMARY KEY CHECK (id = 1), link TEXT NOT NULL, expires_at INTEGER NOT NULL
    )`),
    db.prepare(`INSERT INTO setup (id, link, expires_at)
      SELECT 1, ?, ? WHERE NOT EXISTS (SELECT 1 FROM users)
      ON CONFLICT(id) DO UPDATE SET link = excluded.link, expires_at = excluded.expires_at
      WHERE setup.expires_at <= ?`).bind(link, now + 86400000, now),
  ]);
  return !!(await setupState(db)).initialized;
}

export async function bootstrapUser(db, username, password, link) {
  const vaultKey = generateVaultKey();
  const { salt, wrappedKey, wrapNonce } = await wrapVaultKey(vaultKey, password, username);
  const now = Date.now();
  // Recheck the link inside the same transaction that creates admin and removes it.
  const insert = db.prepare(`INSERT INTO users (username, salt, wrapped_key, wrap_nonce, created_at)
    SELECT ?, ?, ?, ?, ? FROM setup WHERE id = 1 AND link = ? AND expires_at > ?
    AND NOT EXISTS (SELECT 1 FROM users)`)
    .bind(username, salt, wrappedKey, wrapNonce, now, link, now);
  const results = await db.batch([
    ...schema.map(sql => db.prepare(sql)), insert,
    db.prepare("DELETE FROM setup WHERE EXISTS (SELECT 1 FROM users)"),
  ]);
  return { created: results.at(-2).meta.changes === 1 };
}

export async function authenticateUser(db, username, password) {
  let row;
  try {
    row = await db.prepare(`SELECT salt, wrapped_key, wrap_nonce, created_at, revision
      FROM users WHERE username = ?`).bind(username).first();
  } catch (err) {
    if (/no such table: (?:main\.)?users\b/i.test(err.message)) {
      throw new HttpError(503, "Account not initialized");
    }
    throw err;
  }
  if (!row) return null;
  const vaultKey = await unwrapVaultKey(row, password, username);
  if (!vaultKey) return null;
  const vault = await openVault(vaultKey);
  vault.createdAt = row.created_at;
  vault.revision = row.revision;
  vault.timestamp = Math.max(Date.now(), row.revision + 1);
  return vault;
}

export class WriteConflict extends Error {}

// A failed CHECK aborts the entire D1 batch, including writes after the guard.
// This also protects a concurrent PUT reusing blobs selected by a GC sweep.
export async function commit(db, username, vault, statements) {
  const guard = db.prepare(`UPDATE users SET revision = CASE WHEN revision = ? THEN ? ELSE -1 END
    WHERE username = ?`).bind(vault.revision, vault.timestamp, username);
  try {
    await db.batch([guard, ...statements]);
  } catch (err) {
    if (err.message.includes("edav_write_conflict")) throw new WriteConflict();
    throw err;
  }
}

export async function changeUserPassword(db, username, vault, newPassword) {
  const { salt, wrappedKey, wrapNonce } = await wrapVaultKey(vault.rawKey, newPassword, username);
  const update = db
    .prepare("UPDATE users SET salt = ?, wrapped_key = ?, wrap_nonce = ? WHERE username = ?")
    .bind(salt, wrappedKey, wrapNonce, username);
  await commit(db, username, vault, [update]);
}

// ---------- Blobs (Pure D1, sequential chunking for flat memory) ----------

async function insertBlobIfMissing(db, username, vault, blobId, content, isManifest, now) {
  const existing = await db
    .prepare("SELECT 1 AS ok FROM blobs WHERE username = ? AND blob_id = ?")
    .bind(username, blobId)
    .first();
  if (existing) return;

  const { nonce, ct } = await vault.encryptBlob(blobId, content, isManifest);
  await db
    .prepare(
      `INSERT OR IGNORE INTO blobs (username, blob_id, is_manifest, nonce, data, size, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(username, blobId, isManifest ? 1 : 0, nonce, ct, content.length, now)
    .run();
}

export async function storeFileBlobs(db, username, vault, content, now = Date.now()) {
  const blobId = await vault.blobId(content);
  if (content.length <= CHUNK_SIZE) {
    await insertBlobIfMissing(db, username, vault, blobId, content, false, now);
    return { blobId, chunked: 0 };
  }

  // Sequential chunking with zero-copy subarray keeps peak RAM near content.length + CHUNK_SIZE.
  const chunkIds = [];
  for (let offset = 0; offset < content.length; offset += CHUNK_SIZE) {
    const slice = content.subarray(offset, Math.min(offset + CHUNK_SIZE, content.length));
    const chunkId = await vault.blobId(slice);
    await insertBlobIfMissing(db, username, vault, chunkId, slice, false, now);
    chunkIds.push(chunkId);
  }

  const manifestBytes = enc.encode(JSON.stringify({ v: 1, size: content.length, chunks: chunkIds }));
  await insertBlobIfMissing(db, username, vault, blobId, manifestBytes, true, now);
  return { blobId, chunked: 1 };
}

export async function loadRawBlob(db, username, vault, blobId, isManifest = false) {
  const row = await db
    .prepare("SELECT is_manifest, nonce, data FROM blobs WHERE username = ? AND blob_id = ?")
    .bind(username, blobId)
    .first();
  if (!row) return null;
  if (Boolean(row.is_manifest) !== Boolean(isManifest)) {
    throw new Error("Blob manifest type mismatch");
  }
  return vault.decryptBlob(blobId, row.nonce, row.data, isManifest);
}

export async function loadManifest(db, username, vault, blobId) {
  const plain = await loadRawBlob(db, username, vault, blobId, true);
  if (!plain) return null;
  return decodeManifest(plain);
}

function decodeManifest(plain) {
  const parsed = JSON.parse(dec.decode(plain));
  if (parsed?.v !== 1 || !Number.isSafeInteger(parsed.size) || parsed.size <= CHUNK_SIZE ||
      parsed.size > HARD_MAX_FILE_BYTES || !Array.isArray(parsed.chunks) ||
      parsed.chunks.length !== Math.ceil(parsed.size / CHUNK_SIZE) ||
      !parsed.chunks.every(id => typeof id === "string" && /^[a-f0-9]{64}$/.test(id))) {
    throw new HttpError(500, "Corrupted chunk manifest");
  }
  return parsed;
}

export async function loadFileContent(db, username, vault, entry, range = null) {
  const start = range?.start ?? 0;
  const end = range ? range.end + 1 : entry.size;
  if (!entry.chunked) {
    const bytes = await loadRawBlob(db, username, vault, entry.blob_id);
    return bytes?.length === entry.size ? bytes.subarray(start, end) : null;
  }
  const manifest = await loadManifest(db, username, vault, entry.blob_id);
  if (!manifest || entry.size !== manifest.size) return null;
  const output = new Uint8Array(end - start);
  for (let i = Math.floor(start / CHUNK_SIZE); i * CHUNK_SIZE < end; i++) {
    const chunk = await loadRawBlob(db, username, vault, manifest.chunks[i]);
    const offset = i * CHUNK_SIZE;
    if (chunk?.length !== Math.min(CHUNK_SIZE, entry.size - offset)) return null;
    output.set(chunk.subarray(Math.max(0, start - offset), end - offset), Math.max(0, offset - start));
  }
  return output;
}

// Read raw blob metadata in groups. Only manifest rows need their payload decrypted.
async function blobIndex(db, username, vault, rows, strict = false) {
  const manifests = new Map();
  const raw = new Set();
  for (const row of rows) {
    if (!row.blob_id) continue;
    if (row.chunked) manifests.set(row.blob_id, null);
    else raw.add(row.blob_id);
  }
  const ids = [...manifests.keys()];
  for (let i = 0; i < ids.length; i += 50) {
    const group = ids.slice(i, i + 50);
    const { results } = await db.prepare(`SELECT blob_id, nonce, data FROM blobs
      WHERE username = ? AND is_manifest = 1 AND blob_id IN (${group.map(() => "?")})`)
      .bind(username, ...group).all();
    for (const row of results) {
      try {
        const manifest = decodeManifest(await vault.decryptBlob(row.blob_id, row.nonce, row.data, true));
        manifests.set(row.blob_id, manifest);
        for (const id of manifest.chunks) raw.add(id);
      } catch {
        if (strict) throw new HttpError(409, "Cannot safely collect unreadable manifests");
      }
    }
  }
  const sizes = new Map();
  const rawIds = [...raw];
  for (let i = 0; i < rawIds.length; i += 90) {
    const group = rawIds.slice(i, i + 90);
    const { results } = await db.prepare(`SELECT blob_id, size FROM blobs
      WHERE username = ? AND is_manifest = 0 AND blob_id IN (${group.map(() => "?")})`)
      .bind(username, ...group).all();
    for (const row of results) sizes.set(row.blob_id, row.size);
  }
  function available(row) {
    if (row.is_dir) return true;
    if (!row.chunked) return sizes.get(row.blob_id) === row.size;
    const manifest = manifests.get(row.blob_id);
    return manifest?.size === row.size && manifest.chunks.every((id, i) =>
      sizes.get(id) === Math.min(CHUNK_SIZE, row.size - i * CHUNK_SIZE));
  }
  return { available, manifests, raw };
}

// ---------- Entries & Directory Tree ----------

export async function getEntry(db, username, vault, path) {
  if (path === "/") {
    const root = await vault.pathHash("/");
    return {
      path: "/",
      path_hash: root,
      parent_hash: root,
      is_dir: 1,
      blob_id: null,
      size: 0,
      chunked: 0,
      mtime: vault.revision || vault.createdAt,
      created_at: vault.createdAt,
      deleted_at: null,
    };
  }
  const ph = await vault.pathHash(path);
  const row = await db
    .prepare(
      "SELECT * FROM entries WHERE username = ? AND path_hash = ? AND deleted_at IS NULL",
    )
    .bind(username, ph)
    .first();
  return row ? { ...row, path } : null;
}

export async function listDirectChildren(db, username, vault, dirPath) {
  const dirHash = await vault.pathHash(dirPath);
  const { results } = await db
    .prepare(
      "SELECT * FROM entries WHERE username = ? AND parent_hash = ? AND deleted_at IS NULL",
    )
    .bind(username, dirHash)
    .all();

  const items = [];
  for (const row of results) {
    items.push({ ...row, path: await vault.decryptPath(row.path_enc, row.path_hash) });
  }
  items.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return items;
}

// Keep directory traversal in SQLite instead of making one D1 round trip per folder.
export async function collectSubtree(db, username, vault, root, { decryptPaths = false, trash = false } = {}) {
  if (!root.is_dir) return [root];
  const condition = trash ? "e.deleted_at = ?" : "e.deleted_at IS NULL";
  const { results } = await db.prepare(`WITH RECURSIVE tree(path_hash) AS (
    SELECT ? UNION SELECT e.path_hash FROM entries e JOIN tree t ON e.parent_hash = t.path_hash
    WHERE e.username = ? AND ${condition}
  ) SELECT e.* FROM entries e JOIN tree t USING(path_hash) WHERE e.username = ?`)
    .bind(root.path_hash, username, ...(trash ? [root.deleted_at] : []), username).all();
  if (decryptPaths) {
    for (const row of results) row.path = await vault.decryptPath(row.path_enc, row.path_hash);
  }
  return results;
}

export async function getUsage(db, username) {
  const row = await db
    .prepare(
      `SELECT COALESCE(SUM(size), 0) AS total, COUNT(*) AS count
       FROM entries
       WHERE username = ? AND deleted_at IS NULL AND is_dir = 0`,
    )
    .bind(username)
    .first();
  return { total: Number(row?.total || 0), count: Number(row?.count || 0) };
}

export async function checkQuota(db, username, limits, added, removed = []) {
  const usage = await getUsage(db, username);
  for (const row of removed) {
    if (!row.is_dir) {
      usage.count--;
      usage.total -= row.size;
    }
  }
  for (const row of added) {
    if (row.is_dir) continue;
    if (row.size > limits.maxFile) throw new HttpError(413, "File too large");
    if (row.size < limits.minFile) throw new HttpError(400, "File too small");
    usage.count++;
    usage.total += row.size;
  }
  if (usage.total > limits.maxTotal) throw new HttpError(507, "Storage quota exceeded");
  if (usage.count > limits.maxFiles) throw new HttpError(507, "Too many files");
}

export async function buildUpsertEntryStmt(
  db,
  username,
  vault,
  { path, isDir, blobId = null, size = 0, chunked = 0, mtime = Date.now() },
) {
  const pathHash = await vault.pathHash(path);
  const parentHash = await vault.pathHash(parentOf(path));
  const pathEnc = await vault.encryptPath(path, pathHash);
  const stmt = db
    .prepare(
      `INSERT INTO entries (username, path_hash, parent_hash, path_enc, is_dir, blob_id, size, chunked, mtime, deleted_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
       ON CONFLICT(username, path_hash) DO UPDATE SET
         parent_hash = excluded.parent_hash,
         path_enc = excluded.path_enc,
         is_dir = excluded.is_dir,
         blob_id = excluded.blob_id,
         size = excluded.size,
         chunked = excluded.chunked,
         mtime = excluded.mtime,
         deleted_at = NULL`,
    )
    .bind(username, pathHash, parentHash, pathEnc, isDir ? 1 : 0, blobId, size, chunked ? 1 : 0, mtime);
  return { stmt, pathHash };
}

export function buildSoftDeleteStmt(db, username, pathHash, deletedAt) {
  return db
    .prepare("UPDATE entries SET deleted_at = ? WHERE username = ? AND path_hash = ?")
    .bind(deletedAt, username, pathHash);
}

// ---------- Versions ----------

export async function getLatestVersionHash(db, username, pathHash) {
  const row = await db
    .prepare(
      "SELECT version_hash FROM versions WHERE username = ? AND path_hash = ? ORDER BY id DESC LIMIT 1",
    )
    .bind(username, pathHash)
    .first();
  return row?.version_hash || null;
}

export async function buildAppendVersionStmt(
  db,
  username,
  vault,
  { pathHash, blobId, size, chunked, mtime, prevHash },
) {
  const versionHash = await vault.versionHash({
    prevHash,
    blobId,
    mtime,
    pathHash,
    size,
    chunked,
  });
  const stmt = db
    .prepare(
      `INSERT INTO versions (username, path_hash, blob_id, size, chunked, mtime, prev_hash, version_hash)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(username, pathHash, blobId, size, chunked ? 1 : 0, mtime, prevHash || null, versionHash);
  return { stmt, versionHash };
}

export async function listPathVersions(db, username, vault, path, checkAvailability = true) {
  const pathHash = await vault.pathHash(path);
  const { results } = await db
    .prepare(
      "SELECT * FROM versions WHERE username = ? AND path_hash = ? ORDER BY id ASC",
    )
    .bind(username, pathHash)
    .all();

  const index = checkAvailability ? await blobIndex(db, username, vault, results) : null;
  let expectedPrev = null;
  let chainValid = true;
  const versions = [];

  for (const row of results) {
    const expectedHash = await vault.versionHash({
      prevHash: row.prev_hash,
      blobId: row.blob_id,
      mtime: row.mtime,
      pathHash: row.path_hash,
      size: row.size,
      chunked: row.chunked,
    });
    const linkOk = (row.prev_hash || null) === expectedPrev && row.version_hash === expectedHash;
    if (!linkOk) chainValid = false;
    expectedPrev = row.version_hash;

    const available = index?.available(row);
    versions.push({
      id: row.id,
      blobId: row.blob_id,
      size: row.size,
      chunked: Boolean(row.chunked),
      mtime: row.mtime,
      versionHash: row.version_hash,
      available,
      linkValid: linkOk,
    });
  }

  versions.reverse(); // newest first
  return { path, chainValid, versions };
}

export async function restorePathVersion(db, username, vault, path, versionId, limits) {
  const now = vault.timestamp;
  const pathHash = await vault.pathHash(path);
  const version = await db
    .prepare("SELECT * FROM versions WHERE id = ? AND username = ? AND path_hash = ?")
    .bind(versionId, username, pathHash)
    .first();
  if (!version) return { error: "Version not found", status: 404 };

  const parent = await getEntry(db, username, vault, parentOf(path));
  if (!parent || !parent.is_dir) return { error: "Parent collection missing", status: 409 };

  const existing = await getEntry(db, username, vault, path);
  if (existing?.is_dir) return { error: "Target path is a collection", status: 409 };

  const history = await listPathVersions(db, username, vault, path, false);
  if (!history.chainValid) throw new HttpError(409, "Invalid version chain");
  await checkQuota(db, username, limits, [version], existing ? [existing] : []);
  if (!await loadFileContent(db, username, vault, version)) {
    throw new HttpError(410, "Version data unavailable");
  }
  const prevHash = history.versions[0].versionHash;
  const { stmt: entryStmt } = await buildUpsertEntryStmt(db, username, vault, {
    path,
    isDir: false,
    blobId: version.blob_id,
    size: version.size,
    chunked: Boolean(version.chunked),
    mtime: now,
  });
  const { stmt: verStmt, versionHash } = await buildAppendVersionStmt(db, username, vault, {
    pathHash,
    blobId: version.blob_id,
    size: version.size,
    chunked: Boolean(version.chunked),
    mtime: now,
    prevHash,
  });

  await commit(db, username, vault, [entryStmt, verStmt]);
  return { ok: true, path, blobId: version.blob_id, size: version.size, versionHash };
}

// ---------- Trash ----------

export async function listTrash(db, username, vault) {
  const { results } = await db
    .prepare(
      "SELECT * FROM entries WHERE username = ? AND deleted_at IS NOT NULL ORDER BY deleted_at DESC",
    )
    .bind(username)
    .all();

  const { available } = await blobIndex(db, username, vault, results);
  const items = [];
  for (const row of results) {
    const path = await vault.decryptPath(row.path_enc, row.path_hash);
    items.push({
      path,
      isDir: Boolean(row.is_dir),
      size: row.size,
      mtime: row.mtime,
      deletedAt: row.deleted_at,
      available: available(row),
    });
  }
  return items;
}

export async function restoreFromTrash(db, username, vault, path, { recursive, limits }) {
  const pathHash = await vault.pathHash(path);
  const trashed = await db
    .prepare("SELECT * FROM entries WHERE username = ? AND path_hash = ? AND deleted_at IS NOT NULL")
    .bind(username, pathHash)
    .first();
  if (!trashed) return { error: "Trash entry not found", status: 404 };

  const parent = await getEntry(db, username, vault, parentOf(path));
  if (!parent || !parent.is_dir) return { error: "Parent collection missing", status: 409 };

  const toRestore = recursive
    ? await collectSubtree(db, username, vault, trashed, { trash: true }) : [trashed];
  await checkQuota(db, username, limits, toRestore);
  const { available } = await blobIndex(db, username, vault, toRestore);
  if (!toRestore.every(available)) throw new HttpError(410, "Trash data unavailable");

  const stmts = toRestore.map((item) =>
    db
      .prepare("UPDATE entries SET deleted_at = NULL WHERE username = ? AND path_hash = ?")
      .bind(username, item.path_hash),
  );
  await commit(db, username, vault, stmts);
  return { ok: true, restored: toRestore.length, path };
}

// ---------- Garbage Collection (Pure D1) ----------

export async function runGc(
  db,
  username,
  vault,
  { dryRun = true, graceDays = 7, keepVersions = 10, trashDays = 30, now = Date.now() } = {},
) {
  const trashCutoff = Math.max(0, now - trashDays * 86_400_000);
  const graceCutoff = Math.max(0, now - graceDays * 86_400_000);
  const { results: entries } = await db.prepare(`SELECT blob_id, chunked, size, deleted_at
    FROM entries WHERE username = ? AND is_dir = 0 AND (deleted_at IS NULL OR deleted_at >= ?)`)
    .bind(username, trashCutoff).all();
  const { results: versions } = await db.prepare(`SELECT blob_id, chunked, size FROM (
    SELECT blob_id, chunked, size, ROW_NUMBER() OVER (PARTITION BY path_hash ORDER BY id DESC) AS rank
    FROM versions WHERE username = ?
  ) WHERE rank <= ?`).bind(username, keepVersions).all();
  const { available, raw, manifests } = await blobIndex(db, username, vault, [...entries, ...versions], true);
  if (entries.some(row => row.deleted_at === null && !available(row))) {
    throw new HttpError(409, "Live file data unavailable, collection aborted");
  }
  const keep = new Set([...raw, ...manifests.keys()]);

  // Sweep unreferenced blobs strictly past the grace period.
  const { results: allBlobs } = await db
    .prepare("SELECT blob_id, size, created_at FROM blobs WHERE username = ?")
    .bind(username)
    .all();

  let scanned = 0;
  let skippedGrace = 0;
  let freedBytes = 0;
  const candidateIds = [];

  for (const blob of allBlobs) {
    scanned++;
    if (keep.has(blob.blob_id)) continue;
    if (blob.created_at > graceCutoff) {
      skippedGrace++;
      continue;
    }
    candidateIds.push(blob.blob_id);
    freedBytes += Number(blob.size || 0);
  }

  let deleted = 0;
  if (!dryRun && candidateIds.length > 0) {
    const statements = [];
    for (let i = 0; i < candidateIds.length; i += GC_DELETE_BATCH_SIZE) {
      const slice = candidateIds.slice(i, i + GC_DELETE_BATCH_SIZE);
      statements.push(db.prepare(`DELETE FROM blobs WHERE username = ? AND blob_id IN (${slice.map(() => "?")})`)
        .bind(username, ...slice));
    }
    await commit(db, username, vault, statements);
    deleted = candidateIds.length;
  }

  return {
    ok: true,
    dryRun: Boolean(dryRun),
    scanned,
    referenced: keep.size,
    candidates: candidateIds.length,
    deleted,
    freedBytes,
    skippedGrace,
  };
}
