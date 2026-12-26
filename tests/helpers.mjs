// In-memory D1 mock built on Node's built-in node:sqlite.
// Mirrors Cloudflare D1 semantics: transactional batch(), meta.changes,
// and BLOB columns returned as plain number arrays (Uint8Array -> number[]).

import { createHash, randomBytes } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { handleRequest } from "../functions/_lib/handler.js";

export const SETUP_CODE = randomBytes(32).toString("base64url");
export const setupLink = {
  digest: createHash("sha256").update(SETUP_CODE).digest("hex"),
  expiresAt: Date.now() + 60000,
};

function normalizeD1Row(row) {
  if (!row) return null;
  const out = {};
  for (const [key, value] of Object.entries(row)) {
    out[key] = value instanceof Uint8Array ? Array.from(value) : value;
  }
  return out;
}

export function createMockD1() {
  const sqlite = new DatabaseSync(":memory:");
  const queryLog = [];

  function makeStatement(sql, bound = []) {
    return {
      sql,
      bound,
      bind(...args) {
        const normalized = args.map((v) => (v instanceof Uint8Array ? Buffer.from(v) : v));
        return makeStatement(sql, normalized);
      },
      async first() {
        queryLog.push(sql);
        const stmt = sqlite.prepare(sql);
        const row = stmt.get(...bound);
        return normalizeD1Row(row);
      },
      async all() {
        queryLog.push(sql);
        const stmt = sqlite.prepare(sql);
        const rows = stmt.all(...bound).map(normalizeD1Row);
        return { results: rows, success: true };
      },
      run() {
        queryLog.push(sql);
        const stmt = sqlite.prepare(sql);
        const info = stmt.run(...bound);
        return {
          success: true,
          meta: {
            changes: Number(info.changes || 0),
            last_row_id: Number(info.lastInsertRowid || 0),
          },
        };
      },
    };
  }

  const DB = {
    prepare(sql) {
      return makeStatement(sql);
    },
    async batch(statements) {
      sqlite.exec("BEGIN");
      try {
        const results = [];
        for (const s of statements) {
          results.push(s.run());
        }
        sqlite.exec("COMMIT");
        return results;
      } catch (err) {
        sqlite.exec("ROLLBACK");
        throw err;
      }
    },
  };

  return { DB, sqlite, queryLog };
}

export function basicAuthHeader(username, password) {
  return "Basic " + Buffer.from(`${username}:${password}`, "utf8").toString("base64");
}

export function createTestApp(extraEnv = {}) {
  const { DB, sqlite, queryLog } = createMockD1();
  const env = { edav: DB, ...extraEnv };
  const origin = "https://dav.example.test";

  async function call(method, path, { headers = {}, body, auth, host, setup = setupLink } = {}) {
    const reqHeaders = new Headers(headers);
    if (auth) reqHeaders.set("Authorization", auth);
    const url = (host || origin) + path;
    const request = new Request(url, { method, headers: reqHeaders, body });
    return handleRequest({ request, env }, setup);
  }

  return { DB, sqlite, queryLog, env, origin, call };
}
