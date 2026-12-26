import assert from "node:assert/strict";
import { it } from "node:test";
import { basicAuthHeader, createMockD1, createTestApp } from "./helpers.mjs";

const password = "P".repeat(32);
function init(app, code, headers = {}, host) {
  return app.call("POST", "/api/bootstrap", {
    host, headers: { "X-Setup-Code": code, ...headers }, body: JSON.stringify({ password }),
  });
}

it("requires D1, keeps the old binding and prefers edav when both exist", async () => {
  for (const edav of [undefined, { get() {}, put() {} }]) {
    const app = createTestApp({ edav });
    const res = await app.call("POST", "/api/setup");
    assert.equal(res.status, 500);
    assert.equal((await res.json()).code, "missing_db");
  }
  const other = createMockD1();
  const app = createTestApp({ DB: other.DB });
  assert.equal((await init(app, await app.prepare())).status, 201);
  assert.deepEqual(other.queryLog, []);
  app.env.DB = app.DB;
  delete app.env.edav;
  app.sqlite.exec("DROP TABLE setup");
  const auth = basicAuthHeader("admin", password);
  assert.equal((await app.call("PROPFIND", "/dav/", { auth })).status, 207);
  assert.deepEqual(await (await app.call("POST", "/api/setup")).json(), { ok: true, initialized: true });
  assert.equal(app.sqlite.prepare("SELECT 1 FROM sqlite_schema WHERE name='setup'").get(), undefined);
});

it("keeps one private link for concurrent visits and removes it permanently on success", async () => {
  const app = createTestApp();
  const start = Date.now();
  const results = await Promise.all([app.call("POST", "/api/setup"), app.call("POST", "/api/setup")]);
  for (const result of results) {
    assert.equal(result.headers.get("Cache-Control"), "no-store");
    assert.deepEqual(await result.json(), { ok: true, initialized: false });
  }
  const rows = app.sqlite.prepare("SELECT * FROM setup").all();
  assert.equal(rows.length, 1);
  const { link, expires_at } = rows[0];
  assert.ok(expires_at >= start + 86400000 && expires_at <= Date.now() + 86400000);
  assert.ok(link.startsWith(app.origin + "/setup#"));
  const code = new URL(link).hash.slice(1);
  assert.match(code, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(await app.prepare(), code);
  assert.equal((await init(app, code)).status, 201);
  assert.equal(app.sqlite.prepare("SELECT 1 FROM setup").get(), undefined);
  assert.equal((await init(app, code)).status, 409);
  assert.deepEqual(await (await app.call("POST", "/api/setup")).json(), { ok: true, initialized: true });
  assert.equal(app.sqlite.prepare("SELECT 1 FROM setup").get(), undefined);
});

it("rejects invalid and cross-origin setup requests without consuming a link", async () => {
  const app = createTestApp();
  const headers = { Origin: "https://other.example" };
  for (const path of ["/api/setup", "/api/bootstrap"]) {
    assert.equal((await app.call("GET", path)).status, 405);
    assert.equal((await app.call("POST", path, { headers })).status, 403);
  }
  assert.deepEqual(app.queryLog, []);
  const code = await app.prepare();
  assert.equal((await init(app, "")).status, 403);
  assert.equal((await init(app, "B".repeat(43))).status, 403);
  assert.equal((await init(app, code, headers)).status, 403);
  assert.equal((await init(app, code, {}, headers.Origin)).status, 403);
  assert.equal(await app.prepare(), code);
});

it("renews expired links on the next visit and rechecks expiry during account creation", async () => {
  const app = createTestApp();
  const old = await app.prepare();
  app.sqlite.exec("UPDATE setup SET expires_at = 0");
  assert.equal((await init(app, old)).status, 410);
  const code = await app.prepare();
  assert.notEqual(code, old);
  assert.equal((await init(app, old)).status, 403);
  const batch = app.DB.batch;
  app.DB.batch = statements => {
    app.sqlite.exec("UPDATE setup SET expires_at = 0");
    return batch(statements);
  };
  assert.equal((await init(app, code)).status, 410);
  assert.equal(app.sqlite.prepare("SELECT 1 FROM users").get(), undefined);
  app.DB.batch = batch;
  assert.equal((await init(app, await app.prepare())).status, 201);
});
