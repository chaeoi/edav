import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { it } from "node:test";
import { basicAuthHeader, createTestApp } from "./helpers.mjs";
import { readBody } from "../functions/_lib/http.js";

const username = "admin";
const password = "a".repeat(32);
const auth = basicAuthHeader(username, password);
const lockInfo = '<lockinfo xmlns="DAV:"><lockscope><exclusive/></lockscope><locktype><write/></locktype><owner>client</owner></lockinfo>';

async function setup(env = {}) {
  const app = createTestApp(env);
  const send = (method, path, body, headers) => app.call(method, path, { body, headers, auth });
  const post = (path, body, headers) => send("POST", "/api/" + path, JSON.stringify(body), headers);
  const put = (path, body, headers) => send("PUT", "/dav" + path, body, headers);
  const history = async path => (await send("GET", "/api/versions?path=" + path)).json();
  const code = await app.prepare();
  const init = await post("bootstrap", { password }, { "X-Setup-Code": code });
  assert.equal(init.status, 201);
  return { ...app, code, send, post, put, history };
}

it("serves only the homepage, setup page and their assets directly from the repository root", async () => {
  const routes = JSON.parse(readFileSync(new URL("../_routes.json", import.meta.url), "utf8"));
  assert.deepEqual(routes.include, ["/*"]);
  assert.deepEqual(routes.exclude, ["/", "/index.html", "/setup", "/assets/css/app.css", "/assets/js/home.js", "/assets/js/setup.js"]);
  const { call } = createTestApp({ edav: undefined });
  for (const path of [
    "/README.md", "/functions/_lib/db.js", "/functions/_lib/saxes.js",
    "/tests/helpers.mjs", "/package.json", "/tests/setup.test.mjs", "/functions/[[path]].js",
  ]) {
    assert.equal((await call("GET", path)).status, 404);
  }
  assert.equal((await call("GET", "/dav/")).status, 500);
});

it("enforces locks across DAV and API writes, refresh, expiry and unlock", async () => {
  const { send, put, post, sqlite } = await setup();
  await send("MKCOL", "/dav/dir");
  await put("/dir/file", "original");
  assert.equal((await send("LOCK", "/dav/dir")).status, 400);
  const lock = await send("LOCK", "/dav/dir", lockInfo);
  const token = lock.headers.get("Lock-Token");
  assert.equal(lock.status, 200);
  assert.ok(token);
  assert.doesNotMatch(sqlite.prepare("SELECT details_enc FROM dav_locks").get().details_enc, /\/dir|client/);
  assert.equal((await send("LOCK", "/dav/dir/file", lockInfo)).status, 423);
  assert.equal((await put("/dir/file", "blocked")).status, 423);
  assert.equal((await post("versions/restore", { path: "/dir/file", versionId: 1 })).status, 423);
  assert.equal((await send("UNLOCK", "/dav/dir")).status, 400);
  assert.equal((await send("UNLOCK", "/dav/dir", null, { "Lock-Token": "<other>" })).status, 409);
  assert.equal((await put("/dir/file", "wrong", { If: `(Not ${token})` })).status, 412);
  const headers = { If: `(${token})` };
  assert.equal((await send("LOCK", "/dav/dir", null, headers)).status, 200);
  assert.equal((await put("/dir/file", "updated", headers)).status, 204);
  assert.match(await (await send("PROPFIND", "/dav/dir")).text(), /opaquelocktoken:/);
  sqlite.exec("UPDATE dav_locks SET expires_at = 0");
  assert.equal((await put("/dir/file", "unlocked")).status, 204);
  assert.equal((await put("/dir/file", "expired", headers)).status, 412);
});

it("creates lock-null files atomically and requires child tokens on tree operations", async () => {
  const { send } = await setup();
  await send("MKCOL", "/dav/tree");
  const lock = await send("LOCK", "/dav/tree/new", lockInfo);
  assert.equal(lock.status, 201);
  const token = lock.headers.get("Lock-Token");
  assert.equal(await (await send("GET", "/dav/tree/new")).text(), "");
  assert.equal((await send("DELETE", "/dav/tree")).status, 423);
  assert.equal((await send("COPY", "/dav/tree", null, { Destination: "/dav/copy" })).status, 201);
  assert.equal((await send("DELETE", "/dav/copy")).status, 204);
  assert.equal((await send("DELETE", "/dav/tree", null, { If: `</dav/tree/new> (${token})` })).status, 204);
  assert.equal((await send("UNLOCK", "/dav/tree/new", null, { "Lock-Token": token })).status, 409);
});

it("stores encrypted XML properties, copies them and rejects a protected patch atomically", async () => {
  const { send, put, sqlite } = await setup();
  await put("/a", "one");
  const patch = props => `<D:propertyupdate xmlns:D="DAV:" xmlns:X="urn:test"><D:set><D:prop>${props}</D:prop></D:set></D:propertyupdate>`;
  assert.equal((await send("PROPPATCH", "/dav/a", patch('<X:label a="c">private &amp; <X:b>blue</X:b></X:label>'))).status, 207);
  assert.doesNotMatch(sqlite.prepare("SELECT properties_enc FROM dav_properties").get().properties_enc, /private/);
  const rejected = await send("PROPPATCH", "/dav/a", patch("<X:label>other</X:label><D:getetag/>"));
  const errors = await rejected.text();
  assert.match(errors, /403 Forbidden/);
  assert.match(errors, /424 Failed Dependency/);
  await send("COPY", "/dav/a", null, { Destination: "/dav/b" });
  const query = '<propfind xmlns="DAV:" xmlns:x="urn:test"><prop><x:label/><x:unknown/></prop></propfind>';
  const result = await (await send("PROPFIND", "/dav/b", query)).text();
  assert.match(result, /private &amp; <X:b>blue/);
  assert.match(result, /404 Not Found/);
  assert.doesNotMatch(result, /getetag/);
  assert.equal((await send("PROPPATCH", "/dav/b", "<invalid>")).status, 400);
  assert.equal((await send("PROPFIND", "/dav/b", "<invalid/>")).status, 400);
  assert.equal((await send("PROPPATCH", "/dav/b", patch("<X:label/>").replaceAll("D:set", "D:remove"))).status, 207);
  assert.doesNotMatch(await (await send("PROPFIND", "/dav/b")).text(), /private/);
});

it("handles Depth, Overwrite and destination history for atomic replacement", async () => {
  const { send, put, history, post } = await setup();
  await send("MKCOL", "/dav/d");
  await put("/d/file", "old");
  await put("/tmp", "new");
  const target = { Destination: "/dav/d/file" };
  assert.equal((await send("MOVE", "/dav/tmp", null, { ...target, Overwrite: "bad" })).status, 400);
  assert.equal((await send("MOVE", "/dav/tmp", null, { ...target, Depth: "0" })).status, 400);
  assert.equal((await send("MOVE", "/dav/tmp", null, target)).status, 204);
  const versions = await history("/d/file");
  assert.ok(versions.chainValid);
  assert.equal(versions.versions.length, 2);
  assert.equal((await post("versions/restore", { path: "/d/file", versionId: versions.versions[1].id })).status, 200);
  assert.equal(await (await send("GET", "/dav/d/file")).text(), "old");
  assert.equal((await send("COPY", "/dav/d", null, { Destination: "/dav/x", Depth: "0" })).status, 201);
  assert.equal((await send("GET", "/dav/x/file")).status, 404);
  assert.equal((await send("DELETE", "/dav/d", null, { Depth: "0" })).status, 400);
  assert.equal((await send("COPY", "/dav/d", null, { Destination: "/dav/d/../x" })).status, 400);
});

it("checks both quotas on restore and restores only members of that deletion", async () => {
  const { post, put, send, env } = await setup({ MAX_TOTAL_BYTES: 8, MAX_FILES: 2 });
  await send("MKCOL", "/dav/dir");
  await put("/dir/x", "12345678");
  await put("/dir/x", "a");
  await put("/dir/y", "b");
  const restore = () => post("versions/restore", { path: "/dir/x", versionId: 1 });
  assert.equal((await restore()).status, 507);
  await send("DELETE", "/dav/dir/y");
  await send("DELETE", "/dav/dir");
  await put("/other", "12345678");
  const tree = () => post("trash/restore", { path: "/dir", recursive: true });
  assert.equal((await tree()).status, 507);
  assert.equal((await send("PROPFIND", "/dav/dir")).status, 404);
  env.MAX_TOTAL_BYTES = 20;
  env.MAX_FILES = 1;
  assert.equal((await tree()).status, 507);
  env.MAX_FILES = 2;
  assert.equal((await (await tree()).json()).restored, 2);
  assert.equal((await send("GET", "/dav/dir/y")).status, 404);
  env.MAX_FILE_BYTES = 4;
  assert.equal((await restore()).status, 413);
});

it("refuses to restore broken history or sweep data for unreadable live manifests", async () => {
  const { put, post, sqlite } = await setup();
  await put("/file", new Uint8Array(1_200_000));
  sqlite.exec("UPDATE versions SET size = 42");
  assert.equal((await post("versions/restore", { path: "/file", versionId: 1 })).status, 409);
  sqlite.exec("UPDATE blobs SET created_at = 0; UPDATE blobs SET data = X'1234' WHERE is_manifest = 1");
  const gc = () => post("gc", { dryRun: false, graceDays: 0, keepVersions: 0 });
  assert.equal((await gc()).status, 409);
  assert.equal(sqlite.prepare("SELECT count(*) AS n FROM blobs").get().n, 3);
  sqlite.exec("DELETE FROM blobs WHERE is_manifest = 1");
  assert.equal((await gc()).status, 409);
  assert.equal(sqlite.prepare("SELECT count(*) AS n FROM blobs").get().n, 2);
});

it("reads only requested chunks, honors If-Range and returns empty HEAD errors", async () => {
  const { put, send, queryLog } = await setup();
  const data = new Uint8Array(2_200_000).fill(65);
  const etag = (await put("/large", data)).headers.get("ETag");
  queryLog.length = 0;
  const range = await send("GET", "/dav/large", null, { Range: "bytes=-3", "If-Range": etag });
  assert.equal(await range.text(), "AAA");
  assert.equal(queryLog.filter(q => q.includes("FROM blobs")).length, 2);
  queryLog.length = 0;
  assert.equal((await send("GET", "/dav/large", null, { Range: "bytes=9999999-" })).status, 416);
  assert.ok(!queryLog.some(q => q.includes("FROM blobs")));
  const full = await send("GET", "/dav/large", null, { Range: "bytes=-3", "If-Range": '"old"' });
  assert.equal(full.status, 200);
  assert.equal((await full.arrayBuffer()).byteLength, data.length);
  for (const method of ["GET", "DELETE", "HEAD"]) {
    assert.equal((await send(method, "/dav/large", null, { "If-Match": '"old"' })).status, 412);
  }
  assert.equal((await send("HEAD", "/dav/missing")).body, null);
});

it("rejects ambiguous API arguments and stops reading oversized bodies", async () => {
  const { put, post, send } = await setup({ MAX_FILE_BYTES: 5 });
  for (const args of [{ dryRun: "false" }, { keepVersions: 1.2 }, { graceDays: -1 }]) {
    assert.equal((await post("gc", args)).status, 400);
  }
  assert.equal((await post("trash/restore", { path: "/x", recursive: "false" })).status, 400);
  assert.equal((await send("POST", "/api/gc", " ".repeat(65537))).status, 413);
  assert.equal((await send("MKCOL", "/dav/x", "some body")).status, 415);
  assert.equal((await put("/x", "data", { "Content-Length": "2" })).status, 400);
  assert.equal((await put("/x", "data", { "Content-Range": "bytes 0-3/6" })).status, 400);
  assert.equal((await put("/a%01b", "x")).status, 400);
  let cancelled = false;
  const body = new ReadableStream({
    pull(controller) { controller.enqueue(new Uint8Array(3)); },
    cancel() { cancelled = true; },
  });
  await assert.rejects(readBody({ headers: new Headers(), body }, 5), { status: 413 });
  assert.ok(cancelled);
});

it("rechecks write conditions and quotas on simultaneous commits", async () => {
  const { put, send, history } = await setup({ MAX_FILES: 1 });
  const created = await Promise.all([put("/x", "one"), put("/y", "two")]);
  assert.deepEqual(created.map(r => r.status).sort(), [201, 507]);
  const path = created[0].status === 201 ? "/x" : "/y";
  const etag = (await send("HEAD", "/dav" + path)).headers.get("ETag");
  const updates = await Promise.all(["three", "four"].map(data => put(path, data, { "If-Match": etag })));
  assert.deepEqual(updates.map(r => r.status).sort(), [204, 412]);
  const writes = await Promise.all([put(path, "a"), put(path, "b"), put(path, "c")]);
  assert.ok(writes.every(r => r.status === 204));
  const result = await history(path);
  assert.equal(result.versions.length, 5);
  assert.equal(result.chainValid, true);
});

it("rejects a stale write when a password change commits first", async () => {
  const { DB, put, post, call } = await setup();
  const newPassword = "rotated-test-password";
  const batch = DB.batch;
  DB.batch = async statements => {
    DB.batch = batch;
    assert.equal((await post("password", { newPassword })).status, 200);
    return batch(statements);
  };
  assert.equal((await put("/stale", "data")).status, 401);
  const result = await call("GET", "/dav/stale", { auth: basicAuthHeader(username, newPassword) });
  assert.equal(result.status, 404);
});

it("retries a stale sweep when an upload has reused an orphan", async () => {
  const { put, post, send, DB, sqlite } = await setup();
  await put("/old", "content");
  await send("DELETE", "/dav/old");
  sqlite.exec("UPDATE blobs SET created_at = 0; UPDATE entries SET deleted_at = 1");
  const batch = DB.batch;
  DB.batch = async statements => {
    DB.batch = batch;
    assert.equal((await put("/new", "content")).status, 201);
    return batch(statements);
  };
  const gc = await post("gc", { dryRun: false, keepVersions: 0, graceDays: 0, trashDays: 0 });
  assert.equal((await gc.json()).deleted, 0);
  assert.equal(await (await send("GET", "/dav/new")).text(), "content");
});

it("initializes an empty database once under concurrent bootstrap requests", async () => {
  const { call, sqlite, queryLog, prepare } = createTestApp();
  assert.equal((await call("GET", "/api/trash", { auth })).status, 503);
  assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM sqlite_schema").get().n, 0);
  const code = await prepare();
  const init = password => call("POST", "/api/bootstrap", {
    headers: { "X-Setup-Code": code },
    body: JSON.stringify({ password }),
  });
  const candidates = [password, "b".repeat(32)];
  const responses = await Promise.all(candidates.map(init));
  assert.deepEqual(responses.map(r => r.status).sort(), [201, 409]);
  const winner = await responses.find(r => r.status === 201).json();
  assert.deepEqual(sqlite.prepare("SELECT username FROM users").all().map(row => row.username), [winner.username]);
  queryLog.length = 0;
  const account = basicAuthHeader(winner.username, candidates[responses.findIndex(r => r.status === 201)]);
  assert.equal((await call("PROPFIND", "/dav/", { auth: account })).status, 207);
  assert.ok(!queryLog.some(sql => /CREATE /i.test(sql)));
});

it("rolls back account creation and link deletion together on failure", async () => {
  const { DB, sqlite, call, prepare } = createTestApp();
  const code = await prepare();
  const init = () => call("POST", "/api/bootstrap", {
    headers: { "X-Setup-Code": code },
    body: JSON.stringify({ password }),
  });
  const batch = DB.batch;
  DB.batch = statements => batch([...statements, DB.prepare("INSERT INTO users DEFAULT VALUES")]);
  assert.equal((await init()).status, 500);
  assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM users").get().n, 0);
  assert.equal(sqlite.prepare("SELECT link FROM setup").get().link.endsWith(code), true);
  assert.equal(sqlite.prepare("SELECT 1 FROM sqlite_schema WHERE name='entries'").get(), undefined);
  DB.batch = batch;
  assert.equal((await init()).status, 201);
});

it("preserves the account, revision and file on repeated bootstrap", async () => {
  const { sqlite, put, send, post, code } = await setup();
  assert.equal((await put("/x", "contents")).status, 201);
  const before = sqlite.prepare("SELECT * FROM users").get();
  assert.ok(before.revision > 0);
  const retry = await post("bootstrap", { password }, { "X-Setup-Code": code });
  assert.equal(retry.status, 409);
  assert.deepEqual(sqlite.prepare("SELECT * FROM users").get(), before);
  assert.equal(await (await send("GET", "/dav/x")).text(), "contents");
});

it("rolls back a failed version append together with its entry and revision", async () => {
  const { sqlite, put, history, send } = await setup();
  await put("/f", "original");
  const revision = sqlite.prepare("SELECT revision FROM users").get().revision;
  sqlite.exec("CREATE TRIGGER stop_insert BEFORE INSERT ON versions BEGIN SELECT RAISE(ABORT, 'test'); END");
  assert.equal((await put("/f", "lost")).status, 500);
  assert.equal(sqlite.prepare("SELECT revision FROM users").get().revision, revision);
  assert.equal(await (await send("GET", "/dav/f")).text(), "original");
  assert.equal((await history("/f")).versions.length, 1);
});

it("lets Tampermonkey create, upload and retrieve a WebDAV backup with Basic auth", async () => {
  const { call, send } = await setup();
  const headers = { Origin: "chrome-extension://dhdgffkkebhmkfjojejmpbldmpobfkfo" };
  const dir = "/dav/Tampermonkey/";
  const file = dir + "backup.zip";
  assert.equal((await send("OPTIONS", "/dav/", null, headers)).status, 204);
  assert.equal((await send("PROPFIND", dir, null, { ...headers, Depth: "0" })).status, 404);
  assert.equal((await call("MKCOL", dir, { headers })).status, 401);
  assert.equal((await send("MKCOL", dir, null, headers)).status, 201);
  const invalid = basicAuthHeader(username, "wrong-password");
  assert.equal((await call("PUT", file, { headers, auth: invalid, body: "bad" })).status, 401);
  assert.equal((await send("PUT", file, "backup", headers)).status, 201);
  const list = await send("PROPFIND", dir, null, { ...headers, Depth: "1" });
  assert.equal(list.status, 207);
  assert.ok((await list.text()).includes(file));
  assert.equal(await (await send("GET", file, null, headers)).text(), "backup");
  const edge = { Origin: "chrome-extension://iikmkjmpaadaobahmlepeloendndfphd" };
  assert.equal((await send("DELETE", file, null, edge)).status, 204);
});

it("keeps the extension exception limited to known origins and WebDAV", async () => {
  const { post, put } = await setup();
  const Origin = "chrome-extension://dhdgffkkebhmkfjojejmpbldmpobfkfo";
  for (const path of ["setup", "bootstrap", "password"]) {
    assert.equal((await post(path, {}, { Origin })).status, 403);
  }
  for (const other of ["null", Origin + ".example", "chrome-extension://" + "a".repeat(32)]) {
    assert.equal((await put("/blocked", "data", { Origin: other })).status, 403);
  }
});

it("rejects cross-origin writes while allowing same-origin clients and UTF-8 paths", async () => {
  const { origin, put, send } = await setup();
  const path = "/" + encodeURIComponent("笔记 & #1");
  assert.equal((await put(path, "value", { Origin: "https://other.example" })).status, 403);
  assert.equal((await put(path, "value", { Origin: origin })).status, 201);
  const listing = await send("PROPFIND", "/dav/", '<propfind xmlns="DAV:"><allprop/><include><missing/></include></propfind>');
  const xml = await listing.text();
  assert.match(xml, /笔记 &amp; #1/);
  assert.ok(xml.includes(path));
  assert.match(xml, /404 Not Found/);
  assert.equal((await send("PROPFIND", "/dav/", '<propfind xmlns="DAV:"><propname/><allprop/></propfind>')).status, 400);
});

it("recognizes the Opera and Chrome/Edge Beta Tampermonkey store origins", async () => {
  const { call, put, post } = await setup();
  for (const id of [
    "mfdhdgbonjidekjkjmjaneanmdmpmidf",
    "gcalenpjmijncebpfijmoaglllgpjagf",
    "fcmfnpggmnlmfebfghbfnillijihnkoh",
  ]) {
    const headers = { Origin: "chrome-extension://" + id };
    assert.equal((await call("PUT", "/dav/backup", { headers })).status, 401);
    assert.equal((await put("/" + id, "data", headers)).status, 201);
    assert.equal((await post("setup", {}, headers)).status, 403);
  }
});

it("allows only explicitly listed extra extension origins to write to WebDAV", async () => {
  const firefox = "moz-extension://0431242b-9998-4678-930d-030d0e97a421";
  const safari = "safari-web-extension://43BD3832-8A56-43B9-944E-1430A14E4719";
  const chrome = "chrome-extension://" + "a".repeat(32);
  const { call, send, post, put, env } = await setup();
  const headers = { Origin: firefox };
  assert.equal((await put("/backup.zip", "data", headers)).status, 403);
  assert.equal((await put("/backup.zip", "data", { Origin: safari })).status, 403);
  const invalid = ["null", "*", "https://other.example", firefox + ".example", safari + "/path"];
  env.DAV_EXTENSION_ORIGINS = [chrome, firefox, safari.toLowerCase() + "/", ...invalid].join(", ");
  assert.equal((await call("MKCOL", "/dav/sync/", { headers })).status, 401);
  assert.equal((await send("MKCOL", "/dav/sync/", null, headers)).status, 201);
  assert.equal((await put("/sync/backup.zip", "data", headers)).status, 201);
  assert.equal((await put("/sync/backup.zip", "update", { Origin: chrome })).status, 204);
  assert.equal((await put("/sync/backup.zip", "safari", { Origin: safari })).status, 204);
  assert.equal((await post("password", {}, headers)).status, 403);
  assert.equal((await post("bootstrap", {}, { Origin: safari })).status, 403);
  for (const Origin of [...invalid, firefox.slice(0, -1) + "0", firefox.replace("moz", "safari-web")]) {
    assert.equal((await put("/blocked", "data", { Origin })).status, 403);
  }
  env.DAV_EXTENSION_ORIGINS = "*";
  assert.equal((await put("/sync/backup.zip", "blocked", headers)).status, 403);
});
