import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { onRequest } from "../functions/[[path]].js";
import { basicAuthHeader, createMockD1, SETUP_CODE } from "./helpers.mjs";

const password = "P".repeat(32);
function init(handler, env, code, value = password) {
  const request = new Request("https://edav.pages.dev/api/bootstrap", {
    method: "POST", headers: { "X-Setup-Code": code }, body: JSON.stringify({ password: value }),
  });
  return handler({ request, env });
}

it("loads without a build, rejects missing or KV bindings and keeps setup disabled", async () => {
  for (const env of [{}, { edav: { get() {}, put() {} } }]) {
    const res = await init(onRequest, env, SETUP_CODE);
    assert.equal(res.status, 500);
    assert.equal((await res.json()).code, "missing_db");
  }
  const { DB, queryLog } = createMockD1();
  const res = await init(onRequest, { edav: DB }, SETUP_CODE);
  assert.equal(res.status, 503);
  assert.equal((await res.json()).code, "missing_build");
  assert.deepEqual(queryLog, []);
});

it("issues distinct deployment links and keeps existing accounts accessible without a build", async t => {
  const cwd = mkdtempSync(join(tmpdir(), "edav-build-"));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  cpSync(new URL("../functions/_lib", import.meta.url), join(cwd, "functions/_lib"), { recursive: true });
  cpSync(new URL("../package.json", import.meta.url), join(cwd, "package.json"));
  const script = fileURLToPath(new URL("../scripts/build.mjs", import.meta.url));
  const generated = join(cwd, "functions/api/bootstrap.js");
  async function build(id) {
    const start = Date.now();
    const origin = "https://" + id + ".edav.pages.dev";
    const log = execFileSync(process.execPath, [script], {
      cwd, env: { CF_PAGES_URL: origin + "/" }, encoding: "utf8",
    });
    const link = new URL(log.match(/访问 ([^ ]+) 完成初始化/)[1]);
    assert.equal(link.origin, origin);
    assert.equal(link.pathname, "/setup");
    assert.equal(link.search, "");
    const code = link.hash.slice(1);
    assert.match(code, /^[A-Za-z0-9_-]{43}$/);
    assert.ok(!readFileSync(generated, "utf8").includes(code));
    const { onRequest: handler } = await import(pathToFileURL(generated).href + "?" + id);
    return { code, handler, start, end: Date.now() };
  }

  const { DB } = createMockD1();
  const other = createMockD1();
  const env = { edav: DB, DB: other.DB };
  const first = await build("11111111");
  const next = await build("22222222");
  assert.notEqual(first.code, next.code);
  assert.equal((await init(next.handler, env, first.code)).status, 403);
  assert.equal((await init(first.handler, env, first.code)).status, 201);
  assert.equal((await init(next.handler, env, next.code, "N".repeat(32))).status, 409);
  assert.equal((await init(first.handler, env, first.code)).status, 409);
  assert.deepEqual(other.queryLog, []);
  for (const bindings of [{ edav: DB }, { DB }]) {
    const request = new Request("https://edav.pages.dev/dav/", {
      method: "PROPFIND", headers: { Authorization: basicAuthHeader("admin", password) },
    });
    assert.equal((await onRequest({ request, env: bindings })).status, 207);
  }
  const clock = t.mock.method(Date, "now", () => next.start + 86400000 - 1);
  assert.equal((await init(next.handler, env, next.code)).status, 409);
  clock.mock.mockImplementation(() => next.end + 86400000);
  assert.equal((await init(next.handler, env, next.code)).status, 410);
});
