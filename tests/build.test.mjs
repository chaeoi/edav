import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { basicAuthHeader, createTestApp } from "./helpers.mjs";

it("issues distinct build links that cannot replace an existing account across deployments", async t => {
  const cwd = mkdtempSync(join(tmpdir(), "edav-build-"));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  mkdirSync(join(cwd, "functions/_lib"), { recursive: true });
  const script = fileURLToPath(new URL("../scripts/build.mjs", import.meta.url));
  const generated = join(cwd, "functions/_lib/setup.generated.js");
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
    const { default: setup } = await import(pathToFileURL(generated).href + "?" + id);
    assert.ok(setup.expiresAt >= start + 86400000 && setup.expiresAt <= Date.now() + 86400000);
    return { code, setup };
  }

  const { call } = createTestApp();
  const init = ({ code, setup }, password) => call("POST", "/api/bootstrap", {
    setup, headers: { "X-Setup-Code": code }, body: JSON.stringify({ password }),
  });
  const first = await build("11111111");
  const next = await build("22222222");
  assert.notEqual(first.code, next.code);
  const password = "P".repeat(32);
  assert.equal((await init({ ...next, code: first.code }, password)).status, 403);
  assert.equal((await init(first, password)).status, 201);
  assert.equal((await init(next, "N".repeat(32))).status, 409);
  assert.equal((await init(first, password)).status, 409);
  const auth = basicAuthHeader("admin", password);
  assert.equal((await call("PROPFIND", "/dav/", { auth })).status, 207);
});
