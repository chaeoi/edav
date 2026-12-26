import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { basicAuthHeader, SETUP_CODE, setupLink, createTestApp } from "./helpers.mjs";

const USER = "admin";
const PASS = "A".repeat(32);
const AUTH = basicAuthHeader(USER, PASS);

async function bootstrapDefault(app, password = PASS) {
  const res = await app.call("POST", "/api/bootstrap", {
    headers: { "Content-Type": "application/json", "X-Setup-Code": SETUP_CODE },
    body: JSON.stringify({ password }),
  });
  assert.equal(res.status, 201);
}

describe("edav bootstrap, auth, and security boundaries", () => {
  it("enforces HTTPS on non-localhost hosts and allows localhost HTTP", async () => {
    const app = createTestApp();
    const httpRemote = await app.call("GET", "/dav/", { host: "http://dav.example.com" });
    assert.equal(httpRemote.status, 400);

    const httpLocal = await app.call("GET", "/dav/", { host: "http://localhost:8788" });
    assert.equal(httpLocal.status, 401);
  });

  it("requires a current deployment link and rejects cross-origin initialization", async () => {
    const app = createTestApp();
    const init = (code, setup, headers = {}) => app.call("POST", "/api/bootstrap", {
      headers: { "X-Setup-Code": code, ...headers },
      body: JSON.stringify({ password: PASS }), setup,
    });
    assert.equal((await app.call("GET", "/api/bootstrap")).status, 405);
    assert.equal((await init(SETUP_CODE, null)).status, 403);
    assert.equal((await init("")).status, 403);
    assert.equal((await init("B".repeat(43))).status, 403);
    assert.equal((await init(SETUP_CODE, { ...setupLink, expiresAt: 0 })).status, 410);
    assert.equal((await init(SETUP_CODE, setupLink, { Origin: "https://other.example" })).status, 403);
    assert.deepEqual(app.queryLog, []);
  });

  it("creates only admin once without returning or storing the password", async () => {
    const app = createTestApp();
    const init = password => app.call("POST", "/api/bootstrap", {
      headers: { "X-Setup-Code": SETUP_CODE },
      body: JSON.stringify({ username: "ignored", password }),
    });
    for (const bad of ["short", null, " ".repeat(32), "A".repeat(33)]) {
      assert.equal((await init(bad)).status, 400);
    }
    assert.deepEqual(app.queryLog, []);
    const res = await init(PASS);
    assert.equal(res.status, 201);
    assert.equal(res.headers.get("Cache-Control"), "no-store");
    assert.deepEqual(await res.json(), { ok: true, username: "admin" });
    assert.equal(JSON.stringify(app.sqlite.prepare("SELECT * FROM users").get()).includes(PASS), false);
    assert.equal((await init("B".repeat(32))).status, 409);
  });

  it("rejects wrong passwords and supports password rotation without touching files", async () => {
    const app = createTestApp();
    await bootstrapDefault(app);

    const bad = await app.call("PROPFIND", "/dav/", {
      auth: basicAuthHeader(USER, "wrong-password-12345678"),
    });
    assert.equal(bad.status, 401);

    assert.equal((await app.call("PUT", "/dav/note.txt", { auth: AUTH, body: "hello" })).status, 201);

    const newPass = "N3w-Sup3r-Str0ng-P@ssw0rd-99!";
    const rot = await app.call("POST", "/api/password", {
      auth: AUTH,
      body: JSON.stringify({ newPassword: newPass }),
    });
    assert.equal(rot.status, 200);

    // Old password stops working
    assert.equal((await app.call("GET", "/dav/note.txt", { auth: AUTH })).status, 401);

    // New password decrypts existing file
    const newAuth = basicAuthHeader(USER, newPass);
    const got = await app.call("GET", "/dav/note.txt", { auth: newAuth });
    assert.equal(got.status, 200);
    assert.equal(await got.text(), "hello");
  });

  it("rejects invalid paths, traversal, and /dav prefix confusion", async () => {
    const app = createTestApp();
    await bootstrapDefault(app);

    assert.equal((await app.call("GET", "/david/secret", { auth: AUTH })).status, 404);
    assert.equal((await app.call("GET", "/dav/%ZZ", { auth: AUTH })).status, 400);
    assert.equal((await app.call("GET", "/dav/a%2f..%2fb", { auth: AUTH })).status, 400);
    assert.equal((await app.call("GET", "/api/versions?path=/a/../b", { auth: AUTH })).status, 400);

    // Double slashes and dot segments normalize cleanly
    assert.equal((await app.call("MKCOL", "/dav//dir/./", { auth: AUTH })).status, 201);
    assert.equal((await app.call("PUT", "/dav//dir//./a.txt", { auth: AUTH, body: "ok" })).status, 201);
    const got = await app.call("GET", "/dav/dir/a.txt", { auth: AUTH });
    assert.equal(got.status, 200);
    assert.equal(await got.text(), "ok");
  });
});

describe("edav WebDAV operations, preconditions, and ranges", () => {
  it("supports full CRUD, dedup, ciphertext-at-rest, and zero-blob-read HEAD", async () => {
    const app = createTestApp();
    await bootstrapDefault(app);

    const opt = await app.call("OPTIONS", "/dav/", { auth: AUTH });
    assert.equal(opt.status, 204);
    assert.equal(opt.headers.get("DAV"), "1, 2");

    assert.equal((await app.call("MKCOL", "/dav/configs", { auth: AUTH })).status, 201);
    assert.equal((await app.call("MKCOL", "/dav/configs", { auth: AUTH })).status, 405);
    assert.equal((await app.call("MKCOL", "/dav/missing/sub", { auth: AUTH })).status, 409);

    const payload = '{"node":"top-secret-endpoint"}';
    const put1 = await app.call("PUT", "/dav/configs/v2ray.json", { auth: AUTH, body: payload });
    assert.equal(put1.status, 201);
    const etag = put1.headers.get("ETag");
    assert.ok(etag);

    // Dedup: identical content produces only 1 blob row
    const put2 = await app.call("PUT", "/dav/configs/copy.json", { auth: AUTH, body: payload });
    assert.equal(put2.status, 201);
    assert.equal(put2.headers.get("ETag"), etag);
    const blobCount = app.sqlite.prepare("SELECT COUNT(*) AS c FROM blobs").get().c;
    assert.equal(blobCount, 1);

    // Verify storage contains no plaintext path or payload
    const entriesDump = JSON.stringify(app.sqlite.prepare("SELECT path_enc FROM entries").all());
    const blobRow = app.sqlite.prepare("SELECT data FROM blobs").get();
    const blobText = Buffer.from(blobRow.data).toString("latin1");
    assert.ok(!entriesDump.includes("v2ray"));
    assert.ok(!blobText.includes("top-secret-endpoint"));

    // HEAD must NOT query the blobs table
    app.queryLog.length = 0;
    const head = await app.call("HEAD", "/dav/configs/v2ray.json", { auth: AUTH });
    assert.equal(head.status, 200);
    assert.equal(head.headers.get("Content-Length"), String(Buffer.byteLength(payload)));
    assert.equal(head.headers.get("ETag"), etag);
    assert.ok(!app.queryLog.some((sql) => sql.includes("FROM blobs")));

    // Conditional GET 304
    const notMod = await app.call("GET", "/dav/configs/v2ray.json", {
      auth: AUTH,
      headers: { "If-None-Match": etag },
    });
    assert.equal(notMod.status, 304);

    const lock = await app.call("LOCK", "/dav/configs/v2ray.json", {
      auth: AUTH,
      body: '<lockinfo xmlns="DAV:"><lockscope><exclusive/></lockscope><locktype><write/></locktype></lockinfo>',
    });
    assert.equal(lock.status, 200);
    const token = lock.headers.get("Lock-Token");
    assert.ok(token);
    const patch = await app.call("PROPPATCH", "/dav/configs/v2ray.json", {
      auth: AUTH, headers: { If: `(${token})` },
      body: '<propertyupdate xmlns="DAV:"><set><prop><color xmlns="urn:test">blue</color></prop></set></propertyupdate>',
    });
    assert.equal(patch.status, 207);
    assert.match(await patch.text(), /200 OK/);
    const unlock = await app.call("UNLOCK", "/dav/configs/v2ray.json", {
      auth: AUTH, headers: { "Lock-Token": token },
    });
    assert.equal(unlock.status, 204);
  });

  it("enforces If-Match, If-None-Match on PUT and RFC 9110 Range on GET", async () => {
    const app = createTestApp();
    await bootstrapDefault(app);

    // If-Match on non-existent resource MUST fail with 412
    const putMissing = await app.call("PUT", "/dav/lock.txt", {
      auth: AUTH,
      headers: { "If-Match": '"nonexistent"' },
      body: "a",
    });
    assert.equal(putMissing.status, 412);

    const created = await app.call("PUT", "/dav/lock.txt", { auth: AUTH, body: "0123456789" });
    assert.equal(created.status, 201);
    const etag = created.headers.get("ETag");

    // If-None-Match: * prevents overwrite
    assert.equal(
      (
        await app.call("PUT", "/dav/lock.txt", {
          auth: AUTH,
          headers: { "If-None-Match": "*" },
          body: "overwrite",
        })
      ).status,
      412,
    );

    // Wrong If-Match rejected; matching If-Match succeeds
    assert.equal(
      (
        await app.call("PUT", "/dav/lock.txt", {
          auth: AUTH,
          headers: { "If-Match": '"wrong"' },
          body: "overwrite",
        })
      ).status,
      412,
    );
    assert.equal(
      (
        await app.call("PUT", "/dav/lock.txt", {
          auth: AUTH,
          headers: { "If-Match": etag },
          body: "abcdefghij",
        })
      ).status,
      204,
    );

    // Range requests: middle, open-ended, suffix, unsatisfiable
    const r1 = await app.call("GET", "/dav/lock.txt", {
      auth: AUTH,
      headers: { Range: "bytes=2-5" },
    });
    assert.equal(r1.status, 206);
    assert.equal(r1.headers.get("Content-Range"), "bytes 2-5/10");
    assert.equal(await r1.text(), "cdef");

    const r2 = await app.call("GET", "/dav/lock.txt", {
      auth: AUTH,
      headers: { Range: "bytes=7-" },
    });
    assert.equal(r2.status, 206);
    assert.equal(await r2.text(), "hij");

    const r3 = await app.call("GET", "/dav/lock.txt", {
      auth: AUTH,
      headers: { Range: "bytes=-3" },
    });
    assert.equal(r3.status, 206);
    assert.equal(await r3.text(), "hij");

    const r4 = await app.call("GET", "/dav/lock.txt", {
      auth: AUTH,
      headers: { Range: "bytes=99-100" },
    });
    assert.equal(r4.status, 416);
    assert.equal(r4.headers.get("Content-Range"), "bytes */10");
  });

  it("handles PROPFIND Depth 0/1/infinity and indexed directory listing", async () => {
    const app = createTestApp();
    await bootstrapDefault(app);

    assert.equal((await app.call("MKCOL", "/dav/a", { auth: AUTH })).status, 201);
    assert.equal((await app.call("MKCOL", "/dav/a/sub", { auth: AUTH })).status, 201);
    assert.equal((await app.call("PUT", "/dav/a/top.txt", { auth: AUTH, body: "1" })).status, 201);
    assert.equal((await app.call("PUT", "/dav/a/sub/deep.txt", { auth: AUTH, body: "2" })).status, 201);

    const depth0 = await app.call("PROPFIND", "/dav/a/", { auth: AUTH, headers: { Depth: "0" } });
    assert.equal(depth0.status, 207);
    const xml0 = await depth0.text();
    assert.ok(xml0.includes("/dav/a/"));
    assert.ok(!xml0.includes("top.txt"));

    const depth1 = await app.call("PROPFIND", "/dav/a/", { auth: AUTH, headers: { Depth: "1" } });
    assert.equal(depth1.status, 207);
    const xml1 = await depth1.text();
    assert.ok(xml1.includes("top.txt"));
    assert.ok(xml1.includes("/dav/a/sub/"));
    assert.ok(!xml1.includes("deep.txt"));

    const depthInf = await app.call("PROPFIND", "/dav/a/", {
      auth: AUTH,
      headers: { Depth: "infinity" },
    });
    assert.equal(depthInf.status, 403);

    // Root PROPFIND includes quota
    const rootProp = await app.call("PROPFIND", "/dav/", { auth: AUTH, headers: { Depth: "0" } });
    const rootXml = await rootProp.text();
    assert.ok(rootXml.includes("<D:quota-used-bytes>2</D:quota-used-bytes>"));
  });

  it("handles MOVE and COPY of directory trees, overlap guards, and COPY quotas", async () => {
    const app = createTestApp({ MAX_TOTAL_BYTES: "20", MAX_FILES: "3" });
    await bootstrapDefault(app);

    assert.equal((await app.call("MKCOL", "/dav/src", { auth: AUTH })).status, 201);
    assert.equal((await app.call("MKCOL", "/dav/src/inner", { auth: AUTH })).status, 201);
    assert.equal((await app.call("PUT", "/dav/src/inner/f.txt", { auth: AUTH, body: "1234567890" })).status, 201);

    // Moving into itself is rejected (403)
    const selfMove = await app.call("MOVE", "/dav/src", {
      auth: AUTH,
      headers: { Destination: `${app.origin}/dav/src/inner/loop` },
    });
    assert.equal(selfMove.status, 403);

    // Cross-origin Destination rejected (400)
    const crossOrigin = await app.call("MOVE", "/dav/src", {
      auth: AUTH,
      headers: { Destination: "https://evil.example/dav/dst" },
    });
    assert.equal(crossOrigin.status, 400);

    // COPY directory tree succeeds (10 + 10 = 20 <= 20)
    const cp = await app.call("COPY", "/dav/src", {
      auth: AUTH,
      headers: { Destination: `${app.origin}/dav/dst` },
    });
    assert.equal(cp.status, 201);
    assert.equal(await (await app.call("GET", "/dav/dst/inner/f.txt", { auth: AUTH })).text(), "1234567890");

    // Second COPY exceeds quota (30 > 20 -> 507)
    const cpOver = await app.call("COPY", "/dav/src", {
      auth: AUTH,
      headers: { Destination: `${app.origin}/dav/dst2` },
    });
    assert.equal(cpOver.status, 507);

    // Overwrite: F blocked (412)
    const noOverwrite = await app.call("MOVE", "/dav/src", {
      auth: AUTH,
      headers: { Destination: `${app.origin}/dav/dst`, Overwrite: "F" },
    });
    assert.equal(noOverwrite.status, 412);

    // Overwrite: T succeeds (204) and removes source tree
    const moveOk = await app.call("MOVE", "/dav/src", {
      auth: AUTH,
      headers: { Destination: `${app.origin}/dav/dst`, Overwrite: "T" },
    });
    assert.equal(moveOk.status, 204);
    assert.equal((await app.call("GET", "/dav/src/inner/f.txt", { auth: AUTH })).status, 404);
    assert.equal(await (await app.call("GET", "/dav/dst/inner/f.txt", { auth: AUTH })).text(), "1234567890");
  });
});

describe("edav Pure D1 chunked large files, versions, trash, and GC", () => {
  it("stores >1MB files as manifest + chunks in D1, roundtrips bytes, and detects AAD tampering", async () => {
    const app = createTestApp();
    await bootstrapDefault(app);

    // 2.3 MB random binary -> 3 chunks (1MB + 1MB + 0.3MB) + 1 manifest = 4 blob rows
    const size = 2_300_000;
    const big = new Uint8Array(size);
    for (let i = 0; i < size; i += 65536) {
      crypto.getRandomValues(big.subarray(i, Math.min(i + 65536, size)));
    }

    const put = await app.call("PUT", "/dav/big.bin", { auth: AUTH, body: big });
    assert.equal(put.status, 201);

    const blobRows = app.sqlite.prepare("SELECT is_manifest FROM blobs").all();
    assert.equal(blobRows.length, 4);
    assert.equal(blobRows.filter((r) => r.is_manifest === 1).length, 1);

    // Full GET roundtrip
    const got = await app.call("GET", "/dav/big.bin", { auth: AUTH });
    assert.equal(got.status, 200);
    const out = new Uint8Array(await got.arrayBuffer());
    assert.equal(out.length, big.length);
    assert.deepEqual(out, big);

    // Range read spanning chunk boundary
    const sliceRes = await app.call("GET", "/dav/big.bin", {
      auth: AUTH,
      headers: { Range: "bytes=999990-1000010" },
    });
    assert.equal(sliceRes.status, 206);
    const sliceBytes = new Uint8Array(await sliceRes.arrayBuffer());
    assert.deepEqual(sliceBytes, big.subarray(999990, 1000011));

    // Tampering both entries.chunked and blobs.is_manifest is still caught by AES-GCM AAD
    app.sqlite.prepare("UPDATE entries SET chunked = 0").run();
    app.sqlite.prepare("UPDATE blobs SET is_manifest = 0").run();
    const tampered = await app.call("GET", "/dav/big.bin", { auth: AUTH });
    assert.equal(tampered.status, 500);
  });

  it("verifies version hash chain, supports rollback, and preserves chunked version blobs during GC", async () => {
    const app = createTestApp();
    await bootstrapDefault(app);

    // Upload v1 (chunked 1.2 MB) and overwrite with v2 (small)
    const v1Data = new Uint8Array(1_200_000).fill(0x41);
    assert.equal((await app.call("PUT", "/dav/data.bin", { auth: AUTH, body: v1Data })).status, 201);
    assert.equal((await app.call("PUT", "/dav/data.bin", { auth: AUTH, body: "v2-small" })).status, 204);

    // Backdate all blobs past grace period so GC would delete anything unmarked
    const oldTime = Date.now() - 30 * 86_400_000;
    app.sqlite.prepare("UPDATE blobs SET created_at = ?").run(oldTime);

    // Insert an old orphan blob + a fresh in-flight orphan blob
    app.sqlite
      .prepare(
        "INSERT INTO blobs (username, blob_id, is_manifest, nonce, data, size, created_at) VALUES (?,?,?,?,?,?,?)",
      )
      .run(USER, "orphan-old", 0, Buffer.alloc(12), Buffer.alloc(16), 100, oldTime);
    app.sqlite
      .prepare(
        "INSERT INTO blobs (username, blob_id, is_manifest, nonce, data, size, created_at) VALUES (?,?,?,?,?,?,?)",
      )
      .run(USER, "orphan-fresh", 0, Buffer.alloc(12), Buffer.alloc(16), 200, Date.now());

    // GC dryRun=false with keepVersions=2 must:
    //  - keep v1 manifest + its 2 chunks (historical chunked version!)
    //  - keep v2 blob
    //  - skip orphan-fresh (within graceDays=7)
    //  - delete ONLY orphan-old
    const gcRes = await app.call("POST", "/api/gc", {
      auth: AUTH,
      body: JSON.stringify({ dryRun: false, graceDays: 7, keepVersions: 2 }),
    });
    assert.equal(gcRes.status, 200);
    const gc = await gcRes.json();
    assert.equal(gc.candidates, 1);
    assert.equal(gc.deleted, 1);
    assert.equal(gc.skippedGrace, 1);

    // Verify version list & hash chain integrity
    const verRes = await app.call("GET", "/api/versions?path=/data.bin", { auth: AUTH });
    assert.equal(verRes.status, 200);
    const verBody = await verRes.json();
    assert.equal(verBody.chainValid, true);
    assert.equal(verBody.versions.length, 2);
    const v1Entry = verBody.versions[1]; // oldest
    assert.equal(v1Entry.available, true);
    assert.equal(v1Entry.chunked, true);

    // Restore v1 (chunked) via API and verify full bytes come back intact
    const restoreRes = await app.call("POST", "/api/versions/restore", {
      auth: AUTH,
      body: JSON.stringify({ path: "/data.bin", versionId: v1Entry.id }),
    });
    assert.equal(restoreRes.status, 200);

    const restoredGet = await app.call("GET", "/dav/data.bin", { auth: AUTH });
    assert.equal(restoredGet.status, 200);
    const restoredBytes = new Uint8Array(await restoredGet.arrayBuffer());
    assert.equal(restoredBytes.length, v1Data.length);
    assert.deepEqual(restoredBytes, v1Data);

    // Tampering a version row breaks chainValid
    app.sqlite.prepare("UPDATE versions SET size = 999 WHERE id = ?").run(v1Entry.id);
    const verTampered = await (
      await app.call("GET", "/api/versions?path=/data.bin", { auth: AUTH })
    ).json();
    assert.equal(verTampered.chainValid, false);
  });

  it("supports soft-delete trash listing and recursive directory restore", async () => {
    const app = createTestApp();
    await bootstrapDefault(app);

    assert.equal((await app.call("MKCOL", "/dav/notes", { auth: AUTH })).status, 201);
    assert.equal((await app.call("PUT", "/dav/notes/a.md", { auth: AUTH, body: "# hi" })).status, 201);
    assert.equal((await app.call("DELETE", "/dav/notes", { auth: AUTH })).status, 204);

    assert.equal((await app.call("GET", "/dav/notes/a.md", { auth: AUTH })).status, 404);

    const trash = await (await app.call("GET", "/api/trash", { auth: AUTH })).json();
    assert.equal(trash.items.length, 2);

    const restored = await app.call("POST", "/api/trash/restore", {
      auth: AUTH,
      body: JSON.stringify({ path: "/notes", recursive: true }),
    });
    assert.equal(restored.status, 200);
    assert.equal((await restored.json()).restored, 2);

    assert.equal(await (await app.call("GET", "/dav/notes/a.md", { auth: AUTH })).text(), "# hi");
  });

  it("enforces file size and count limits from env", async () => {
    const app = createTestApp({
      MAX_FILE_BYTES: "10",
      MIN_FILE_BYTES: "2",
      MAX_TOTAL_BYTES: "15",
      MAX_FILES: "2",
    });
    await bootstrapDefault(app);

    assert.equal((await app.call("PUT", "/dav/big.txt", { auth: AUTH, body: "x".repeat(11) })).status, 413);
    assert.equal((await app.call("PUT", "/dav/tiny.txt", { auth: AUTH, body: "x" })).status, 400);
    assert.equal((await app.call("PUT", "/dav/f1.txt", { auth: AUTH, body: "1234567890" })).status, 201);
    assert.equal((await app.call("PUT", "/dav/f2.txt", { auth: AUTH, body: "123456" })).status, 507); // total > 15
    assert.equal((await app.call("PUT", "/dav/f2.txt", { auth: AUTH, body: "12345" })).status, 201);
    assert.equal((await app.call("PUT", "/dav/f3.txt", { auth: AUTH, body: "ab" })).status, 507); // count > 2
  });
});
