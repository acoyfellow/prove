// Runs the built Worker with an ephemeral key and the real D1 schema (in SQLite). Needs Node 22.13+.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { DatabaseSync } from "node:sqlite";
import { generateKeyPair, verifyReceipt, decodeReceiptHeader, encodeReceiptHeader } from "../src/ed25519-verify.mjs";
import { loadSigner } from "../src/signing.mjs";
import { engine } from "../dist/engine.js";
import images from "../dist/images.js";
import worker from "../dist/worker.js";

const { runPr, verify } = engine(images);
const makeDb = () => {
  const db = new DatabaseSync(":memory:");
  db.exec(fs.readFileSync(new URL("../migrations/0001_receipts.sql", import.meta.url), "utf8"));
  return {
    prepare: (sql) => {
      const st = db.prepare(sql);
      const bound = (args) => ({
        first: async () => st.get(...args) ?? null,
        all: async () => ({ results: st.all(...args) }),
        run: async () => st.run(...args),
      });
      return { bind: (...args) => bound(args), ...bound([]) };
    },
  };
};
const kp = await generateKeyPair();
const env = { DB: makeDb(), PROVE_SIGNING_KEY: kp.privateKeyPem, PROVE_PUBLISH_TOKEN: "test-publish-token" };
const auth = { authorization: `Bearer ${env.PROVE_PUBLISH_TOKEN}` };
const call = async (path, { body, headers = {}, method = body === undefined ? "GET" : "POST", e = env } = {}) => {
  const res = await worker.fetch(new Request("https://prove.customer0.dev" + path, {
    method, headers: { "content-type": "application/json", ...headers }, body: body === undefined ? undefined : JSON.stringify(body),
  }), e);
  return { status: res.status, body: await res.json() };
};
const admit = (receipt, headers = {}, e = env) =>
  call("/api/admit", { method: "POST", headers: { "x-prove-receipt": typeof receipt === "string" ? receipt : encodeReceiptHeader(receipt), ...headers }, e });

let passed = 0, failed = 0;
const test = async (name, fn) => {
  try { await fn(); passed++; console.log(`  PASS  ${name}`); }
  catch (err) { failed++; console.error(`  FAIL  ${name}\n        ${err?.stack || err}`); }
};
console.log("Running production signing suite...\n");

const pub = (await call("/api/pubkey")).body;
const posted = await call("/api/receipts", { body: runPr({ seed: 7 }), headers: auth });
const { receipt, header } = posted.body;

await test("/api/pubkey returns the production public key and nothing private", () => {
  assert.equal(pub.mode, "production");
  assert.equal(pub.kid, "prove-prod-2026-12");
  assert.equal(pub.publicKeyPem, kp.publicKeyPem);
  assert.equal(pub.publicKeyJwk.d, undefined);
  assert.ok(!JSON.stringify([pub, posted.body]).includes("PRIVATE"));
});
await test("stored receipt is signed and verifies offline against /api/pubkey", async () => {
  assert.equal(posted.status, 201);
  assert.equal(posted.body.alg, "Ed25519");
  assert.equal(posted.body.kid, "prove-prod-2026-12");
  assert.equal(posted.body.sig, receipt.signature.sig);
  assert.equal(receipt.attestation.replayed, false);
  assert.deepEqual(decodeReceiptHeader(header), receipt);
  const r = await verifyReceipt(receipt, { publicKeyPem: pub.publicKeyPem });
  assert.equal(r.ok, true, r.reason);
});
await test("GET /api/receipts/:id verifies as downloaded, and the replay check still passes", async () => {
  const got = (await call("/api/receipts/" + posted.body.id)).body;
  const r = await verifyReceipt(got, { publicKeyPem: pub.publicKeyPem });
  assert.equal(r.ok, true, r.reason);
  assert.equal(verify(got).ok, true);
});
await test("gate admits the signed receipt from the header and from MCP _meta", async () => {
  const r = await admit(header);
  assert.equal(r.status, 200);
  assert.equal(r.body.mode, "production");
  assert.equal((await call("/api/admit", { body: { params: { _meta: { proveReceipt: receipt } } } })).status, 200);
});
await test("gate refuses missing, tampered and unsigned receipts", async () => {
  assert.equal((await call("/api/admit", { method: "POST" })).status, 403);
  for (const change of [{ claim: "something else" }, { verdict: "FAIL" }, { issuedAt: new Date(Date.now() + 1000).toISOString() }, { signature: undefined }]) {
    const r = await admit({ ...receipt, ...change });
    assert.equal(r.status, 403);
    assert.equal(r.body.code, "BAD_SIG");
  }
});
await test("gate refuses demo-signed receipts, even when the caller supplies the demo key", async () => {
  const demo = (await call("/api/admit/demo-sign", { body: {} })).body;
  assert.equal((await admit(demo.header)).body.code, "BAD_SIG");
  const key = demo.publicKeyPem.split("\n")[1];
  const byHeader = await admit(demo.header, { "x-prove-public-key": key });
  assert.equal(byHeader.status, 403);
  assert.equal(byHeader.body.code, "UNTRUSTED_KEY");
  const byBody = await call("/api/admit", { body: { publicKeyPem: demo.publicKeyPem }, headers: { "x-prove-receipt": demo.header } });
  assert.equal(byBody.status, 403);
});
await test("submitters cannot set the signed verdict, issuer, time, controls or signature", async () => {
  const forged = { ...runPr({ seed: 8 }), status: "FAIL", verdict: "PASS", issuer: "evil", issuedAt: "2020-01-01T00:00:00.000Z", expiresAt: "2099-01-01T00:00:00.000Z", controls: { blinded: true, planted: 99, caught: 99 }, signature: receipt.signature };
  const { receipt: r } = (await call("/api/receipts", { body: forged, headers: auth })).body;
  assert.equal(r.verdict, "FAIL");
  assert.equal(r.issuer, "prove.customer0.dev");
  assert.ok(Date.now() - Date.parse(r.issuedAt) < 60_000);
  assert.equal(r.expiresAt, undefined);
  assert.equal(r.controls.planted, 3);
  assert.equal((await admit(r)).body.code, "VERDICT_FAIL");
});
await test("gate fails closed when the challenge lookup fails", async () => {
  const broken = { ...env, DB: { prepare() { throw new Error("D1 down"); } } };
  assert.equal((await admit(header, {}, broken)).body.code, "CHALLENGE_LOOKUP_FAILED");
  assert.equal((await admit(header, {}, { ...env, DB: undefined })).status, 403);
});
await test("a challenge makes the gate refuse the original signed receipt", async () => {
  const c = await call(`/api/receipts/${posted.body.id}/challenge`, { body: { author: "t", summary: "s", repro: "r" } });
  assert.equal(c.status, 201);
  const r = await admit(header);
  assert.equal(r.status, 403);
  assert.equal(r.body.code, "CHALLENGED");
});
await test("a base64 JWK works; mismatched or unusable keys fail closed without leaking", async () => {
  const jwk = await crypto.subtle.exportKey("jwk", kp.privateKey);
  const b64 = (v) => Buffer.from(JSON.stringify(v)).toString("base64");
  assert.equal((await loadSigner(b64(jwk))).publicKeyPem, kp.publicKeyPem);
  const other = await crypto.subtle.exportKey("jwk", (await generateKeyPair()).publicKey);
  for (const bad of ["", "nonsense-key", b64({ ...jwk, x: other.x })]) {
    for (const path of ["/api/pubkey", "/api/admit"]) {
      const r = await call(path, { e: { ...env, PROVE_SIGNING_KEY: bad } });
      assert.equal(r.status, 500);
      assert.equal(r.body.error, "PROVE_SIGNING_KEY is not a usable Ed25519 private key");
    }
  }
});
await test("without the secret the Worker says demo and stores receipts unsigned", async () => {
  const e = { DB: makeDb() };
  assert.equal((await call("/api/pubkey", { e })).body.mode, "demo");
  const r = await call("/api/receipts", { body: runPr({ seed: 7 }), e });
  assert.equal(r.status, 201);
  assert.equal(r.body.sig, undefined);
});

const DENIED = { ok: false, error: "unauthorized: valid Bearer token required to publish receipts" };
const count = async (e) => (await e.DB.prepare("SELECT COUNT(*) AS n FROM receipts").first()).n;
const publish = (e, headers = {}) => call("/api/receipts", { body: runPr({ seed: 9 }), headers, e });

await test("publishing without a token returns 401 and stores nothing", async () => {
  const e = { ...env, DB: makeDb() };
  const r = await publish(e);
  assert.equal(r.status, 401);
  assert.deepEqual(r.body, DENIED);
  assert.equal(await count(e), 0);
});
await test("publishing with a wrong or malformed token returns 401 and stores nothing", async () => {
  const e = { ...env, DB: makeDb() }, t = env.PROVE_PUBLISH_TOKEN;
  const wrong = ["Bearer nope", "Bearer", "Bearer ", `Bearer ${t}x`, `Bearer ${t.slice(0, -1)}`, `Bearer ${t} x`, `Basic ${t}`, t, "Bearer undefined"].map((authorization) => ({ authorization }));
  for (const h of [...wrong, { "x-prove-publish-token": "nope" }, { "x-prove-publish-token": "" }]) {
    const r = await publish(e, h);
    assert.equal(r.status, 401, JSON.stringify(h));
    assert.deepEqual(r.body, DENIED);
  }
  assert.equal(await count(e), 0);
});
await test("a signing key with no usable publish token returns 503, whatever the caller sends", async () => {
  for (const token of [undefined, "", "  "]) {
    const e = { DB: makeDb(), PROVE_SIGNING_KEY: kp.privateKeyPem, PROVE_PUBLISH_TOKEN: token };
    for (const h of [{}, auth, { authorization: "Bearer undefined" }]) {
      const r = await publish(e, h);
      assert.equal(r.status, 503);
      assert.deepEqual(r.body, { ok: false, error: "publish token not configured" });
    }
    assert.equal(await count(e), 0);
  }
});
await test("the right token publishes a signed receipt from either header", async () => {
  const e = { ...env, DB: makeDb() };
  for (const h of [auth, { "x-prove-publish-token": env.PROVE_PUBLISH_TOKEN }]) {
    const r = await publish(e, h);
    assert.equal(r.status, 201);
    assert.equal((await verifyReceipt(r.body.receipt, { publicKeyPem: pub.publicKeyPem })).ok, true);
  }
  assert.equal(await count(e), 2);
});
await test("a publish token is enforced even without a signing key", async () => {
  const e = { DB: makeDb(), PROVE_PUBLISH_TOKEN: env.PROVE_PUBLISH_TOKEN };
  assert.equal((await publish(e)).status, 401);
  assert.equal((await publish(e, auth)).status, 201);
});
await test("reading, pubkey, admit and challenge need no token, even when it is not configured", async () => {
  const seeded = { ...env, DB: makeDb() };
  const { id, header: h } = (await publish(seeded, auth)).body;
  for (const e of [seeded, { ...seeded, PROVE_PUBLISH_TOKEN: undefined }]) {
    assert.equal((await call("/api/receipts", { e })).body.receipts.length, 1);
    assert.equal((await call("/api/receipts/" + id, { e })).status, 200);
    assert.equal((await call("/api/pubkey", { e })).body.mode, "production");
  }
  assert.equal((await admit(h, {}, seeded)).status, 200);
  assert.equal((await call(`/api/receipts/${id}/challenge`, { body: { author: "t", summary: "s", repro: "r" }, e: seeded })).status, 201);
});
await test("the CLI sends the token and hides it from the code it checks", async () => {
  const seen = [];
  const server = createServer((q, r) => { seen.push(q.headers.authorization); q.resume(); r.writeHead(201, { "content-type": "application/json" }); r.end('{"id":"cli-test","url":"u"}'); });
  await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "prove-auth-"));
  try {
    for (const [name, v] of [["base", "old"], ["head", "new"], ["broken", "bad"]]) {
      fs.mkdirSync(path.join(dir, name)); fs.writeFileSync(path.join(dir, name, "v"), v);
    }
    // The check passes on head only if the token is absent, so a leak turns the receipt into a FAIL.
    const args = ["pr", "--base", "base", "--head", "head", "--broken", "broken", "--check", 'test -z "$PROVE_PUBLISH_TOKEN" && grep -q new v', "--publish", "--endpoint", `http://127.0.0.1:${server.address().port}`];
    const { stdout } = await promisify(execFile)(process.execPath, [fileURLToPath(new URL("../cli/prove.mjs", import.meta.url)), ...args], { cwd: dir, env: { ...process.env, PROVE_PUBLISH_TOKEN: env.PROVE_PUBLISH_TOKEN } });
    assert.equal(JSON.parse(stdout).status, "PASS");
    assert.deepEqual(seen, [auth.authorization]);
  } finally { server.close(); fs.rmSync(dir, { recursive: true, force: true }); }
});

console.log(`\nSummary: ${passed}/${passed + failed} tests passed`);
if (failed) process.exit(1);
