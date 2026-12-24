import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  SCHEMA_VERSION,
  MAX_COSM_CARD_BYTES,
  canonicalize,
  generateKeyPair,
  importPublicKey,
  signReceipt,
  verifyReceipt,
  encodeReceiptHeader,
  runSelfTest,
} from "../src/ed25519-verify.mjs";
import { requireProveReceipt } from "../middleware/cloudflare-gate.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");

let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    await fn();
    passed++;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed++;
    console.error(`  FAIL  ${name}\n        ${err?.stack || err}`);
  }
}

function makeBasePayload(overrides = {}) {
  const now = Date.now();
  return {
    id: "rcpt_test_001",
    issuedAt: new Date(now).toISOString(),
    expiresAt: new Date(now + 3600_000).toISOString(),
    issuer: "prove.customer0.dev",
    subject: {
      kind: "commit",
      ref: "acoyfellow/prove@main",
      digest: "sha256:0123456789abcdef",
    },
    verdict: "PASS",
    controls: {
      blinded: true,
      planted: 3,
      caught: 3,
      ids: ["ctrl-01", "ctrl-02", "ctrl-03"],
    },
    checks: [{ name: "offline-suite", passed: true, durationMs: 12 }],
    limitations: ["Offline cryptographic verification only; does not test live network egress."],
    cosmCard: "COSM/2|card|v:PASS|id:rcpt_test_001|ctrl:3/3|lim:1",
    ...overrides,
  };
}

console.log("Running prove.receipt.v1 Swarm 3 test suite...\n");

const kp = await generateKeyPair();
const otherKp = await generateKeyPair();
const validReceipt = await signReceipt(makeBasePayload(), kp.privateKeyPem, {
  keyId: kp.keyId,
});

// --- 1. SPEC.md ---
await test("SPEC.md documents prove.receipt.v1, Ed25519/SHA-256, controls, COSM/2 <=220B, limitations, challenges", () => {
  const spec = fs.readFileSync(path.join(repoRoot, "SPEC.md"), "utf8");
  for (const token of [
    "prove.receipt.v1",
    "Canonical JSON",
    "SHA-256",
    "Ed25519",
    "Blinded-Control Invariant",
    "limitations",
    "COSM/2",
    "220",
    "Challenge Invalidation",
    "BAD_SIG",
    "WEAK_CHECK",
    "CHALLENGED",
  ]) {
    assert.ok(spec.includes(token), `SPEC.md missing required section/token: ${token}`);
  }
});

// --- 2. ed25519-verify.mjs ---
await test("ed25519-verify.mjs built-in runSelfTest() passes all 4 invariants", async () => {
  const res = await runSelfTest();
  assert.equal(res.ok, true);
  assert.equal(res.results.length, 4);
  assert.equal(res.results[0].code, "PASS");
  assert.equal(res.results[1].code, "BAD_SIG");
  assert.equal(res.results[2].code, "WEAK_CHECK");
  assert.equal(res.results[3].code, "CHALLENGED");
});

await test("valid signed receipt verifies PASS with PEM public key", async () => {
  const res = await verifyReceipt(validReceipt, { publicKeyPem: kp.publicKeyPem });
  assert.equal(res.ok, true);
  assert.equal(res.code, "PASS");
  assert.equal(res.receiptId, "rcpt_test_001");
  assert.equal(res.controls.caught, 3);
  assert.ok(res.cosmCardBytes <= MAX_COSM_CARD_BYTES);
});

await test("canonicalization is invariant to JSON key order", async () => {
  const reordered = {
    signature: validReceipt.signature,
    cosmCard: validReceipt.cosmCard,
    limitations: validReceipt.limitations,
    checks: validReceipt.checks,
    controls: { ids: validReceipt.controls.ids, caught: 3, planted: 3, blinded: true },
    verdict: validReceipt.verdict,
    subject: { digest: validReceipt.subject.digest, ref: validReceipt.subject.ref, kind: validReceipt.subject.kind },
    issuer: validReceipt.issuer,
    expiresAt: validReceipt.expiresAt,
    issuedAt: validReceipt.issuedAt,
    id: validReceipt.id,
    schema: SCHEMA_VERSION,
  };
  assert.equal(canonicalize({ b: 1, a: 2 }), '{"a":2,"b":1}');
  const res = await verifyReceipt(reordered, { publicKey: kp.publicKey });
  assert.equal(res.ok, true);
  assert.equal(res.code, "PASS");
});

await test("tampered payload byte is rejected with BAD_SIG", async () => {
  const tampered = structuredClone(validReceipt);
  tampered.subject.ref = "acoyfellow/prove@evil";
  const res = await verifyReceipt(tampered, { publicKey: kp.publicKey });
  assert.equal(res.ok, false);
  assert.equal(res.code, "BAD_SIG");
});

await test("tampered signature byte is rejected with BAD_SIG", async () => {
  const tampered = structuredClone(validReceipt);
  const first = tampered.signature.sig[0] === "A" ? "B" : "A";
  tampered.signature.sig = first + tampered.signature.sig.slice(1);
  const res = await verifyReceipt(tampered, { publicKey: kp.publicKey });
  assert.equal(res.ok, false);
  assert.equal(res.code, "BAD_SIG");
});

await test("wrong public key is rejected with BAD_SIG", async () => {
  const res = await verifyReceipt(validReceipt, { publicKey: otherKp.publicKey });
  assert.equal(res.ok, false);
  assert.equal(res.code, "BAD_SIG");
});

await test("un-caught blinded control is rejected with WEAK_CHECK", async () => {
  const r = await signReceipt(
    makeBasePayload({ controls: { blinded: true, planted: 3, caught: 2 } }),
    kp.privateKey
  );
  const res = await verifyReceipt(r, { publicKey: kp.publicKey });
  assert.equal(res.ok, false);
  assert.equal(res.code, "WEAK_CHECK");
});

await test("non-blinded control (blinded: false) is rejected with WEAK_CHECK", async () => {
  const r = await signReceipt(
    makeBasePayload({ controls: { blinded: false, planted: 3, caught: 3 } }),
    kp.privateKey
  );
  const res = await verifyReceipt(r, { publicKey: kp.publicKey });
  assert.equal(res.ok, false);
  assert.equal(res.code, "WEAK_CHECK");
});

await test("zero planted controls (planted: 0) is rejected with WEAK_CHECK", async () => {
  const r = await signReceipt(
    makeBasePayload({ controls: { blinded: true, planted: 0, caught: 0 } }),
    kp.privateKey
  );
  const res = await verifyReceipt(r, { publicKey: kp.publicKey });
  assert.equal(res.ok, false);
  assert.equal(res.code, "WEAK_CHECK");
});

await test("unresolved inline challenge (status=open) is rejected with CHALLENGED", async () => {
  const challenged = {
    ...structuredClone(validReceipt),
    challenges: [{ id: "chg_01", status: "open", reason: "Repro failed", filedAt: new Date().toISOString() }],
  };
  const res = await verifyReceipt(challenged, { publicKey: kp.publicKey });
  assert.equal(res.ok, false);
  assert.equal(res.code, "CHALLENGED");
});

await test("upheld challenge (status=upheld) is rejected with CHALLENGED", async () => {
  const challenged = {
    ...structuredClone(validReceipt),
    challenges: [{ id: "chg_02", status: "upheld", reason: "Confirmed defect", filedAt: new Date().toISOString() }],
  };
  const res = await verifyReceipt(challenged, { publicKey: kp.publicKey });
  assert.equal(res.ok, false);
  assert.equal(res.code, "CHALLENGED");
});

await test("dismissed challenge (status=dismissed) still passes", async () => {
  const dismissed = {
    ...structuredClone(validReceipt),
    challenges: [{ id: "chg_03", status: "dismissed", reason: "False alarm", filedAt: new Date().toISOString() }],
  };
  const res = await verifyReceipt(dismissed, { publicKey: kp.publicKey });
  assert.equal(res.ok, true);
  assert.equal(res.code, "PASS");
});

await test("expired receipt (expiresAt in past) is rejected with EXPIRED", async () => {
  const old = await signReceipt(
    makeBasePayload({
      issuedAt: new Date(Date.now() - 7200_000).toISOString(),
      expiresAt: new Date(Date.now() - 1000).toISOString(),
    }),
    kp.privateKey
  );
  const res = await verifyReceipt(old, { publicKey: kp.publicKey });
  assert.equal(res.ok, false);
  assert.equal(res.code, "EXPIRED");
});

await test("stale receipt exceeding maxAgeSecs is rejected with EXPIRED", async () => {
  const stale = await signReceipt(
    makeBasePayload({
      issuedAt: new Date(Date.now() - 120_000).toISOString(),
      expiresAt: new Date(Date.now() + 3600_000).toISOString(),
    }),
    kp.privateKey
  );
  const res = await verifyReceipt(stale, { publicKey: kp.publicKey, maxAgeSecs: 60 });
  assert.equal(res.ok, false);
  assert.equal(res.code, "EXPIRED");
});

await test("missing/empty limitations is rejected with MISSING_LIMITATIONS", async () => {
  const noLim = await signReceipt(makeBasePayload({ limitations: [] }), kp.privateKey);
  const res = await verifyReceipt(noLim, { publicKey: kp.publicKey });
  assert.equal(res.ok, false);
  assert.equal(res.code, "MISSING_LIMITATIONS");
});

await test("oversized COSM/2 card (> 220 B) is rejected with INVALID_COSM_CARD", async () => {
  const bigCard = "COSM/2|" + "x".repeat(220);
  const r = await signReceipt(makeBasePayload({ cosmCard: bigCard }), kp.privateKey);
  const res = await verifyReceipt(r, { publicKey: kp.publicKey });
  assert.equal(res.ok, false);
  assert.equal(res.code, "INVALID_COSM_CARD");
});

await test("verdict FAIL is rejected with VERDICT_FAIL", async () => {
  const r = await signReceipt(makeBasePayload({ verdict: "FAIL" }), kp.privateKey);
  const res = await verifyReceipt(r, { publicKey: kp.publicKey });
  assert.equal(res.ok, false);
  assert.equal(res.code, "VERDICT_FAIL");
});

// --- 3. cloudflare-gate.mjs ---
const gate = requireProveReceipt({
  publicKeyPem: kp.publicKeyPem,
  maxAgeSecs: 3600,
  rejectChallenged: true,
});
await gate.warmKey();

const workerFetch = gate(async (request, _env, _ctx, verified) => {
  const body = request.method === "POST" ? await request.json() : null;
  return new Response(
    JSON.stringify({ admitted: true, receiptId: verified.receiptId, method: body?.method || "GET" }),
    { status: 200, headers: { "content-type": "application/json" } }
  );
});

await test("middleware admits valid X-Prove-Receipt header with 200 + X-Prove-Status: PASS", async () => {
  const req = new Request("https://api.example.com/deploy", {
    headers: { "X-Prove-Receipt": encodeReceiptHeader(validReceipt) },
  });
  const res = await workerFetch(req, {}, {});
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("x-prove-status"), "PASS");
  assert.equal(res.headers.get("x-prove-receipt-id"), "rcpt_test_001");
  const json = await res.json();
  assert.equal(json.admitted, true);
});

await test("middleware rejects missing receipt with 403 ADMISSION_DENIED (MISSING_RECEIPT)", async () => {
  const req = new Request("https://api.example.com/deploy");
  const res = await workerFetch(req, {}, {});
  assert.equal(res.status, 403);
  assert.equal(res.headers.get("x-prove-status"), "DENIED");
  assert.equal(res.headers.get("x-prove-reason"), "MISSING_RECEIPT");
  const json = await res.json();
  assert.equal(json.error, "ADMISSION_DENIED");
  assert.equal(json.code, "MISSING_RECEIPT");
});

await test("middleware rejects tampered receipt with 403 ADMISSION_DENIED (BAD_SIG)", async () => {
  const tampered = structuredClone(validReceipt);
  tampered.id = "rcpt_tampered";
  const req = new Request("https://api.example.com/deploy", {
    headers: { "X-Prove-Receipt": encodeReceiptHeader(tampered) },
  });
  const res = await workerFetch(req, {}, {});
  assert.equal(res.status, 403);
  const json = await res.json();
  assert.equal(json.error, "ADMISSION_DENIED");
  assert.equal(json.code, "BAD_SIG");
});

await test("middleware rejects expired receipt with 403 ADMISSION_DENIED (EXPIRED)", async () => {
  const expired = await signReceipt(
    makeBasePayload({
      issuedAt: new Date(Date.now() - 7200_000).toISOString(),
      expiresAt: new Date(Date.now() - 5000).toISOString(),
    }),
    kp.privateKey
  );
  const req = new Request("https://api.example.com/deploy", {
    headers: { "X-Prove-Receipt": encodeReceiptHeader(expired) },
  });
  const res = await workerFetch(req, {}, {});
  assert.equal(res.status, 403);
  const json = await res.json();
  assert.equal(json.code, "EXPIRED");
});

await test("middleware rejects challenged receipt with 403 ADMISSION_DENIED (CHALLENGED)", async () => {
  const challenged = {
    ...structuredClone(validReceipt),
    challenges: [{ id: "chg_gate", status: "open", reason: "Disputed", filedAt: new Date().toISOString() }],
  };
  const req = new Request("https://api.example.com/deploy", {
    headers: { "X-Prove-Receipt": encodeReceiptHeader(challenged) },
  });
  const res = await workerFetch(req, {}, {});
  assert.equal(res.status, 403);
  const json = await res.json();
  assert.equal(json.code, "CHALLENGED");
});

await test("middleware rejects weak blinded control with 403 ADMISSION_DENIED (WEAK_CHECK)", async () => {
  const weak = await signReceipt(
    makeBasePayload({ controls: { blinded: true, planted: 4, caught: 3 } }),
    kp.privateKey
  );
  const req = new Request("https://api.example.com/deploy", {
    headers: { "X-Prove-Receipt": encodeReceiptHeader(weak) },
  });
  const res = await workerFetch(req, {}, {});
  assert.equal(res.status, 403);
  const json = await res.json();
  assert.equal(json.code, "WEAK_CHECK");
});

await test("middleware admits MCP JSON-RPC POST with valid params._meta.proveReceipt and preserves body", async () => {
  const req = new Request("https://mcp.example.com/rpc", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "deploy_worker",
        _meta: { proveReceipt: validReceipt },
      },
    }),
  });
  const res = await workerFetch(req, {}, {});
  assert.equal(res.status, 200);
  const json = await res.json();
  assert.equal(json.admitted, true);
  assert.equal(json.method, "tools/call");
});

await test("middleware rejects MCP JSON-RPC POST with tampered _meta.proveReceipt (403 BAD_SIG)", async () => {
  const tampered = structuredClone(validReceipt);
  tampered.verdict = "FAIL";
  const req = new Request("https://mcp.example.com/rpc", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: {
        name: "deploy_worker",
        _meta: { proveReceipt: tampered },
      },
    }),
  });
  const res = await workerFetch(req, {}, {});
  assert.equal(res.status, 403);
  const json = await res.json();
  assert.equal(json.code, "BAD_SIG");
});

await test("wrapMcpHandler admits valid _meta.proveReceipt and denies missing receipt", async () => {
  const guarded = gate.wrapMcpHandler(async (params, _ctx, receipt) => ({
    ok: true,
    tool: params.name,
    receiptId: receipt.receiptId,
  }));

  const okRes = await guarded({ name: "release", _meta: { proveReceipt: validReceipt } }, {});
  assert.equal(okRes.ok, true);
  assert.equal(okRes.receiptId, "rcpt_test_001");

  const deniedRes = await guarded({ name: "release" }, {});
  assert.equal(deniedRes.isError, true);
  assert.equal(deniedRes.error.message, "ADMISSION_DENIED");
  assert.equal(deniedRes.error.data.code, "MISSING_RECEIPT");
});

// --- 4. action.yml ---
await test("action.yml is valid composite GitHub Action with zero npm deps and runs end-to-end", () => {
  const yml = fs.readFileSync(path.join(repoRoot, "action.yml"), "utf8");
  assert.ok(yml.includes('name: "prove-gate"'));
  assert.ok(yml.includes('using: "composite"'));
  assert.ok(yml.includes("ed25519-verify.mjs"));
  assert.ok(!yml.includes("npm install"));

  // Extract inline Node script from action.yml and run it against a temp valid receipt
  const match = yml.match(/<<'EOF'\n([\s\S]*?)\n\s*EOF/);
  assert.ok(match, "Could not extract inline verifier script from action.yml");
  const script = match[1].replace(/^ {8}/gm, "");

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "prove-action-test-"));
  const receiptFile = path.join(tmpDir, "receipt.json");
  const outFile = path.join(tmpDir, "github_output.txt");
  const summaryFile = path.join(tmpDir, "github_summary.md");
  fs.writeFileSync(receiptFile, JSON.stringify(validReceipt));
  fs.writeFileSync(outFile, "");
  fs.writeFileSync(summaryFile, "");

  execFileSync(process.execPath, ["--input-type=module", "-e", script], {
    env: {
      ...process.env,
      PROVE_RECEIPT_PATH: receiptFile,
      PROVE_PUBLIC_KEY_PEM: kp.publicKeyPem,
      PROVE_MAX_AGE_SECS: "3600",
      PROVE_REJECT_CHALLENGED: "true",
      PROVE_VERIFIER_PATH: path.join(repoRoot, "src", "ed25519-verify.mjs"),
      GITHUB_OUTPUT: outFile,
      GITHUB_STEP_SUMMARY: summaryFile,
    },
    stdio: "pipe",
  });

  const outputs = fs.readFileSync(outFile, "utf8");
  const summary = fs.readFileSync(summaryFile, "utf8");
  assert.ok(outputs.includes("verdict=PASS"), `Expected verdict=PASS in outputs: ${outputs}`);
  assert.ok(outputs.includes("code=PASS"), `Expected code=PASS in outputs: ${outputs}`);
  assert.ok(summary.includes("prove-gate: PASS"));

  // Also verify non-zero exit on tampered receipt
  const badFile = path.join(tmpDir, "bad.json");
  const bad = structuredClone(validReceipt);
  bad.id = "rcpt_tampered_action";
  fs.writeFileSync(badFile, JSON.stringify(bad));
  let threw = false;
  try {
    execFileSync(process.execPath, ["--input-type=module", "-e", script], {
      env: {
        ...process.env,
        PROVE_RECEIPT_PATH: badFile,
        PROVE_PUBLIC_KEY_PEM: kp.publicKeyPem,
        PROVE_VERIFIER_PATH: path.join(repoRoot, "src", "ed25519-verify.mjs"),
        GITHUB_OUTPUT: outFile,
        GITHUB_STEP_SUMMARY: summaryFile,
      },
      stdio: "pipe",
    });
  } catch {
    threw = true;
  }
  assert.equal(threw, true, "action.yml script must exit non-zero on tampered receipt");
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

// --- 5. Offline Ed25519 Verify Latency Benchmark (< 1 ms) ---
let medianMs = Infinity;
let p95Ms = Infinity;

await test("offline Ed25519 verification median latency is < 1 ms (200 iterations)", async () => {
  const pubKey = await importPublicKey(kp.publicKeyPem);
  // Warmup
  for (let i = 0; i < 20; i++) {
    const r = await verifyReceipt(validReceipt, { publicKey: pubKey });
    assert.equal(r.ok, true);
  }
  const samples = [];
  for (let i = 0; i < 200; i++) {
    const t0 = performance.now();
    const r = await verifyReceipt(validReceipt, { publicKey: pubKey });
    const dt = performance.now() - t0;
    assert.equal(r.ok, true);
    samples.push(dt);
  }
  samples.sort((a, b) => a - b);
  medianMs = Number(samples[Math.floor(samples.length / 2)].toFixed(3));
  p95Ms = Number(samples[Math.floor(samples.length * 0.95)].toFixed(3));
  console.log(`        latency: median=${medianMs} ms, p95=${p95Ms} ms (200 offline Ed25519 verifies)`);
  assert.ok(medianMs < 1.0, `Expected median verify latency < 1.0 ms, got ${medianMs} ms`);
});

console.log(`\nSummary: ${passed}/${passed + failed} tests passed | median offline Ed25519 verify = ${medianMs} ms (p95 = ${p95Ms} ms)`);
if (failed > 0) {
  process.exit(1);
}
