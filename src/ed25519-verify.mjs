/**
 * prove.receipt.v1 — Pure WebCrypto Ed25519 Signer & Offline Verifier
 * Zero external dependencies. Zero network calls.
 * Works identically in Cloudflare Workers, browsers, Deno, Bun, and Node 20+.
 */

export const SCHEMA_VERSION = "prove.receipt.v1";
export const MAX_COSM_CARD_BYTES = 220;
export const MAX_FUTURE_SKEW_MS = 60_000;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

// ASN.1 DER prefixes for raw 32-byte Ed25519 keys
const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,
  0x04, 0x22, 0x04, 0x20,
]);

function getSubtle() {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("WebCrypto crypto.subtle is not available in this runtime");
  }
  return subtle;
}

function nowMs() {
  return typeof performance !== "undefined" && typeof performance.now === "function"
    ? performance.now()
    : Date.now();
}

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64(bytes) {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function base64ToBytes(b64) {
  const clean = b64.replace(/\s+/g, "");
  const binary = atob(clean);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlToBytes(b64url) {
  if (typeof b64url !== "string" || !/^[A-Za-z0-9_-]+$/.test(b64url)) {
    throw new Error("Invalid base64url string");
  }
  const padLen = (4 - (b64url.length % 4)) % 4;
  const b64 = b64url.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
  return base64ToBytes(b64);
}

function concatBytes(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function toPem(derBytes, label) {
  const b64 = bytesToBase64(derBytes);
  const lines = b64.match(/.{1,64}/g) || [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----`;
}

function fromPem(pem) {
  const body = pem
    .replace(/-----BEGIN [A-Z0-9 ]+-----/g, "")
    .replace(/-----END [A-Z0-9 ]+-----/g, "")
    .replace(/\s+/g, "");
  return base64ToBytes(body);
}

/**
 * Deterministic canonical JSON serialization per prove.receipt.v1 Section 2.
 */
export function canonicalize(value) {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("Non-finite numbers are forbidden in canonical JSON");
    }
    return JSON.stringify(value);
  }
  if (t === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    let out = "[";
    for (let i = 0; i < value.length; i++) {
      if (i > 0) out += ",";
      const item = value[i];
      out += item === undefined ? "null" : canonicalize(item);
    }
    return out + "]";
  }
  if (t === "object") {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    let out = "{";
    for (let i = 0; i < keys.length; i++) {
      if (i > 0) out += ",";
      out += JSON.stringify(keys[i]) + ":" + canonicalize(value[keys[i]]);
    }
    return out + "}";
  }
  throw new Error(`Unsupported value type in canonical JSON: ${t}`);
}

/**
 * Extract the unsigned canonical payload (omits top-level `signature` and `challenges`).
 */
export function canonicalReceiptPayload(receipt) {
  const payload = {};
  for (const key of Object.keys(receipt)) {
    if (key === "signature" || key === "challenges") continue;
    payload[key] = receipt[key];
  }
  return canonicalize(payload);
}

export async function sha256(input) {
  const bytes = typeof input === "string" ? encoder.encode(input) : input;
  const buf = await getSubtle().digest("SHA-256", bytes);
  return new Uint8Array(buf);
}

export async function sha256Hex(input) {
  return bytesToHex(await sha256(input));
}

export async function exportPublicKeyPem(publicKey) {
  const spki = new Uint8Array(await getSubtle().exportKey("spki", publicKey));
  return toPem(spki, "PUBLIC KEY");
}

export async function exportPrivateKeyPem(privateKey) {
  const pkcs8 = new Uint8Array(await getSubtle().exportKey("pkcs8", privateKey));
  return toPem(pkcs8, "PRIVATE KEY");
}

export async function generateKeyPair() {
  const subtle = getSubtle();
  const kp = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const spki = new Uint8Array(await subtle.exportKey("spki", kp.publicKey));
  const pkcs8 = new Uint8Array(await subtle.exportKey("pkcs8", kp.privateKey));
  const keyId = "ed25519_" + (await sha256Hex(spki)).slice(0, 16);
  return {
    publicKey: kp.publicKey,
    privateKey: kp.privateKey,
    publicKeyPem: toPem(spki, "PUBLIC KEY"),
    privateKeyPem: toPem(pkcs8, "PRIVATE KEY"),
    keyId,
  };
}

export async function importPublicKey(keyInput) {
  if (!keyInput) throw new Error("Missing public key");
  if (typeof CryptoKey !== "undefined" && keyInput instanceof CryptoKey) {
    return keyInput;
  }
  let spkiBytes;
  if (typeof keyInput === "string") {
    const trimmed = keyInput.trim();
    if (trimmed.includes("BEGIN PUBLIC KEY")) {
      spkiBytes = fromPem(trimmed);
    } else if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
      spkiBytes = concatBytes(ED25519_SPKI_PREFIX, hexToBytes(trimmed));
    } else {
      const raw = base64UrlToBytes(trimmed);
      spkiBytes = raw.length === 32 ? concatBytes(ED25519_SPKI_PREFIX, raw) : raw;
    }
  } else if (keyInput instanceof Uint8Array) {
    spkiBytes = keyInput.length === 32 ? concatBytes(ED25519_SPKI_PREFIX, keyInput) : keyInput;
  } else {
    throw new Error("Unsupported public key format");
  }
  return getSubtle().importKey("spki", spkiBytes, { name: "Ed25519" }, true, ["verify"]);
}

export async function importPrivateKey(keyInput) {
  if (!keyInput) throw new Error("Missing private key");
  if (typeof CryptoKey !== "undefined" && keyInput instanceof CryptoKey) {
    return keyInput;
  }
  let pkcs8Bytes;
  if (typeof keyInput === "string") {
    const trimmed = keyInput.trim();
    if (trimmed.includes("BEGIN PRIVATE KEY")) {
      pkcs8Bytes = fromPem(trimmed);
    } else if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
      pkcs8Bytes = concatBytes(ED25519_PKCS8_PREFIX, hexToBytes(trimmed));
    } else {
      const raw = base64UrlToBytes(trimmed);
      pkcs8Bytes = raw.length === 32 ? concatBytes(ED25519_PKCS8_PREFIX, raw) : raw;
    }
  } else if (keyInput instanceof Uint8Array) {
    pkcs8Bytes = keyInput.length === 32 ? concatBytes(ED25519_PKCS8_PREFIX, keyInput) : keyInput;
  } else {
    throw new Error("Unsupported private key format");
  }
  return getSubtle().importKey("pkcs8", pkcs8Bytes, { name: "Ed25519" }, true, ["sign"]);
}

/**
 * Sign a prove.receipt.v1 payload with Ed25519 over the 32-byte SHA-256 digest
 * of its canonical JSON representation.
 */
export async function signReceipt(payload, privateKeyInput, options = {}) {
  const privateKey = await importPrivateKey(privateKeyInput);
  const receipt = {
    schema: SCHEMA_VERSION,
    ...payload,
  };
  delete receipt.signature;

  const canonical = canonicalReceiptPayload(receipt);
  const digest = await sha256(canonical);
  const sigBuf = await getSubtle().sign({ name: "Ed25519" }, privateKey, digest);
  const sigBytes = new Uint8Array(sigBuf);

  return {
    ...receipt,
    signature: {
      alg: "Ed25519",
      keyId: options.keyId || "default",
      payloadSha256: bytesToHex(digest),
      sig: bytesToBase64Url(sigBytes),
    },
  };
}

/**
 * Encode/decode a receipt for HTTP X-Prove-Receipt headers or compact transport.
 */
export function encodeReceiptHeader(receipt) {
  const json = typeof receipt === "string" ? receipt : JSON.stringify(receipt);
  return bytesToBase64Url(encoder.encode(json));
}

export function decodeReceiptHeader(value) {
  if (!value) throw new Error("Empty receipt value");
  if (typeof value === "object") return value;
  const trimmed = String(value).trim();
  if (trimmed.startsWith("{")) {
    return JSON.parse(trimmed);
  }
  const bytes = base64UrlToBytes(trimmed);
  return JSON.parse(decoder.decode(bytes));
}

/**
 * Offline verification of a prove.receipt.v1 receipt.
 * Zero network calls. Evaluates checks in strict security order (SPEC.md Section 10).
 */
export async function verifyReceipt(receiptInput, options = {}) {
  const t0 = nowMs();
  const fail = (code, reason) => ({
    ok: false,
    code,
    reason,
    verifyMs: Number((nowMs() - t0).toFixed(3)),
  });

  // 1. Parse & structural check
  let receipt;
  try {
    receipt = typeof receiptInput === "string" ? decodeReceiptHeader(receiptInput) : receiptInput;
  } catch (err) {
    return fail("MALFORMED_RECEIPT", `Failed to parse receipt: ${err.message}`);
  }

  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
    return fail("MALFORMED_RECEIPT", "Receipt must be a JSON object");
  }

  // 2. Schema version check
  if (receipt.schema !== SCHEMA_VERSION) {
    return fail(
      "UNSUPPORTED_SCHEMA",
      `Expected schema "${SCHEMA_VERSION}", got "${String(receipt.schema)}"`
    );
  }

  if (typeof receipt.id !== "string" || receipt.id.trim().length === 0) {
    return fail("MALFORMED_RECEIPT", "Receipt id must be a non-empty string");
  }

  const issuedAtMs = typeof receipt.issuedAt === "string" ? Date.parse(receipt.issuedAt) : NaN;
  if (!Number.isFinite(issuedAtMs)) {
    return fail("MALFORMED_RECEIPT", "Receipt issuedAt must be a valid ISO-8601 timestamp");
  }

  if (!receipt.subject || typeof receipt.subject !== "object" || Array.isArray(receipt.subject)) {
    return fail("MALFORMED_RECEIPT", "Receipt subject must be an object");
  }

  // 3. Cryptographic Ed25519 signature over canonical SHA-256 payload
  const sigObj = receipt.signature;
  if (!sigObj || typeof sigObj !== "object" || sigObj.alg !== "Ed25519" || typeof sigObj.sig !== "string") {
    return fail("BAD_SIG", "Missing or malformed Ed25519 signature block");
  }

  let publicKey;
  try {
    publicKey = await importPublicKey(options.publicKey ?? options.publicKeyPem);
  } catch (err) {
    return fail("BAD_SIG", `Invalid verifier public key: ${err.message}`);
  }

  let digest;
  let digestHex;
  try {
    const canonical = canonicalReceiptPayload(receipt);
    digest = await sha256(canonical);
    digestHex = bytesToHex(digest);
  } catch (err) {
    return fail("MALFORMED_RECEIPT", `Canonicalization failed: ${err.message}`);
  }

  if (sigObj.payloadSha256 && sigObj.payloadSha256 !== digestHex) {
    return fail("BAD_SIG", "Canonical payload SHA-256 digest mismatch");
  }

  let sigBytes;
  try {
    sigBytes = base64UrlToBytes(sigObj.sig);
  } catch {
    return fail("BAD_SIG", "Signature is not valid base64url");
  }

  if (sigBytes.length !== 64) {
    return fail("BAD_SIG", `Ed25519 signature must be 64 bytes, got ${sigBytes.length}`);
  }

  let sigValid = false;
  try {
    sigValid = await getSubtle().verify({ name: "Ed25519" }, publicKey, sigBytes, digest);
  } catch {
    sigValid = false;
  }

  if (!sigValid) {
    return fail("BAD_SIG", "Ed25519 signature verification failed");
  }

  // 4. Verdict check
  if (receipt.verdict !== "PASS") {
    return fail("VERDICT_FAIL", `Receipt verdict is "${String(receipt.verdict)}", expected "PASS"`);
  }

  // 5. Mandatory limitations check
  if (
    !Array.isArray(receipt.limitations) ||
    receipt.limitations.length === 0 ||
    !receipt.limitations.every(
      (item) => typeof item === "string" && item.trim().length > 0 && item.length <= 280
    )
  ) {
    return fail("MISSING_LIMITATIONS", "Receipt must include at least one non-empty limitation string (<= 280 chars)");
  }

  // 6. COSM/2 visual card check (<= 220 UTF-8 bytes)
  if (typeof receipt.cosmCard !== "string" || !receipt.cosmCard.startsWith("COSM/2")) {
    return fail("INVALID_COSM_CARD", 'Receipt cosmCard must be a string starting with "COSM/2"');
  }
  const cosmBytes = encoder.encode(receipt.cosmCard).length;
  if (cosmBytes > MAX_COSM_CARD_BYTES) {
    return fail(
      "INVALID_COSM_CARD",
      `Receipt cosmCard is ${cosmBytes} bytes, exceeding ${MAX_COSM_CARD_BYTES} B limit`
    );
  }

  // 7. Blinded-control invariant check
  const controls = receipt.controls;
  if (
    !controls ||
    typeof controls !== "object" ||
    controls.blinded !== true ||
    !Number.isInteger(controls.planted) ||
    !Number.isInteger(controls.caught) ||
    controls.planted < 1 ||
    controls.caught < controls.planted
  ) {
    return fail(
      "WEAK_CHECK",
      `Blinded control invariant violated (blinded=${controls?.blinded}, caught=${controls?.caught}/${controls?.planted})`
    );
  }

  // 8. Freshness & expiration check
  const now = typeof options.now === "number" ? options.now : Date.now();
  if (issuedAtMs - now > MAX_FUTURE_SKEW_MS) {
    return fail("EXPIRED", "Receipt issuedAt is too far in the future");
  }
  if (receipt.expiresAt !== undefined) {
    const expiresAtMs = typeof receipt.expiresAt === "string" ? Date.parse(receipt.expiresAt) : NaN;
    if (!Number.isFinite(expiresAtMs)) {
      return fail("MALFORMED_RECEIPT", "Receipt expiresAt must be a valid ISO-8601 timestamp");
    }
    if (now > expiresAtMs) {
      return fail("EXPIRED", `Receipt expired at ${receipt.expiresAt}`);
    }
  }
  if (typeof options.maxAgeSecs === "number" && options.maxAgeSecs >= 0) {
    const ageSecs = (now - issuedAtMs) / 1000;
    if (ageSecs > options.maxAgeSecs) {
      return fail("EXPIRED", `Receipt age ${ageSecs.toFixed(1)}s exceeds maxAgeSecs ${options.maxAgeSecs}s`);
    }
  }

  // 9. Challenge invalidation check
  const rejectChallenged = options.rejectChallenged !== false;
  if (rejectChallenged) {
    const inlineChallenges = Array.isArray(receipt.challenges) ? receipt.challenges : [];
    const extChallenges = Array.isArray(options.externalChallenges) ? options.externalChallenges : [];
    const allChallenges = [...inlineChallenges, ...extChallenges];
    const active = allChallenges.find((c) => !c || c.status !== "dismissed");
    if (active) {
      return fail(
        "CHALLENGED",
        `Receipt has unresolved challenge ${active?.id || "unknown"} (status=${active?.status || "unknown"})`
      );
    }
  }

  return {
    ok: true,
    code: "PASS",
    receiptId: receipt.id,
    payloadSha256: digestHex,
    issuedAt: receipt.issuedAt,
    cosmCardBytes: cosmBytes,
    controls: {
      blinded: controls.blinded,
      planted: controls.planted,
      caught: controls.caught,
    },
    verifyMs: Number((nowMs() - t0).toFixed(3)),
  };
}

/**
 * Built-in self-test proving the 4 core invariants offline.
 */
export async function runSelfTest() {
  const { publicKey, privateKey, keyId } = await generateKeyPair();
  const basePayload = {
    id: "rcpt_selftest_001",
    issuedAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + 3600_000).toISOString(),
    issuer: "prove.customer0.dev",
    subject: { kind: "commit", ref: "acoyfellow/prove@main" },
    verdict: "PASS",
    controls: { blinded: true, planted: 3, caught: 3, ids: ["c1", "c2", "c3"] },
    limitations: ["Offline self-test only; no external network checks performed."],
    cosmCard: "COSM/2|card|v:PASS|id:rcpt_selftest_001|ctrl:3/3|lim:1",
  };

  // 1. Valid signed receipt -> PASS
  const validReceipt = await signReceipt(basePayload, privateKey, { keyId });
  const r1 = await verifyReceipt(validReceipt, { publicKey });
  if (!r1.ok || r1.code !== "PASS") {
    throw new Error(`Self-test 1 failed: expected PASS, got ${JSON.stringify(r1)}`);
  }

  // 2. Tampered byte -> FAIL (BAD_SIG)
  const tampered = structuredClone(validReceipt);
  tampered.id = "rcpt_selftest_002";
  const r2 = await verifyReceipt(tampered, { publicKey });
  if (r2.ok || r2.code !== "BAD_SIG") {
    throw new Error(`Self-test 2 failed: expected BAD_SIG, got ${JSON.stringify(r2)}`);
  }

  // 3. Un-caught blinded control -> FAIL (WEAK_CHECK)
  const weakReceipt = await signReceipt(
    { ...basePayload, controls: { blinded: true, planted: 3, caught: 2 } },
    privateKey,
    { keyId }
  );
  const r3 = await verifyReceipt(weakReceipt, { publicKey });
  if (r3.ok || r3.code !== "WEAK_CHECK") {
    throw new Error(`Self-test 3 failed: expected WEAK_CHECK, got ${JSON.stringify(r3)}`);
  }

  // 4. Unresolved challenge -> FAIL (CHALLENGED)
  const challenged = {
    ...structuredClone(validReceipt),
    challenges: [{ id: "chg_1", status: "open", reason: "Counterexample found", filedAt: new Date().toISOString() }],
  };
  const r4 = await verifyReceipt(challenged, { publicKey });
  if (r4.ok || r4.code !== "CHALLENGED") {
    throw new Error(`Self-test 4 failed: expected CHALLENGED, got ${JSON.stringify(r4)}`);
  }

  return { ok: true, results: [r1, r2, r3, r4] };
}

// Auto-run self-test when invoked directly via Node CLI
const isMain =
  typeof process !== "undefined" &&
  Array.isArray(process.argv) &&
  typeof process.argv[1] === "string" &&
  import.meta.url.endsWith(process.argv[1].replace(/\\/g, "/"));

if (isMain) {
  runSelfTest()
    .then((res) => {
      for (const r of res.results) {
        console.log(`${r.ok ? "PASS" : "FAIL"} (${r.code}) [${r.verifyMs} ms]${r.reason ? " - " + r.reason : ""}`);
      }
      console.log("Self-test passed: 4/4 invariants verified offline.");
    })
    .catch((err) => {
      console.error(err);
      process.exit(1);
    });
}
