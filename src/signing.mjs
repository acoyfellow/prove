/**
 * Production signing for prove.customer0.dev.
 * The private key lives only in the PROVE_SIGNING_KEY Worker secret:
 * a PKCS8 PEM, or a base64/base64url (or plain JSON) Ed25519 private JWK.
 */

import {
  SCHEMA_VERSION,
  base64ToBytes,
  base64UrlToBytes,
  bytesToHex,
  exportPublicKeyPem,
  importPrivateKey,
  signReceipt,
} from "./ed25519-verify.mjs";

export const PROD_KEY_ID = "prove-prod-2026-12";
export const ISSUER = "prove.customer0.dev";
const ED25519 = { name: "Ed25519" };

async function toPrivateJwk(secret) {
  const text = secret.trim().replace(/\\n/g, "\n");
  if (text.includes("BEGIN PRIVATE KEY")) {
    return crypto.subtle.exportKey("jwk", await importPrivateKey(text));
  }
  const json = text.startsWith("{")
    ? text
    : new TextDecoder().decode(base64ToBytes(text.replace(/-/g, "+").replace(/_/g, "/")));
  return JSON.parse(json);
}

/** Returns { privateKey, publicKey, publicKeyPem, publicKeyJwk, publicKeyHex, kid }. Never puts key material in an error. */
export async function loadSigner(secret) {
  try {
    const { kty, crv, d, x } = await toPrivateJwk(secret);
    if (kty !== "OKP" || crv !== "Ed25519" || !d || !x) throw new Error("not an Ed25519 private key");
    const privateKey = await crypto.subtle.importKey("jwk", { kty, crv, d, x }, ED25519, false, ["sign"]);
    const publicKey = await crypto.subtle.importKey("jwk", { kty, crv, x }, ED25519, true, ["verify"]);
    // A JWK can carry an x that does not belong to d, so prove the pair matches.
    const probe = new TextEncoder().encode("prove key pair check");
    const sig = await crypto.subtle.sign(ED25519, privateKey, probe);
    if (!(await crypto.subtle.verify(ED25519, publicKey, sig, probe))) throw new Error("key pair mismatch");
    return {
      privateKey,
      publicKey,
      publicKeyPem: await exportPublicKeyPem(publicKey),
      publicKeyJwk: { kty, crv, x, kid: PROD_KEY_ID, alg: "EdDSA", use: "sig" },
      publicKeyHex: bytesToHex(base64UrlToBytes(x)),
      kid: PROD_KEY_ID,
    };
  } catch {
    throw new Error("PROVE_SIGNING_KEY is not a usable Ed25519 private key");
  }
}

/**
 * Signs a stored receipt. The server sets every field the verifier relies on, so a
 * submitter cannot choose the issue time, issuer, verdict or control counts separately
 * from the evidence. The signature covers everything except `signature` and `challenges`.
 */
export async function signStoredReceipt(body, { id, target, createdAt, signer }) {
  const { signature: _signature, expiresAt: _expiresAt, ...evidence } = body;
  const planted = body.blindedControls.length;
  const caught = body.blindedControls.filter((c) => c && c.caught === true).length;
  const verdict = body.status === "PASS" ? "PASS" : "FAIL";
  const signed = await signReceipt(
    {
      ...evidence,
      schema: SCHEMA_VERSION,
      id,
      issuer: ISSUER,
      issuedAt: createdAt,
      subject: { kind: body.lane, ref: target },
      verdict,
      controls: { blinded: true, planted, caught },
      cosmCard: `COSM/2|card|v:${verdict}|id:${id}|lane:${body.lane}|ctrl:${caught}/${planted}|lim:${body.limitations.length}`,
      attestation: {
        kind: "recorded",
        replayed: false,
        note: "prove.customer0.dev recorded this submitted receipt. It did not run the checks again.",
      },
      // GET /api/receipts/:id returns these too, so its body verifies as downloaded.
      created_at: createdAt,
      persisted: true,
    },
    signer.privateKey,
    { keyId: signer.kid }
  );
  signed.signature.kid = signer.kid;
  return signed;
}
