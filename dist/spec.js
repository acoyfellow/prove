export default `# \`prove.receipt.v1\` — Open Receipt Specification

Status: Draft v1 (Stable Wire Format)
Repository: \`acoyfellow/prove\`
Dependencies: None (Ed25519 + SHA-256 + UTF-8 JSON)

## 1. Overview

A \`prove.receipt.v1\` receipt is a self-contained, offline-verifiable cryptographic attestation that a verification suite ran against a specific subject, caught 100% of blinded planted-defect controls, declared its explicit limitations, and has not been invalidated by an unresolved challenge.

Verifiers MUST NOT require network calls to validate a receipt's signature, freshness, blinded controls, limitations, or visual card.

## 2. Canonical JSON Representation

Before hashing or signing, the receipt payload MUST be serialized to Canonical JSON:

1. Remove the top-level \`signature\` and \`challenges\` fields from the receipt object.
2. Encode as UTF-8 with zero insignificant whitespace.
3. For every JSON object (recursively):
   - Omit keys whose value is \`undefined\`.
   - Sort keys in ascending lexicographical order by UTF-16 code unit (\`a < b ? -1 : a > b ? 1 : 0\`).
4. Preserve array element order.
5. Serialize primitives with standard ECMAScript \`JSON.stringify\` semantics. Non-finite numbers (\`NaN\`, \`Infinity\`, \`-Infinity\`) are forbidden.

\`canonicalBytes = UTF8(canonicalize(receiptWithoutSignatureAndChallenges))\`

## 3. Cryptographic Signature

1. Compute the 32-byte SHA-256 digest of \`canonicalBytes\`:
   \`digest = SHA-256(canonicalBytes)\`
2. Sign the raw 32-byte \`digest\` using **Ed25519** (RFC 8032) with the issuer's private key:
   \`sig = Ed25519.Sign(privateKey, digest)\` (64 bytes)
3. Encode \`sig\` as unpadded \`base64url\` (86 ASCII characters) and \`digest\` as lowercase 64-character hex.
4. Attach the \`signature\` object:

\`\`\`json
"signature": {
  "alg": "Ed25519",
  "keyId": "issuer-key-2026-01",
  "payloadSha256": "<64-char lowercase hex>",
  "sig": "<86-char unpadded base64url>"
}
\`\`\`

Verification MUST recompute \`digest = SHA-256(canonicalBytes)\`, verify \`signature.payloadSha256 === hex(digest)\` (when present), and verify \`Ed25519.Verify(publicKey, sigBytes, digest)\`. Any mismatch MUST fail with \`BAD_SIG\`.

## 4. Receipt Schema

\`\`\`json
{
  "schema": "prove.receipt.v1",
  "id": "rcpt_01J...",
  "issuedAt": "2026-05-01T12:00:00.000Z",
  "expiresAt": "2026-05-02T12:00:00.000Z",
  "issuer": "prove.customer0.dev",
  "subject": {
    "kind": "commit",
    "ref": "acoyfellow/prove@main",
    "digest": "sha256:..."
  },
  "verdict": "PASS",
  "controls": {
    "blinded": true,
    "planted": 3,
    "caught": 3,
    "ids": ["ctrl-01", "ctrl-02", "ctrl-03"]
  },
  "checks": [
    { "name": "unit", "passed": true, "durationMs": 42 }
  ],
  "limitations": [
    "Offline verification only; does not prove production runtime availability."
  ],
  "cosmCard": "COSM/2|card|v:PASS|id:rcpt_01J|ctrl:3/3|sha:4e8c1a|lim:1",
  "challenges": [],
  "signature": {
    "alg": "Ed25519",
    "keyId": "issuer-key-2026-01",
    "payloadSha256": "...",
    "sig": "..."
  }
}
\`\`\`

### Required Top-Level Fields

| Field | Type | Requirement |
| --- | --- | --- |
| \`schema\` | \`string\` | MUST equal \`"prove.receipt.v1"\`. |
| \`id\` | \`string\` | Non-empty unique receipt identifier. |
| \`issuedAt\` | \`string\` | Valid ISO-8601 UTC timestamp. |
| \`subject\` | \`object\` | Non-null object identifying what was verified (\`kind\`, \`ref\`, optional \`digest\`). |
| \`verdict\` | \`string\` | \`"PASS"\` or \`"FAIL"\`. Admission gates MUST reject anything other than \`"PASS"\`. |
| \`controls\` | \`object\` | Blinded planted-defect control record (see Section 5). |
| \`limitations\` | \`string[]\` | Mandatory non-empty list of explicit scope limitations (see Section 6). |
| \`cosmCard\` | \`string\` | \`COSM/2\` visual summary card, \`<= 220\` UTF-8 bytes (see Section 7). |
| \`signature\` | \`object\` | Ed25519 signature over canonical SHA-256 payload (see Section 3). |

Optional fields: \`expiresAt\` (ISO-8601 UTC string), \`issuer\` (string), \`checks\` (array), \`challenges\` (array), \`meta\` (object).

## 5. Blinded-Control Invariant

A verification run that cannot catch planted defects proves nothing. Every \`prove.receipt.v1\` receipt MUST record its blinded controls in \`controls\`:

- \`controls.blinded\` MUST be \`true\`.
- \`controls.planted\` MUST be an integer \`>= 1\`.
- \`controls.caught\` MUST be an integer equal to \`controls.planted\` (100% catch rate; zero escaped controls).

If any condition fails, verification MUST fail with \`WEAK_CHECK\`.

## 6. Mandatory \`limitations\` Field

Every receipt MUST state what it did **not** verify:

- \`limitations\` MUST be a JSON array with \`length >= 1\`.
- Every entry MUST be a non-empty trimmed string (\`<= 280\` characters).

Missing or empty \`limitations\` MUST fail verification with \`MISSING_LIMITATIONS\`.

## 7. \`COSM/2\` Visual Card (\`<= 220 B\`)

Every receipt MUST include a compact \`cosmCard\` string for zero-bloat rendering in terminals, PR comments, and sidebar tiles:

- MUST be a string starting with \`COSM/2\`.
- UTF-8 encoded byte length MUST be \`<= 220\` bytes.

If missing, lacking the \`COSM/2\` prefix, or exceeding \`220\` UTF-8 bytes, verification MUST fail with \`INVALID_COSM_CARD\`.

## 8. Freshness & Expiration

- If \`expiresAt\` is present and \`now > Date.parse(expiresAt)\`, verification MUST fail with \`EXPIRED\`.
- If the verifier enforces \`maxAgeSecs\` and \`(now - Date.parse(issuedAt)) / 1000 > maxAgeSecs\`, verification MUST fail with \`EXPIRED\`.
- If \`Date.parse(issuedAt) - now > 60_000\` (more than 60 seconds in the future), verification MUST fail with \`EXPIRED\`.

## 9. Challenge Invalidation Semantics

Receipts are immutable once signed. Challenges are recorded in \`receipt.challenges\` (excluded from the issuer's signature payload so attaching a challenge preserves issuer signature verifiability) and/or supplied by the verifier's local challenge set.

Each challenge entry has the shape:

\`\`\`json
{
  "id": "chg_01...",
  "status": "open",
  "reason": "Reproduced counterexample on arm64",
  "filedAt": "2026-05-01T13:00:00.000Z"
}
\`\`\`

Valid \`status\` values:
- \`"open"\` — unresolved challenge.
- \`"upheld"\` — confirmed invalidation.
- \`"dismissed"\` — resolved and rejected; does not invalidate the receipt.

When \`rejectChallenged\` is enabled (the default), ANY inline or external challenge whose \`status !== "dismissed"\` MUST cause verification to fail with \`CHALLENGED\`.

## 10. Verification Order & Machine-Readable Error Codes

Verifiers MUST evaluate checks in this order so tampered payloads are never trusted:

1. \`MALFORMED_RECEIPT\` — invalid JSON, missing required structure, or invalid timestamps.
2. \`UNSUPPORTED_SCHEMA\` — \`schema !== "prove.receipt.v1"\`.
3. \`BAD_SIG\` — missing/invalid Ed25519 signature or SHA-256 mismatch.
4. \`VERDICT_FAIL\` — \`verdict !== "PASS"\`.
5. \`MISSING_LIMITATIONS\` — missing or empty \`limitations\`.
6. \`INVALID_COSM_CARD\` — missing, non-\`COSM/2\`, or \`> 220\` UTF-8 byte \`cosmCard\`.
7. \`WEAK_CHECK\` — blinded-control invariant violated (\`!blinded || planted < 1 || caught < planted\`).
8. \`EXPIRED\` — \`expiresAt\` elapsed, \`maxAgeSecs\` exceeded, or \`issuedAt\` in the future.
9. \`CHALLENGED\` — one or more unresolved (\`open\` or \`upheld\`) challenges present.

Admission gates MUST also return \`MISSING_RECEIPT\` (HTTP \`403 ADMISSION_DENIED\`) when no receipt is presented.

## 11. Transport Bindings

- **HTTP Header**: \`X-Prove-Receipt: <base64url(UTF8(JSON.stringify(receipt)))>\` (raw JSON MAY also be accepted).
- **MCP JSON-RPC**: \`params._meta.proveReceipt\` (either a receipt JSON object or base64url-encoded JSON string).
`;
