# prove

Live: https://prove.customer0.dev/

One shared verification & admission engine: Lane 1 (`pr` / Still Broken) + Lane 2 (`fleet` / Proving Ground) + COSM/2 receipts (pinned 2,471-byte parser) + Firstlight attestation (`c715b0c798a38f4034422385`).

## What it does

- **Lane 1 (`pr` — Still Broken):** runs the real npm `cookie` 0.6.0 (before), 0.7.0 (after), and three deliberately broken fixes in shuffled, unlabelled order against CVE-2024-47764, or runs your own `--check` command against `--base`, `--head`, and `--broken` copies/patches.
- **Lane 2 (`fleet` — Proving Ground):** runs real compiled Blood and C ledgers on up to 1,000 isolated `rv32i` computers with hostile infinite-loop neighbours, checking every COSM/2 card against an independent JS oracle and four blinded broken fleets.
- **Receipts & Challenges:** zero-storage replayable links (`/r/<id>`), offline verification (`prove verify receipt.json`), interactive challenges (`pr` inputs/broken fixes, `fleet` faults/seeds), OSC 9999 cards for `cloudterm`, stdio MCP server (`prove mcp`), and GitHub Actions workflow generator (`prove ci-init`).

## Quick start

```bash
# Lane 1: real CVE-2024-47764 demo
node cli/prove.mjs pr --demo

# Lane 1: your own repo
node cli/prove.mjs pr --base ../old --head . --check "npm test" --broken bug.patch

# Lane 2: 1,000 rv32i computers (Blood or C)
node cli/prove.mjs fleet --lang blood --vms 1000 --spinners 10

# Verify a receipt offline (with full replay)
node cli/prove.mjs verify receipt.json

# Run stdio MCP server (prove_pr, prove_fleet, prove_verify, prove_challenge)
node cli/prove.mjs mcp

# Print GitHub Actions workflow
node cli/prove.mjs ci-init
```

## Signed receipts

`POST /api/receipts` signs every receipt it stores with Ed25519 and returns the signed `receipt` plus a `header` value for `X-Prove-Receipt`. The public key is at [`/api/pubkey`](https://prove.customer0.dev/api/pubkey) (`mode: "production"`, `kid: "prove-prod-2026-12"`), and `src/ed25519-verify.mjs` checks receipts against it offline.

- **What the signature means:** prove.customer0.dev recorded this receipt at this time, and it has not changed since. Only holders of the publish token can submit a receipt, and the server does not run the checks again. The signed `attestation` field says so.
- **`POST /api/admit`** admits only receipts signed by that key in the last hour with no challenge. It returns 403 for tampered, demo-signed or challenged receipts, and for keys supplied by the caller.
- **After a challenge**, `GET /api/receipts/:id` shows the live `CHALLENGED` status, so that copy no longer matches its signature.
- **Older receipts** stored before signing was turned on stay unsigned.

The private key is the `PROVE_SIGNING_KEY` Worker secret (PKCS8 PEM, or a base64 Ed25519 private JWK). Without it the Worker runs in demo mode and stores receipts unsigned. With an unusable key these endpoints return 500.

### Publishing needs a token

`POST /api/receipts` requires the `PROVE_PUBLISH_TOKEN` Worker secret, sent as `Authorization: Bearer <token>` or `X-Prove-Publish-Token: <token>`. Without a valid token it returns 401. If the signing key is set but the publish token is not, it returns 503. Only demo mode with neither secret set accepts anonymous receipts, and it never signs them. Reading, admitting and challenging receipts need no token.

`--publish` reads the token from the `PROVE_PUBLISH_TOKEN` environment variable. Do not set it in a CI job that runs untrusted pull request code. The page's "Publish permanent URL" button sends no token, so it gets a 401 in production.

## Build & Deploy

```bash
npm test   # builds, then runs both suites
npx wrangler secret put PROVE_PUBLISH_TOKEN   # once, before the first deploy that needs it
npx wrangler deploy
```

Part of the [COSM ecosystem](https://cosm.customer0.dev).
