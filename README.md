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

## Build & Deploy

```bash
node build.mjs
npx wrangler deploy
```

Part of the [COSM ecosystem](https://cosm.customer0.dev).
