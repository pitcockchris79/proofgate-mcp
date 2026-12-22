# proofgate-mcp

[![ProofGate MCP server](https://glama.ai/mcp/servers/pitcockchris79/proofgate-mcp/badges/score.svg)](https://glama.ai/mcp/servers/pitcockchris79/proofgate-mcp)

Self-contained, standalone zero-dependency **Model Context Protocol (MCP)** server for **ProofGate** — runs entirely locally on Node.js built-ins (`node:sqlite` and `node:crypto`) with all **10 MCP tools** and **2 resources** implemented directly in `src/`. Enforce AI agent spend caps, rolling 24h limits, COI/NDA compliance checks, deterministic proof-of-work verification, and Ed25519-signed SHA-256 hash-chained audit logs — no external server or API key required.

## Glama MCP Server Listing

ProofGate MCP is listed on the [Glama MCP Server Directory](https://glama.ai/mcp/servers/pitcockchris79/proofgate-mcp). On Glama, you can:

- browse the server's tools and check its quality score
- test the server online using [MCP Inspector](https://glama.ai/mcp/inspector)

## Quick Start (Standalone Local Mode — Zero Config)

Runs locally in-process with built-in SQLite, Ed25519 signing, policy engine, rubric verifier, and seeded demo data. No external service or API key needed:

```json
{
  "mcpServers": {
    "proofgate": {
      "command": "npx",
      "args": ["-y", "proofgate-mcp"]
    }
  }
}
```

### Persistent Local Database (Optional)

Set `PROOFGATE_DB` to persist SQLite state and the Ed25519 signing key across restarts:

```json
{
  "mcpServers": {
    "proofgate": {
      "command": "npx",
      "args": ["-y", "proofgate-mcp"],
      "env": {
        "PROOFGATE_DB": "/path/to/proofgate.db"
      }
    }
  }
}
```

### Remote Hosted Mode (Optional)

To connect to a hosted multi-tenant ProofGate workspace instead of the local engine (e.g. `https://proofgate-app.fly.dev`), explicitly set `PROOFGATE_URL` and `PROOFGATE_API_KEY`:

```json
{
  "mcpServers": {
    "proofgate": {
      "command": "npx",
      "args": ["-y", "proofgate-mcp"],
      "env": {
        "PROOFGATE_URL": "https://proofgate-app.fly.dev",
        "PROOFGATE_API_KEY": "pg_live_your_agent_key"
      }
    }
  }
}
```

## Environment Variables

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `PROOFGATE_DB` | No | `:memory:` | SQLite file path for standalone local persistence |
| `PROOFGATE_KEY` | No | Next to `PROOFGATE_DB` (or ephemeral) | Path to Ed25519 signing key JSON file |
| `PROOFGATE_NO_AUTO_SEED` | No | unset | Set to `1` to skip auto-seeding demo data on an empty DB |
| `PROOFGATE_URL` | No | unset | Optional hosted ProofGate base URL (switches to remote Streamable HTTP mode) |
| `PROOFGATE_API_KEY` | No | unset | Optional Bearer API key (scopes agent in standalone or remote mode) |

## Tools Exposed (10 Tools)

| Tool | Description |
| --- | --- |
| `search_specialists` | Search vetted specialists & BYOC contractors by category, skills, equipment, rate, COI, and NDA. |
| `list_rubric_templates` | List the 6 prebuilt deterministic verification rubrics (optionally filtered by category). |
| `create_mandate` | Create a policy-checked hiring mandate with machine-verifiable verification rubric and escrow lock. |
| `get_mandate_status` | Inspect mandate escrow status, rubric results, and Ed25519-signed Proof Receipt. |
| `list_mandates` | List mandates filtered by status or category. |
| `submit_proof` | Submit evidence/metrics/SHA-256 artifact hashes for deterministic verification; auto-settles only if every required check passes. |
| `cancel_mandate` | Cancel a `PENDING_APPROVAL` mandate or cancel and refund an unsubmitted `DISPATCHED` mandate back to escrow. |
| `get_policy_budget` | Check rolling 24h utilization, spend caps, and escrow balance. |
| `verify_receipt` | Cryptographically verify an Ed25519-signed Proof Receipt offline (hash + signature). |
| `verify_audit_chain` | Verify SHA-256 hash links and Ed25519 signatures across the audit ledger. |

> **Intentional Security Boundary:** High-value approvals (`PENDING_APPROVAL`) and failed-proof dispute overrides (`HELD_FOR_REVIEW`) are strictly human-operator-only. AI agents cannot self-approve over-cap spend or override a failed verification check.

## Resources Exposed

| URI | Description |
| --- | --- |
| `proofgate://audit/chain` | Full audit chain integrity status and recent signed entries (`application/json`). |
| `proofgate://dashboard/summary` | Organization balance, mandate counts, and ledger summary (`application/json`). |

## Architecture (`src/`)

All MCP server logic runs locally with zero npm runtime dependencies:

- `src/mcp-handler.mjs` — JSON-RPC 2.0 MCP protocol handler (`initialize`, `ping`, `tools/list`, `tools/call`, `resources/list`, `resources/read`)
- `src/service.mjs` — atomic SQLite `BEGIN IMMEDIATE` escrow ledger, multi-tenant org scoping, and receipt signing
- `src/policy.mjs` — spend brake pedal (single-job cap, rolling 24h cap, category allowlist, COI expiry, NDA gate, human approval threshold)
- `src/verifier.mjs` — deterministic Proof-of-Work evaluator (7 check types + required-check veto)
- `src/crypto.mjs` — canonical JSON, SHA-256 hash chaining, Ed25519 key management & verification
- `src/db.mjs` — built-in `node:sqlite` (`DatabaseSync`, WAL mode) schema & migrations
- `src/rubric-templates.mjs` — 6 prebuilt hardware/QA/field rubric templates
- `src/seed.mjs` — demo organization, agents, specialists, and sample mandates

## Requirements

- **Node.js >= 22.5.0** (for built-in `node:sqlite`) — zero external npm dependencies.
- **Docker:** `Dockerfile` included (Node 24 slim, non-root `node` user).

## License

MIT
