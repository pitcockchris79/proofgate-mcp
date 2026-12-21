# proofgate-mcp

Zero-dependency stdio **Model Context Protocol (MCP)** bridge for **ProofGate** — connect Claude Desktop, Cursor, OpenClaw, or any MCP-compatible agent to ProofGate's spend guardrails, deterministic proof-of-work verifier, and conditional escrow dispatch.

## Usage (`npx`)

```json
{
  "mcpServers": {
    "proofgate": {
      "command": "npx",
      "args": ["-y", "proofgate-mcp"],
      "env": {
        "PROOFGATE_URL": "https://your-proofgate-host.example",
        "PROOFGATE_API_KEY": "pg_live_your_agent_key"
      }
    }
  }
}
```

## Environment Variables

| Variable | Required | Description |
| --- | --- | --- |
| `PROOFGATE_URL` | No (default `http://127.0.0.1:4310`) | Base URL of your ProofGate instance (automatically appends `/mcp`) |
| `PROOFGATE_API_KEY` | Yes (production) | Agent Bearer API key scoped to your org's spend limits & categories |

## Tools Exposed

- `search_specialists` — search vetted specialists & BYOC contractors by category, skills, equipment, rate, COI, and NDA.
- `create_mandate` — create a policy-checked hiring mandate with machine-verifiable verification rubric.
- `get_mandate_status` — inspect mandate escrow status, rubric results, and Ed25519-signed Proof Receipt.
- `list_mandates` — list mandates filtered by status or category.
- `get_policy_budget` — check rolling 24h utilization, spend caps, and escrow balance.
- `verify_audit_chain` — verify SHA-256 hash links and Ed25519 signatures across the audit ledger.

## License

MIT
