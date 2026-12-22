# proofgate-mcp

[![ProofGate MCP server](https://glama.ai/mcp/servers/pitcockchris79/proofgate-mcp/badges/score.svg)](https://glama.ai/mcp/servers/pitcockchris79/proofgate-mcp)

Zero-dependency stdio **Model Context Protocol (MCP)** bridge for **ProofGate** — connect Claude Desktop, Cursor, OpenClaw, or any MCP-compatible agent to ProofGate's spend guardrails, COI/NDA compliance checks, deterministic proof-of-work verifier, and tamper-evident audit chain.

## Glama MCP Server Listing

ProofGate MCP is listed on the [Glama MCP Server Directory](https://glama.ai/mcp/servers/pitcockchris79/proofgate-mcp). On Glama, you can:

- browse the server's tools and check its quality score
- test the server online using [MCP Inspector](https://glama.ai/mcp/inspector)

## Quick Start (`npx`)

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

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `PROOFGATE_URL` | No | `http://127.0.0.1:4310` | Base URL of your ProofGate instance (automatically appends `/mcp`) |
| `PROOFGATE_API_KEY` | Yes (production) | — | Agent Bearer API key scoped to your organization's spend limits & categories |

## Tools Exposed

| Tool | Description |
| --- | --- |
| `search_specialists` | Search vetted specialists & BYOC contractors by category, skills, equipment, rate, COI, and NDA. |
| `create_mandate` | Create a policy-checked hiring mandate with machine-verifiable verification rubric. |
| `get_mandate_status` | Inspect mandate escrow status, rubric results, and Ed25519-signed Proof Receipt. |
| `list_mandates` | List mandates filtered by status or category. |
| `get_policy_budget` | Check rolling 24h utilization, spend caps, and escrow balance. |
| `verify_audit_chain` | Verify SHA-256 hash links and Ed25519 signatures across the audit ledger. |

## Transport & Compatibility

- **Stdio bridge:** `npx -y proofgate-mcp` (this package) or Docker (`Dockerfile` included).
- **Streamable HTTP:** Point any MCP client directly at `<PROOFGATE_URL>/mcp` with `Authorization: Bearer <PROOFGATE_API_KEY>`.
- **Runtime requirements:** Node.js >= 20, zero external npm dependencies.

## License

MIT
