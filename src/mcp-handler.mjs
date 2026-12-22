import { RUBRIC_TEMPLATES } from './rubric-templates.mjs';

export const MCP_PROTOCOL_VERSION = '2024-11-05';

export const MCP_TOOLS = [
  {
    name: 'search_specialists',
    description:
      'Search vetted human specialists and BYOC contractors by category, skill/equipment query, hourly rate, COI insurance status, and NDA compliance.',
    inputSchema: {
      type: 'object',
      properties: {
        category: {
          type: 'string',
          enum: ['hardware_bench', 'beta_testing', 'field_maintenance'],
          description: 'Filter by work category.',
        },
        query: {
          type: 'string',
          description: 'Keywords matching skills, equipment, specialty, or location (e.g. "ESP32 Rigol", "BLE", "arborist").',
        },
        max_hourly_rate_cents: {
          type: 'integer',
          description: 'Maximum hourly rate in integer cents.',
        },
        require_coi: {
          type: 'boolean',
          description: 'Only return contractors with active verified Certificate of Insurance (COI).',
        },
        require_nda: {
          type: 'boolean',
          description: 'Only return contractors with signed NDA on file.',
        },
      },
    },
  },
  {
    name: 'create_mandate',
    description:
      'Create a policy-checked hiring mandate with a machine-verifiable Proof-of-Work rubric and conditional escrow lock. Automatically enforces single-mandate caps, rolling 24h spend caps, COI/NDA gates, and human approval thresholds. Security boundary: mandates paused in PENDING_APPROVAL intentionally require a human operator (agents cannot self-approve over-cap spend).',
    inputSchema: {
      type: 'object',
      required: ['title', 'category', 'budget_cents', 'rubric'],
      properties: {
        title: { type: 'string', description: 'Concise work order title.' },
        description: { type: 'string', description: 'Detailed technical scope and acceptance expectations.' },
        category: {
          type: 'string',
          enum: ['hardware_bench', 'beta_testing', 'field_maintenance'],
        },
        budget_cents: {
          type: 'integer',
          description: 'Contractor payout budget in integer cents (platform fee is added on lock).',
        },
        contractor_id: {
          type: 'string',
          description: 'Optional specialist ID returned by search_specialists.',
        },
        rubric: {
          type: 'object',
          required: ['checks'],
          properties: {
            min_pass_score: { type: 'number', minimum: 0, maximum: 1 },
            checks: {
              type: 'array',
              minItems: 1,
              items: {
                type: 'object',
                required: ['id', 'type'],
                properties: {
                  id: { type: 'string' },
                  label: { type: 'string' },
                  type: {
                    type: 'string',
                    enum: [
                      'numeric_range',
                      'boolean_true',
                      'equals',
                      'regex',
                      'artifact_present',
                      'geofence',
                      'timestamp_within_hours',
                    ],
                  },
                  field: { type: 'string' },
                  min: { type: 'number' },
                  max: { type: 'number' },
                  expected: {},
                  pattern: { type: 'string' },
                  flags: { type: 'string' },
                  artifact_name: { type: 'string' },
                  kind: { type: 'string' },
                  min_bytes: { type: 'integer' },
                  lat: { type: 'number' },
                  lng: { type: 'number' },
                  max_meters: { type: 'number' },
                  max_age_hours: { type: 'number' },
                  required: { type: 'boolean' },
                  weight: { type: 'number' },
                },
              },
            },
          },
        },
      },
    },
  },
  {
    name: 'get_mandate_status',
    description:
      'Fetch a mandate by ID including escrow status, policy decision, verification breakdown, submissions, and signed Proof Receipt. Security boundary: PENDING_APPROVAL approvals and HELD_FOR_REVIEW dispute overrides are strictly human-operator-only.',
    inputSchema: {
      type: 'object',
      required: ['mandate_id'],
      properties: {
        mandate_id: { type: 'string' },
      },
    },
  },
  {
    name: 'list_mandates',
    description: 'List hiring mandates optionally filtered by status or category.',
    inputSchema: {
      type: 'object',
      properties: {
        status: {
          type: 'string',
          enum: ['PENDING_APPROVAL', 'REJECTED', 'DISPATCHED', 'HELD_FOR_REVIEW', 'SETTLED', 'REFUNDED'],
        },
        category: {
          type: 'string',
          enum: ['hardware_bench', 'beta_testing', 'field_maintenance'],
        },
        limit: { type: 'integer', minimum: 1, maximum: 100 },
      },
    },
  },
  {
    name: 'get_policy_budget',
    description: 'Inspect the authenticated agent policy guardrails, spend caps, rolling 24h utilization, and organization escrow balance.',
    inputSchema: {
      type: 'object',
      properties: {
        agent_id: { type: 'string', description: 'Optional agent ID (defaults to authenticated agent).' },
      },
    },
  },
  {
    name: 'verify_audit_chain',
    description: 'Cryptographically verify the entire SHA-256 hash-chained and Ed25519-signed ProofGate audit ledger.',
    inputSchema: {
      type: 'object',
      properties: {},
    },
  },
  {
    name: 'list_rubric_templates',
    description:
      'List prebuilt deterministic Proof-of-Work verification rubric templates (hardware bench, BLE beta QA, RF range, thermal soak, IP65 enclosure, field COI+geofence), optionally filtered by category.',
    inputSchema: {
      type: 'object',
      properties: {
        category: {
          type: 'string',
          enum: ['hardware_bench', 'beta_testing', 'field_maintenance'],
          description: 'Optional category filter.',
        },
      },
    },
  },
  {
    name: 'submit_proof',
    description:
      'Submit deliverable measurements, SHA-256-hashed artifacts, and notes against a mandate rubric for deterministic verification. Auto-settles and emits an Ed25519-signed Proof Receipt ONLY when every required check passes; otherwise holds the mandate in HELD_FOR_REVIEW with failure diagnostics (agents cannot override a failed check).',
    inputSchema: {
      type: 'object',
      properties: {
        mandate_id: {
          type: 'string',
          description: 'Mandate ID (used to resolve submit_token if submit_token is omitted).',
        },
        submit_token: {
          type: 'string',
          description: 'Contractor submission token from create_mandate/get_mandate_status.',
        },
        contractor_id: {
          type: 'string',
          description: 'Optional specialist/contractor ID submitting proof.',
        },
        metrics: {
          type: 'object',
          description: 'Measured numeric, boolean, string, or GPS/timestamp fields evaluated by the rubric.',
        },
        artifacts: {
          type: 'array',
          description: 'Submitted artifact metadata with SHA-256 digests and byte lengths.',
          items: {
            type: 'object',
            properties: {
              name: { type: 'string' },
              kind: { type: 'string' },
              sha256: { type: 'string' },
              size_bytes: { type: 'integer' },
            },
          },
        },
        notes: { type: 'string', description: 'Optional submission notes.' },
      },
    },
  },
  {
    name: 'cancel_mandate',
    description:
      'Cancel a PENDING_APPROVAL mandate or cancel and atomically refund a DISPATCHED mandate that has zero proof submissions back to the organization escrow balance. Reduces exposure without permitting agents to approve spend or override disputes.',
    inputSchema: {
      type: 'object',
      required: ['mandate_id'],
      properties: {
        mandate_id: { type: 'string', description: 'Mandate ID to cancel.' },
        reason: { type: 'string', description: 'Optional cancellation reason recorded in the audit ledger.' },
        agent_id: { type: 'string', description: 'Optional actor/agent ID (defaults to authenticated agent).' },
      },
    },
  },
  {
    name: 'verify_receipt',
    description:
      'Cryptographically verify an Ed25519-signed Proof Receipt returned upon mandate settlement (checks canonical payload hash and signature).',
    inputSchema: {
      type: 'object',
      required: ['receipt'],
      properties: {
        receipt: {
          type: 'object',
          description: 'Signed Proof Receipt object returned by submit_proof or get_mandate_status.',
        },
      },
    },
  },
];

function jsonRpcResult(id, result) {
  return { jsonrpc: '2.0', id, result };
}

function jsonRpcError(id, code, message, data = undefined) {
  const err = { code, message };
  if (data !== undefined) err.data = data;
  return { jsonrpc: '2.0', id, error: err };
}

function toolOk(payload) {
  return {
    content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
    structuredContent: payload,
    isError: false,
  };
}

function toolErr(payload) {
  return {
    content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
    structuredContent: payload,
    isError: true,
  };
}

export function handleMcpRequest(rpcMessage, { service, defaultAgentId = null }) {
  if (!rpcMessage || typeof rpcMessage !== 'object' || rpcMessage.jsonrpc !== '2.0' || !rpcMessage.method) {
    return jsonRpcError(rpcMessage?.id ?? null, -32600, 'Invalid JSON-RPC 2.0 request');
  }

  const { id, method, params = {} } = rpcMessage;

  // Notifications have no id and expect no response payload
  if (method.startsWith('notifications/') || id === undefined) {
    return null;
  }

  switch (method) {
    case 'initialize':
      return jsonRpcResult(id, {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: {
          tools: { listChanged: false },
          resources: { listChanged: false },
        },
        serverInfo: {
          name: 'proofgate',
          version: '1.2.0',
        },
      });

    case 'ping':
      return jsonRpcResult(id, {});

    case 'tools/list':
      return jsonRpcResult(id, { tools: MCP_TOOLS });

    case 'resources/list':
      return jsonRpcResult(id, {
        resources: [
          {
            uri: 'proofgate://audit/chain',
            name: 'ProofGate Audit Chain Integrity & Entries',
            mimeType: 'application/json',
          },
          {
            uri: 'proofgate://dashboard/summary',
            name: 'ProofGate Dashboard Summary',
            mimeType: 'application/json',
          },
        ],
      });

    case 'resources/read': {
      const uri = params?.uri;
      if (uri === 'proofgate://audit/chain') {
        const data = {
          integrity: service.verifyAuditChain(),
          entries: service.listAuditEntries(50),
        };
        return jsonRpcResult(id, {
          contents: [{ uri, mimeType: 'application/json', text: JSON.stringify(data, null, 2) }],
        });
      }
      if (uri === 'proofgate://dashboard/summary') {
        const data = service.getDashboardSummary();
        return jsonRpcResult(id, {
          contents: [{ uri, mimeType: 'application/json', text: JSON.stringify(data, null, 2) }],
        });
      }
      return jsonRpcError(id, -32002, `Unknown resource URI: ${uri}`);
    }

    case 'tools/call': {
      const toolName = params?.name;
      const args = params?.arguments && typeof params.arguments === 'object' ? params.arguments : {};

      try {
        switch (toolName) {
          case 'search_specialists': {
            const specialists = service.searchSpecialists({
              category: args.category,
              query: args.query,
              maxHourlyRateCents: args.max_hourly_rate_cents,
              requireCoi: Boolean(args.require_coi),
              requireNda: Boolean(args.require_nda),
            });
            return jsonRpcResult(id, toolOk({ count: specialists.length, specialists }));
          }

          case 'create_mandate': {
            const mandate = service.createMandate({
              agentId: args.agent_id || defaultAgentId,
              title: args.title,
              description: args.description || '',
              category: args.category,
              budgetCents: args.budget_cents,
              contractorId: args.contractor_id || null,
              rubric: args.rubric,
            });
            return jsonRpcResult(id, toolOk({ ok: true, mandate }));
          }

          case 'get_mandate_status': {
            const mandate = service.getMandateById(args.mandate_id);
            if (!mandate) {
              return jsonRpcResult(id, toolErr({ ok: false, error: `Mandate '${args.mandate_id}' not found` }));
            }
            return jsonRpcResult(id, toolOk({ ok: true, mandate }));
          }

          case 'list_mandates': {
            const mandates = service.listMandates({
              status: args.status,
              category: args.category,
              limit: args.limit || 50,
            });
            return jsonRpcResult(id, toolOk({ count: mandates.length, mandates }));
          }

          case 'get_policy_budget': {
            const budget = service.getAgentBudgetSummary(args.agent_id || defaultAgentId);
            return jsonRpcResult(id, toolOk({ ok: true, budget }));
          }

          case 'verify_audit_chain': {
            const integrity = service.verifyAuditChain();
            return jsonRpcResult(id, toolOk({ ok: integrity.valid, integrity }));
          }

          case 'list_rubric_templates': {
            const entries = Object.entries(RUBRIC_TEMPLATES).map(([templateId, tpl]) => ({
              id: templateId,
              ...tpl,
            }));
            const filtered = args.category ? entries.filter((t) => t.category === args.category) : entries;
            return jsonRpcResult(id, toolOk({ count: filtered.length, templates: filtered }));
          }

          case 'submit_proof': {
            let submitToken = args.submit_token || null;
            if (!submitToken && args.mandate_id) {
              const target = service.getMandateById(args.mandate_id);
              if (!target) {
                return jsonRpcResult(id, toolErr({ ok: false, error: `Mandate '${args.mandate_id}' not found` }));
              }
              submitToken = target.submit_token;
            }
            if (!submitToken) {
              return jsonRpcResult(
                id,
                toolErr({ ok: false, error: 'Either submit_token or mandate_id is required' })
              );
            }
            const result = service.submitProof({
              submitToken,
              contractorId: args.contractor_id || undefined,
              metrics: args.metrics && typeof args.metrics === 'object' ? args.metrics : {},
              artifacts: Array.isArray(args.artifacts) ? args.artifacts : [],
              notes: args.notes || '',
            });
            return jsonRpcResult(id, toolOk({ ok: true, ...result }));
          }

          case 'cancel_mandate': {
            const mandate = service.cancelMandate({
              mandateId: args.mandate_id,
              actor: args.agent_id || defaultAgentId || 'agent',
              reason: args.reason || 'Cancelled via MCP',
            });
            return jsonRpcResult(id, toolOk({ ok: true, mandate }));
          }

          case 'verify_receipt': {
            const verification = service.verifyReceipt(args.receipt);
            return jsonRpcResult(id, toolOk({ ok: verification.valid, verification }));
          }

          default:
            return jsonRpcError(id, -32601, `Unknown tool: ${toolName}`);
        }
      } catch (err) {
        return jsonRpcResult(
          id,
          toolErr({
            ok: false,
            error: err.message,
            code: err.name || 'Error',
            reasons: err.reasons || undefined,
            policy: err.details || undefined,
          })
        );
      }
    }

    default:
      return jsonRpcError(id, -32601, `Method not found: ${method}`);
  }
}
