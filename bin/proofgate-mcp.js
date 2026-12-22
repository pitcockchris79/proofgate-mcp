#!/usr/bin/env node
import path from 'node:path';
import readline from 'node:readline';
import { loadOrCreateKeyPair } from '../src/crypto.mjs';
import { openDatabase } from '../src/db.mjs';
import { handleMcpRequest } from '../src/mcp-handler.mjs';
import { seedDatabase } from '../src/seed.mjs';
import { ProofGateService } from '../src/service.mjs';

const args = process.argv.slice(2);
if (args.includes('--version') || args.includes('-v')) {
  process.stdout.write('proofgate-mcp 1.1.0\n');
  process.exit(0);
}
if (args.includes('--help') || args.includes('-h')) {
  process.stdout.write(
    [
      'proofgate-mcp — Standalone zero-dependency MCP server for ProofGate',
      '',
      'Modes:',
      '  Standalone local mode (default when PROOFGATE_URL is unset):',
      '    Runs the complete ProofGate MCP server locally using Node.js built-ins',
      '    (node:sqlite + node:crypto Ed25519 signing). No external server required.',
      '',
      '  Optional remote mode (when PROOFGATE_URL is explicitly set):',
      '    Forwards JSON-RPC frames over Streamable HTTP to <PROOFGATE_URL>/mcp.',
      '',
      'Environment variables:',
      '  PROOFGATE_DB           SQLite path for standalone mode (default: :memory:)',
      '  PROOFGATE_KEY          Ed25519 key JSON path (default: next to PROOFGATE_DB or ephemeral)',
      '  PROOFGATE_NO_AUTO_SEED Set to 1 to disable demo seed data on empty DB',
      '  PROOFGATE_URL          Optional remote ProofGate base URL (enables remote mode)',
      '  PROOFGATE_API_KEY      Optional Bearer API key (scopes agent in standalone or remote mode)',
      '',
    ].join('\n')
  );
  process.exit(0);
}

const remoteBaseUrl = (process.env.PROOFGATE_URL || '').trim().replace(/\/+$/, '');
const apiKey = process.env.PROOFGATE_API_KEY || '';

const rl = readline.createInterface({
  input: process.stdin,
  crlfDelay: Infinity,
});

if (remoteBaseUrl) {
  const mcpEndpoint = remoteBaseUrl.endsWith('/mcp') ? remoteBaseUrl : `${remoteBaseUrl}/mcp`;
  if (!apiKey) {
    process.stderr.write('[proofgate-mcp] Notice: PROOFGATE_API_KEY is unset; relying on remote server default agent.\n');
  }

  async function forwardFrame(line) {
    const trimmed = line.trim();
    if (!trimmed) return;

    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch (err) {
      process.stdout.write(
        JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: `Parse error: ${err.message}` } }) + '\n'
      );
      return;
    }

    try {
      const headers = { 'Content-Type': 'application/json' };
      if (apiKey) headers.Authorization = `Bearer ${apiKey}`;

      const res = await fetch(mcpEndpoint, {
        method: 'POST',
        headers,
        body: JSON.stringify(parsed),
      });

      if (res.status === 202) return;
      const text = await res.text();
      if (!res.ok) {
        process.stderr.write(`[proofgate-mcp] Upstream HTTP ${res.status}: ${text.slice(0, 300)}\n`);
        if (parsed.id !== undefined) {
          process.stdout.write(
            JSON.stringify({
              jsonrpc: '2.0',
              id: parsed.id,
              error: { code: -32000, message: `ProofGate HTTP ${res.status}`, data: text.slice(0, 300) },
            }) + '\n'
          );
        }
        return;
      }

      if (text.trim()) {
        process.stdout.write(text.trim() + '\n');
      }
    } catch (err) {
      process.stderr.write(`[proofgate-mcp] Remote mode error: ${err.message}\n`);
      if (parsed.id !== undefined) {
        process.stdout.write(
          JSON.stringify({
            jsonrpc: '2.0',
            id: parsed.id,
            error: { code: -32000, message: `Failed to reach ${mcpEndpoint}: ${err.message}` },
          }) + '\n'
        );
      }
    }
  }

  let queue = Promise.resolve();
  rl.on('line', (line) => {
    queue = queue.then(() => forwardFrame(line));
  });
} else {
  const dbPath = (process.env.PROOFGATE_DB || '').trim() || ':memory:';
  const keyFilePath =
    (process.env.PROOFGATE_KEY || '').trim() ||
    (dbPath === ':memory:' ? null : path.join(path.dirname(path.resolve(dbPath)), 'signing-key.json'));

  const db = openDatabase(dbPath);
  const keyPair = loadOrCreateKeyPair(keyFilePath);
  const service = new ProofGateService({ db, keyPair });

  if (!service.getOrg() && process.env.PROOFGATE_NO_AUTO_SEED !== '1') {
    seedDatabase(service);
    process.stderr.write(
      `[proofgate-mcp] Standalone mode initialized (db=${dbPath}, key_id=${keyPair.keyId}) with demo seed data.\n`
    );
  }

  let defaultAgentId = null;
  if (apiKey) {
    const authed = service.authenticateAgent(apiKey);
    if (authed) {
      defaultAgentId = authed.id;
    } else {
      process.stderr.write('[proofgate-mcp] Warning: PROOFGATE_API_KEY did not match any active agent; using default agent.\n');
    }
  }
  if (!defaultAgentId) {
    const fallbackAgent = service.getAgentRow();
    defaultAgentId = fallbackAgent ? fallbackAgent.id : null;
  }

  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch (err) {
      process.stdout.write(
        JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: `Parse error: ${err.message}` } }) + '\n'
      );
      return;
    }

    const response = handleMcpRequest(parsed, { service, defaultAgentId });
    if (response !== null) {
      process.stdout.write(JSON.stringify(response) + '\n');
    }
  });

  rl.on('close', () => {
    try {
      db.close();
    } catch {
      // ignore
    }
  });
}
