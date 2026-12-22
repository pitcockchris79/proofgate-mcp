#!/usr/bin/env node
import readline from 'node:readline';

const args = process.argv.slice(2);
if (args.includes('--version') || args.includes('-v')) {
  process.stdout.write('proofgate-mcp 1.0.1\n');
  process.exit(0);
}
if (args.includes('--help') || args.includes('-h')) {
  process.stdout.write(
    [
      'proofgate-mcp — Stdio MCP bridge for ProofGate Streamable HTTP (/mcp)',
      '',
      'Environment variables:',
      '  PROOFGATE_URL      Base URL of ProofGate server (default: http://127.0.0.1:4310)',
      '  PROOFGATE_API_KEY  Agent Bearer API key (required for authenticated servers)',
      '',
    ].join('\n')
  );
  process.exit(0);
}

const baseUrl = (process.env.PROOFGATE_URL || 'http://127.0.0.1:4310').replace(/\/+$/, '');
const mcpEndpoint = baseUrl.endsWith('/mcp') ? baseUrl : `${baseUrl}/mcp`;
const apiKey = process.env.PROOFGATE_API_KEY || '';

if (!apiKey) {
  process.stderr.write('[proofgate-mcp] Notice: PROOFGATE_API_KEY is unset; relying on server default local agent.\n');
}

const rl = readline.createInterface({
  input: process.stdin,
  crlfDelay: Infinity,
});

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
    process.stderr.write(`[proofgate-mcp] Bridge error: ${err.message}\n`);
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
