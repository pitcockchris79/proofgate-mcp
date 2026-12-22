import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import path from 'node:path';
import readline from 'node:readline';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN = path.resolve(__dirname, '..', 'bin', 'proofgate-mcp.js');

test('standalone proofgate-mcp runs full MCP server locally without PROOFGATE_URL or API key', async () => {
  const cleanEnv = { ...process.env };
  delete cleanEnv.PROOFGATE_URL;
  delete cleanEnv.PROOFGATE_API_KEY;
  delete cleanEnv.PROOFGATE_DB;
  delete cleanEnv.PROOFGATE_KEY;

  const child = spawn(process.execPath, [BIN], {
    env: cleanEnv,
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  const responses = new Map();
  const waiters = new Map();
  const rl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    const msg = JSON.parse(trimmed);
    responses.set(msg.id, msg);
    if (waiters.has(msg.id)) {
      waiters.get(msg.id)(msg);
      waiters.delete(msg.id);
    }
  });

  function send(msg) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`Timeout waiting for id=${msg.id}`)), 5000);
      waiters.set(msg.id, (resp) => {
        clearTimeout(timer);
        resolve(resp);
      });
      child.stdin.write(JSON.stringify(msg) + '\n');
    });
  }

  try {
    const init = await send({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '1.0.0' } },
    });
    assert.equal(init.result.protocolVersion, '2024-11-05');
    assert.equal(init.result.serverInfo.version, '1.1.0');

    const tools = await send({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    assert.equal(tools.result.tools.length, 6);

    const resources = await send({ jsonrpc: '2.0', id: 3, method: 'resources/list' });
    assert.equal(resources.result.resources.length, 2);

    const specialists = await send({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: { name: 'search_specialists', arguments: {} },
    });
    assert.equal(specialists.result.isError, false);
    assert.ok(specialists.result.structuredContent.count >= 1);

    const budget = await send({
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: { name: 'get_policy_budget', arguments: {} },
    });
    assert.equal(budget.result.isError, false);
    assert.equal(budget.result.structuredContent.ok, true);

    const chain = await send({
      jsonrpc: '2.0',
      id: 6,
      method: 'tools/call',
      params: { name: 'verify_audit_chain', arguments: {} },
    });
    assert.equal(chain.result.isError, false);
    assert.equal(chain.result.structuredContent.ok, true);
    assert.equal(chain.result.structuredContent.integrity.valid, true);
  } finally {
    child.stdin.end();
    rl.close();
    child.kill('SIGTERM');
  }
});
