import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import path from 'node:path';
import readline from 'node:readline';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN = path.resolve(__dirname, '..', 'bin', 'proofgate-mcp.js');

test('standalone proofgate-mcp v1.2.0 exposes 10 tools and runs full safe mandate lifecycle locally', async () => {
  const cleanEnv = { ...process.env };
  delete cleanEnv.PROOFGATE_URL;
  delete cleanEnv.PROOFGATE_API_KEY;
  delete cleanEnv.PROOFGATE_DB;
  delete cleanEnv.PROOFGATE_KEY;

  const child = spawn(process.execPath, [BIN], {
    env: cleanEnv,
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  const waiters = new Map();
  const rl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    const msg = JSON.parse(trimmed);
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
    assert.equal(init.result.serverInfo.version, '1.2.0');

    const tools = await send({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    assert.equal(tools.result.tools.length, 10);

    const resources = await send({ jsonrpc: '2.0', id: 3, method: 'resources/list' });
    assert.equal(resources.result.resources.length, 2);

    const templates = await send({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: { name: 'list_rubric_templates', arguments: { category: 'hardware_bench' } },
    });
    assert.equal(templates.result.isError, false);
    assert.ok(templates.result.structuredContent.count >= 1);

    const specialists = await send({
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: { name: 'search_specialists', arguments: { category: 'hardware_bench', require_coi: true, require_nda: true } },
    });
    assert.equal(specialists.result.isError, false);
    assert.ok(specialists.result.structuredContent.count >= 1);
    const contractorId = specialists.result.structuredContent.specialists[0].id;

    const budgetBefore = await send({
      jsonrpc: '2.0',
      id: 6,
      method: 'tools/call',
      params: { name: 'get_policy_budget', arguments: {} },
    });
    const startWallet = budgetBefore.result.structuredContent.budget.org_wallet_balance_cents;

    // 1) Create mandate -> cancel_mandate refunds escrow cleanly
    const rubric = {
      min_pass_score: 0.9,
      checks: [
        { id: 'rail_v', label: '3.3V Rail', type: 'numeric_range', field: 'rail_v', min: 3.15, max: 3.45, required: true },
        { id: 'scope_csv', label: 'Scope CSV', type: 'artifact_present', artifact_name: 'scope.csv', min_bytes: 16, required: true },
      ],
    };
    const mCancel = await send({
      jsonrpc: '2.0',
      id: 7,
      method: 'tools/call',
      params: {
        name: 'create_mandate',
        arguments: { title: 'Test Cancel Mandate', category: 'hardware_bench', budget_cents: 5000, contractor_id: contractorId, rubric },
      },
    });
    assert.equal(mCancel.result.isError, false);
    const cancelId = mCancel.result.structuredContent.mandate.id;

    const cancelled = await send({
      jsonrpc: '2.0',
      id: 8,
      method: 'tools/call',
      params: { name: 'cancel_mandate', arguments: { mandate_id: cancelId, reason: 'Bench test rescheduled' } },
    });
    assert.equal(cancelled.result.isError, false);
    assert.equal(cancelled.result.structuredContent.mandate.status, 'REFUNDED');

    const budgetAfterCancel = await send({
      jsonrpc: '2.0',
      id: 9,
      method: 'tools/call',
      params: { name: 'get_policy_budget', arguments: {} },
    });
    assert.equal(budgetAfterCancel.result.structuredContent.budget.org_wallet_balance_cents, startWallet);

    // 2) Create mandate -> submit_proof settles -> verify_receipt passes
    const mSettle = await send({
      jsonrpc: '2.0',
      id: 10,
      method: 'tools/call',
      params: {
        name: 'create_mandate',
        arguments: { title: 'Test Settle Mandate', category: 'hardware_bench', budget_cents: 5000, contractor_id: contractorId, rubric },
      },
    });
    assert.equal(mSettle.result.isError, false);
    const settleId = mSettle.result.structuredContent.mandate.id;

    const fakeHash = crypto.createHash('sha256').update('time,voltage\n0,3.31\n1,3.30\n').digest('hex');
    const submitted = await send({
      jsonrpc: '2.0',
      id: 11,
      method: 'tools/call',
      params: {
        name: 'submit_proof',
        arguments: {
          mandate_id: settleId,
          metrics: { rail_v: 3.31 },
          artifacts: [{ name: 'scope.csv', kind: 'csv', sha256: fakeHash, size_bytes: 128 }],
          notes: 'Passed bench check',
        },
      },
    });
    assert.equal(submitted.result.isError, false);
    assert.equal(submitted.result.structuredContent.mandate.status, 'SETTLED');
    const receipt = submitted.result.structuredContent.receipt;
    assert.ok(receipt && receipt.signature);

    const verified = await send({
      jsonrpc: '2.0',
      id: 12,
      method: 'tools/call',
      params: { name: 'verify_receipt', arguments: { receipt } },
    });
    assert.equal(verified.result.isError, false);
    assert.equal(verified.result.structuredContent.ok, true);
    assert.equal(verified.result.structuredContent.verification.valid, true);

    const chain = await send({
      jsonrpc: '2.0',
      id: 13,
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
