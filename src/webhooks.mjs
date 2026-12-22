import crypto from 'node:crypto';
import { canonicalStringify, generateToken } from './crypto.mjs';

export function signWebhookPayload(rawJson, secret) {
  const mac = crypto.createHmac('sha256', String(secret || '')).update(rawJson).digest('hex');
  return `sha256=${mac}`;
}

export async function deliverOutboundWebhook({ db, org, mandateId = null, eventType, payload, timeoutMs = 4000 }) {
  if (!org || !org.webhook_url) {
    return null;
  }

  const secret = org.webhook_secret || '';
  const bodyObj = {
    event: eventType,
    org_id: org.id,
    mandate_id: mandateId,
    timestamp: new Date().toISOString(),
    data: payload,
  };
  const rawJson = canonicalStringify(bodyObj);
  const signature = signWebhookPayload(rawJson, secret);
  const deliveryId = generateToken('whd');
  const createdAt = new Date().toISOString();

  let statusCode = null;
  let ok = 0;
  let errorText = null;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(org.webhook_url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-ProofGate-Event': eventType,
        'X-ProofGate-Signature': signature,
      },
      body: rawJson,
      signal: controller.signal,
    });
    statusCode = res.status;
    ok = res.ok ? 1 : 0;
    if (!res.ok) {
      errorText = `HTTP ${res.status}`;
    }
  } catch (err) {
    ok = 0;
    errorText = err?.message || 'Webhook delivery failed';
  } finally {
    clearTimeout(timer);
  }

  db.prepare(
    `INSERT INTO webhook_deliveries
      (id, org_id, mandate_id, event_type, target_url, status_code, ok, error, signature, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(deliveryId, org.id, mandateId, eventType, org.webhook_url, statusCode, ok, errorText, signature, createdAt);

  return {
    id: deliveryId,
    org_id: org.id,
    mandate_id: mandateId,
    event_type: eventType,
    target_url: org.webhook_url,
    status_code: statusCode,
    ok: Boolean(ok),
    error: errorText,
    signature,
    created_at: createdAt,
  };
}
