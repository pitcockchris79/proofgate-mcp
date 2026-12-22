import crypto from 'node:crypto';

export const PLANS = {
  founding: {
    id: 'founding',
    name: 'Founding Partner',
    price_cents: 14900,
    interval: 'month',
    mandate_limit: 250,
    escrow_fee_bps: 200,
    badge: 'First 10 Teams — Locked For Life',
    description: 'Unlimited BYOC contractors, Slack/webhook approvals, Ed25519 receipts, and 3 custom rubrics built with you.',
  },
  starter: {
    id: 'starter',
    name: 'Starter',
    price_cents: 19900,
    interval: 'month',
    mandate_limit: 100,
    escrow_fee_bps: 200,
    badge: 'Best for Small Teams',
    description: 'Hosted Control Plane, MCP server keys, human approval queue, and tamper-evident audit chain.',
  },
  growth: {
    id: 'growth',
    name: 'Growth',
    price_cents: 79900,
    interval: 'month',
    mandate_limit: 1000,
    escrow_fee_bps: 150,
    badge: 'Scale Tier',
    description: '1.5% verified escrow fee, priority arbitration support, custom retention, and multi-agent policies.',
  },
};

export function createTestStripeSignature(rawBody, webhookSecret, tsSec = Math.floor(Date.now() / 1000)) {
  const payload = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : String(rawBody);
  const digest = crypto.createHmac('sha256', webhookSecret).update(`${tsSec}.${payload}`).digest('hex');
  return `t=${tsSec},v1=${digest}`;
}

export function verifyStripeWebhookSignature(
  rawBodyBuffer,
  sigHeader,
  webhookSecret,
  { toleranceSec = 300, nowSec = Math.floor(Date.now() / 1000) } = {}
) {
  if (!sigHeader || typeof sigHeader !== 'string' || !webhookSecret) {
    return { valid: false, reason: 'Missing signature header or webhook secret' };
  }

  let timestamp = null;
  const signatures = [];
  for (const pair of sigHeader.split(',')) {
    const idx = pair.indexOf('=');
    if (idx === -1) continue;
    const key = pair.slice(0, idx).trim();
    const val = pair.slice(idx + 1).trim();
    if (key === 't') timestamp = Number(val);
    if (key === 'v1' && val) signatures.push(val);
  }

  if (!timestamp || !Number.isFinite(timestamp) || signatures.length === 0) {
    return { valid: false, reason: 'Malformed Stripe-Signature header' };
  }

  if (Math.abs(nowSec - timestamp) > toleranceSec) {
    return { valid: false, reason: 'Webhook timestamp outside tolerance window' };
  }

  const bodyText = Buffer.isBuffer(rawBodyBuffer) ? rawBodyBuffer.toString('utf8') : String(rawBodyBuffer || '');
  const expectedHex = crypto
    .createHmac('sha256', webhookSecret)
    .update(`${timestamp}.${bodyText}`)
    .digest('hex');
  const expectedBuf = Buffer.from(expectedHex, 'hex');

  for (const sigHex of signatures) {
    if (!/^[a-f0-9]+$/i.test(sigHex)) continue;
    const providedBuf = Buffer.from(sigHex, 'hex');
    if (providedBuf.length === expectedBuf.length && crypto.timingSafeEqual(providedBuf, expectedBuf)) {
      return { valid: true, timestamp };
    }
  }

  return { valid: false, reason: 'No matching v1 HMAC signature' };
}

function getPriceIdForPlan(planId, env = process.env) {
  const key = `STRIPE_PRICE_${String(planId || '').toUpperCase()}`;
  return env[key] || null;
}

export async function createStripeCheckoutSession({ org, userEmail, planId = 'founding', baseUrl, env = process.env }) {
  const plan = PLANS[planId] || PLANS.founding;
  const secretKey = env.STRIPE_SECRET_KEY;
  const priceId = getPriceIdForPlan(plan.id, env);

  if (!secretKey || !priceId) {
    return {
      configured: false,
      mode: 'waitlist_fallback',
      plan,
      message: `Stripe keys not configured yet — use the Founding Partner request form or set STRIPE_SECRET_KEY + STRIPE_PRICE_${plan.id.toUpperCase()}.`,
    };
  }

  const params = new URLSearchParams({
    mode: 'subscription',
    'line_items[0][price]': priceId,
    'line_items[0][quantity]': '1',
    success_url: `${baseUrl}/app?billing=success&session_id={CHECKOUT_SESSION_ID}`,
    cancel_url: `${baseUrl}/app?billing=cancelled`,
    client_reference_id: org.id,
    'metadata[org_id]': org.id,
    'metadata[plan_tier]': plan.id,
    'subscription_data[metadata][org_id]': org.id,
    'subscription_data[metadata][plan_tier]': plan.id,
  });
  if (org.stripe_customer_id) {
    params.set('customer', org.stripe_customer_id);
  } else if (userEmail) {
    params.set('customer_email', userEmail);
  }

  const res = await fetch('https://api.stripe.com/v1/checkout/sessions', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${secretKey}`,
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: params.toString(),
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data?.error?.message || `Stripe Checkout error (HTTP ${res.status})`);
  }
  return {
    configured: true,
    mode: 'stripe_checkout',
    plan,
    session_id: data.id,
    url: data.url,
  };
}

export async function createStripeBillingPortalSession({ org, baseUrl, env = process.env }) {
  const secretKey = env.STRIPE_SECRET_KEY;
  if (!secretKey || !org?.stripe_customer_id) {
    return {
      configured: false,
      message: !secretKey
        ? 'Stripe is not configured yet (set STRIPE_SECRET_KEY).'
        : 'No active Stripe customer linked to this workspace yet.',
    };
  }

  const params = new URLSearchParams({
    customer: org.stripe_customer_id,
    return_url: `${baseUrl}/app`,
  });
  const res = await fetch('https://api.stripe.com/v1/billing_portal/sessions', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${secretKey}`,
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: params.toString(),
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data?.error?.message || `Stripe Billing Portal error (HTTP ${res.status})`);
  }
  return { configured: true, url: data.url };
}

export async function createStripeConnectOnboardingLink({ org, baseUrl, env = process.env }) {
  const secretKey = env.STRIPE_SECRET_KEY;
  if (!secretKey) {
    return {
      configured: false,
      message: 'Stripe Connect Express is ready for Phase 2 once STRIPE_SECRET_KEY is configured.',
    };
  }

  let accountId = org?.stripe_connect_account_id;
  if (!accountId) {
    const createParams = new URLSearchParams({
      type: 'express',
      'metadata[org_id]': org.id,
    });
    const acctRes = await fetch('https://api.stripe.com/v1/accounts', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${secretKey}`,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: createParams.toString(),
    });
    const acctData = await acctRes.json();
    if (!acctRes.ok) {
      throw new Error(acctData?.error?.message || `Stripe Connect account error (HTTP ${acctRes.status})`);
    }
    accountId = acctData.id;
  }

  const linkParams = new URLSearchParams({
    account: accountId,
    refresh_url: `${baseUrl}/app?connect=refresh`,
    return_url: `${baseUrl}/app?connect=complete`,
    type: 'account_onboarding',
  });
  const linkRes = await fetch('https://api.stripe.com/v1/account_links', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${secretKey}`,
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: linkParams.toString(),
  });
  const linkData = await linkRes.json();
  if (!linkRes.ok) {
    throw new Error(linkData?.error?.message || `Stripe Connect link error (HTTP ${linkRes.status})`);
  }
  return {
    configured: true,
    account_id: accountId,
    url: linkData.url,
  };
}
