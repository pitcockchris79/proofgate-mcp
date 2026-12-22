import { hashPassword, verifyPassword } from './auth.mjs';
import { PLANS } from './billing.mjs';
import {
  canonicalStringify,
  computeAuditHash,
  generateToken,
  hashApiKey,
  sha256Hex,
  signText,
  verifySignature,
} from './crypto.mjs';
import { evaluateContractorCompliance, evaluateMandatePolicy } from './policy.mjs';
import { verifySubmission } from './verifier.mjs';
import { deliverOutboundWebhook } from './webhooks.mjs';

const GENESIS_HASH = '0'.repeat(64);

export class PolicyError extends Error {
  constructor(message, reasons = [], details = {}) {
    super(message);
    this.name = 'PolicyError';
    this.statusCode = 403;
    this.reasons = reasons;
    this.details = details;
  }
}

export class ValidationError extends Error {
  constructor(message, statusCode = 400) {
    super(message);
    this.name = 'ValidationError';
    this.statusCode = statusCode;
  }
}

export class NotFoundError extends Error {
  constructor(message) {
    super(message);
    this.name = 'NotFoundError';
    this.statusCode = 404;
  }
}

export class AuthError extends Error {
  constructor(message = 'Invalid email or password', statusCode = 401) {
    super(message);
    this.name = 'AuthError';
    this.statusCode = statusCode;
  }
}

function parseJson(raw, fallback) {
  if (raw === null || raw === undefined) return fallback;
  if (typeof raw !== 'string') return raw;
  try {
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

function sanitizeOrg(row) {
  if (!row) return null;
  return {
    id: row.id,
    name: row.name,
    wallet_balance_cents: row.wallet_balance_cents,
    platform_fee_bps: row.platform_fee_bps,
    platform_revenue_cents: row.platform_revenue_cents,
    plan_tier: row.plan_tier || 'sandbox',
    subscription_status: row.subscription_status || 'inactive',
    stripe_customer_id: row.stripe_customer_id || null,
    stripe_subscription_id: row.stripe_subscription_id || null,
    stripe_connect_account_id: row.stripe_connect_account_id || null,
    webhook_url: row.webhook_url || null,
    webhook_secret: row.webhook_secret || null,
    created_at: row.created_at,
  };
}

function sanitizeUser(row) {
  if (!row) return null;
  return {
    id: row.id,
    org_id: row.org_id,
    email: row.email,
    name: row.name,
    role: row.role || 'owner',
    created_at: row.created_at,
  };
}

function hydrateAgent(row) {
  if (!row) return null;
  return {
    id: row.id,
    org_id: row.org_id,
    name: row.name,
    api_key_prefix: row.api_key_prefix,
    max_single_mandate_cents: row.max_single_mandate_cents,
    daily_spend_limit_cents: row.daily_spend_limit_cents,
    human_approval_above_cents: row.human_approval_above_cents,
    allowed_categories: parseJson(row.allowed_categories_json, []),
    require_coi_categories: parseJson(row.require_coi_categories_json, []),
    require_nda: Boolean(row.require_nda),
    active: Boolean(row.active),
    created_at: row.created_at,
  };
}

function hydrateContractor(row) {
  if (!row) return null;
  return {
    id: row.id,
    org_id: row.org_id || null,
    name: row.name,
    email: row.email,
    specialty: row.specialty,
    categories: parseJson(row.categories_json, []),
    skills: parseJson(row.skills_json, []),
    equipment: parseJson(row.equipment_json, []),
    location: row.location,
    hourly_rate_cents: row.hourly_rate_cents,
    coi_verified: Boolean(row.coi_verified),
    coi_expires_at: row.coi_expires_at || null,
    nda_signed: Boolean(row.nda_signed),
    rating: row.rating,
    completed_jobs: row.completed_jobs,
    wallet_payout_cents: row.wallet_payout_cents,
    active: Boolean(row.active),
    created_at: row.created_at,
  };
}

function hydrateMandate(row, contractorMap = null) {
  if (!row) return null;
  const contractor = contractorMap && row.contractor_id ? contractorMap.get(row.contractor_id) || null : null;
  return {
    id: row.id,
    org_id: row.org_id,
    agent_id: row.agent_id,
    contractor_id: row.contractor_id || null,
    contractor_name: contractor ? contractor.name : null,
    submit_token: row.submit_token,
    submit_url: `/submit/${row.submit_token}`,
    title: row.title,
    description: row.description,
    category: row.category,
    budget_cents: row.budget_cents,
    platform_fee_cents: row.platform_fee_cents,
    total_lock_cents: row.total_lock_cents,
    rubric: parseJson(row.rubric_json, { min_pass_score: 0.85, checks: [] }),
    status: row.status,
    policy_decision: parseJson(row.policy_decision_json, {}),
    approval_note: row.approval_note || null,
    approved_by: row.approved_by || null,
    verification_result: parseJson(row.verification_result_json, null),
    receipt: parseJson(row.receipt_json, null),
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

function hydrateSubmission(row) {
  if (!row) return null;
  return {
    id: row.id,
    mandate_id: row.mandate_id,
    contractor_id: row.contractor_id || null,
    metrics: parseJson(row.metrics_json, {}),
    artifacts: parseJson(row.artifacts_json, []),
    notes: row.notes || '',
    verification: parseJson(row.verification_json, null),
    passed: Boolean(row.passed),
    score: row.score,
    submitted_at: row.submitted_at,
  };
}

export class ProofGateService {
  constructor({ db, keyPair }) {
    this.db = db;
    this.keyPair = keyPair;
  }

  _inTx(fn) {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      this.db.exec('COMMIT');
      return result;
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // ignore rollback error if transaction already closed
      }
      throw err;
    }
  }

  appendAudit(eventType, mandateId, actor, payload = {}, orgId = null) {
    const timestamp = new Date().toISOString();
    const lastRow = this.db
      .prepare('SELECT seq, entry_hash FROM audit_chain ORDER BY seq DESC LIMIT 1')
      .get();
    const prevHash = lastRow ? lastRow.entry_hash : GENESIS_HASH;
    const nextSeq = lastRow ? Number(lastRow.seq) + 1 : 1;
    const payloadCanonical = canonicalStringify(payload);

    let effectiveOrgId = orgId;
    if (!effectiveOrgId && mandateId) {
      const m = this.db.prepare('SELECT org_id FROM mandates WHERE id = ?').get(mandateId);
      if (m) effectiveOrgId = m.org_id;
    }

    const entryHash = computeAuditHash({
      prevHash,
      seq: nextSeq,
      timestamp,
      eventType,
      mandateId,
      actor,
      payloadCanonical,
    });
    const signature = signText(entryHash, this.keyPair.privateKeyPem);

    this.db
      .prepare(
        `INSERT INTO audit_chain
          (seq, timestamp, event_type, org_id, mandate_id, actor, payload_json, prev_hash, entry_hash, signature, key_id)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        nextSeq,
        timestamp,
        eventType,
        effectiveOrgId || null,
        mandateId || null,
        actor,
        payloadCanonical,
        prevHash,
        entryHash,
        signature,
        this.keyPair.keyId
      );

    return {
      seq: nextSeq,
      timestamp,
      event_type: eventType,
      org_id: effectiveOrgId || null,
      mandate_id: mandateId || null,
      actor,
      payload,
      prev_hash: prevHash,
      entry_hash: entryHash,
      signature,
      key_id: this.keyPair.keyId,
    };
  }

  _buildReceiptPayload({ mandate, verification, artifacts, auditEntryHash, settledAt, settlementSource }) {
    const evidenceHashes = (Array.isArray(artifacts) ? artifacts : []).map((a) => ({
      name: a.name,
      kind: a.kind || 'file',
      sha256: a.sha256,
      size_bytes: Number(a.size_bytes) || 0,
    }));
    const receiptCore = {
      receipt_id: generateToken('rcpt'),
      mandate_id: mandate.id,
      title: mandate.title,
      category: mandate.category,
      contractor_id: mandate.contractor_id || null,
      budget_cents: mandate.budget_cents,
      platform_fee_cents: mandate.platform_fee_cents,
      total_lock_cents: mandate.total_lock_cents,
      verification_score: verification ? verification.score : null,
      verification_passed: verification ? verification.passed : false,
      settlement_source: settlementSource,
      evidence_hashes: evidenceHashes,
      audit_entry_hash: auditEntryHash,
      settled_at: settledAt,
      key_id: this.keyPair.keyId,
    };
    const coreCanonical = canonicalStringify(receiptCore);
    const receiptHash = sha256Hex(coreCanonical);
    const signature = signText(receiptHash, this.keyPair.privateKeyPem);
    return {
      ...receiptCore,
      receipt_hash: receiptHash,
      public_key_pem: this.keyPair.publicKeyPem,
      signature,
    };
  }

  verifyReceipt(receipt) {
    if (!receipt || typeof receipt !== 'object') {
      return { valid: false, reason: 'Receipt must be an object' };
    }
    const {
      receipt_hash: receiptHash,
      public_key_pem: publicKeyPem,
      signature,
      ...receiptCore
    } = receipt;
    if (!receiptHash || !signature || !publicKeyPem) {
      return { valid: false, reason: 'Receipt missing receipt_hash, signature, or public_key_pem' };
    }
    const recomputed = sha256Hex(canonicalStringify(receiptCore));
    if (recomputed !== receiptHash) {
      return { valid: false, reason: 'Receipt hash mismatch — payload has been modified' };
    }
    const sigOk = verifySignature(receiptHash, signature, publicKeyPem);
    if (!sigOk) {
      return { valid: false, reason: 'Ed25519 signature verification failed' };
    }
    return {
      valid: true,
      receipt_hash: receiptHash,
      key_id: receipt.key_id || null,
      matches_local_key: publicKeyPem === this.keyPair.publicKeyPem,
    };
  }

  verifyAuditChain() {
    const rows = this.db.prepare('SELECT * FROM audit_chain ORDER BY seq ASC').all();
    let expectedPrev = GENESIS_HASH;
    for (const row of rows) {
      if (row.prev_hash !== expectedPrev) {
        return {
          valid: false,
          total_entries: rows.length,
          head_hash: rows[rows.length - 1]?.entry_hash || GENESIS_HASH,
          broken_at_seq: row.seq,
          reason: `prev_hash mismatch at seq ${row.seq}`,
        };
      }
      const recomputed = computeAuditHash({
        prevHash: row.prev_hash,
        seq: row.seq,
        timestamp: row.timestamp,
        eventType: row.event_type,
        mandateId: row.mandate_id,
        actor: row.actor,
        payloadCanonical: row.payload_json,
      });
      if (recomputed !== row.entry_hash) {
        return {
          valid: false,
          total_entries: rows.length,
          head_hash: rows[rows.length - 1]?.entry_hash || GENESIS_HASH,
          broken_at_seq: row.seq,
          reason: `entry_hash mismatch at seq ${row.seq} (tampered row data)`,
        };
      }
      const sigOk = verifySignature(row.entry_hash, row.signature, this.keyPair.publicKeyPem);
      if (!sigOk) {
        return {
          valid: false,
          total_entries: rows.length,
          head_hash: rows[rows.length - 1]?.entry_hash || GENESIS_HASH,
          broken_at_seq: row.seq,
          reason: `Ed25519 signature invalid at seq ${row.seq}`,
        };
      }
      expectedPrev = row.entry_hash;
    }

    return {
      valid: true,
      total_entries: rows.length,
      head_hash: rows.length > 0 ? rows[rows.length - 1].entry_hash : GENESIS_HASH,
      broken_at_seq: null,
      reason: null,
    };
  }

  listAuditEntries(limit = 50, orgId = null) {
    const safeLimit = Math.min(Math.max(Number(limit) || 50, 1), 500);
    const rows = orgId
      ? this.db
          .prepare('SELECT * FROM audit_chain WHERE org_id = ? ORDER BY seq DESC LIMIT ?')
          .all(orgId, safeLimit)
      : this.db
          .prepare('SELECT * FROM audit_chain ORDER BY seq DESC LIMIT ?')
          .all(safeLimit);
    return rows.map((r) => ({
      seq: r.seq,
      timestamp: r.timestamp,
      event_type: r.event_type,
      org_id: r.org_id || null,
      mandate_id: r.mandate_id || null,
      actor: r.actor,
      payload: parseJson(r.payload_json, {}),
      prev_hash: r.prev_hash,
      entry_hash: r.entry_hash,
      signature: r.signature,
      key_id: r.key_id,
    }));
  }

  createOrg({
    id,
    name,
    walletBalanceCents = 0,
    platformFeeBps = 200,
    planTier = 'sandbox',
    subscriptionStatus = 'inactive',
    webhookUrl = null,
    webhookSecret = null,
  }) {
    const orgId = id || generateToken('org');
    const now = new Date().toISOString();
    const secret = webhookSecret || generateToken('whsec');
    this.db
      .prepare(
        `INSERT INTO orgs (
          id, name, wallet_balance_cents, platform_fee_bps, platform_revenue_cents,
          plan_tier, subscription_status, webhook_url, webhook_secret, created_at
        ) VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?, ?)`
      )
      .run(orgId, name, walletBalanceCents, platformFeeBps, planTier, subscriptionStatus, webhookUrl, secret, now);
    this.appendAudit(
      'ORG_CREATED',
      null,
      'system',
      { org_id: orgId, name, wallet_balance_cents: walletBalanceCents, platform_fee_bps: platformFeeBps, plan_tier: planTier },
      orgId
    );
    return this.getOrg(orgId);
  }

  getOrg(orgId) {
    if (orgId) {
      return this.db.prepare('SELECT * FROM orgs WHERE id = ?').get(orgId) || null;
    }
    return this.db.prepare('SELECT * FROM orgs ORDER BY created_at ASC LIMIT 1').get() || null;
  }

  createUser({ id, orgId, email, name, password, role = 'owner' }) {
    const normalizedEmail = String(email || '').trim().toLowerCase();
    if (!normalizedEmail || !normalizedEmail.includes('@')) {
      throw new ValidationError('A valid email address is required');
    }
    if (!password || String(password).length < 8) {
      throw new ValidationError('Password must be at least 8 characters');
    }
    const existing = this.db.prepare('SELECT id FROM users WHERE email = ?').get(normalizedEmail);
    if (existing) {
      throw new ValidationError('An account with that email already exists', 409);
    }
    const userId = id || generateToken('usr');
    const now = new Date().toISOString();
    const passwordHash = hashPassword(password);
    this.db
      .prepare(
        `INSERT INTO users (id, org_id, email, name, password_hash, role, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(userId, orgId, normalizedEmail, String(name || normalizedEmail.split('@')[0]).trim(), passwordHash, role, now);
    this.appendAudit('USER_REGISTERED', null, normalizedEmail, { user_id: userId, role }, orgId);
    return sanitizeUser(this.db.prepare('SELECT * FROM users WHERE id = ?').get(userId));
  }

  registerUserAndOrg({ email, password, name, orgName }) {
    const normalizedEmail = String(email || '').trim().toLowerCase();
    if (!normalizedEmail || !normalizedEmail.includes('@')) {
      throw new ValidationError('A valid email address is required');
    }
    if (!password || String(password).length < 8) {
      throw new ValidationError('Password must be at least 8 characters');
    }
    return this._inTx(() => {
      const existing = this.db.prepare('SELECT id FROM users WHERE email = ?').get(normalizedEmail);
      if (existing) {
        throw new ValidationError('An account with that email already exists', 409);
      }
      const cleanName = String(name || normalizedEmail.split('@')[0]).trim();
      const cleanOrgName = String(orgName || `${cleanName}'s Workspace`).trim();
      const org = this.createOrg({
        name: cleanOrgName,
        walletBalanceCents: 50000, // $500.00 sandbox balance
        platformFeeBps: 200,
        planTier: 'sandbox',
        subscriptionStatus: 'inactive',
      });
      const user = this.createUser({
        orgId: org.id,
        email: normalizedEmail,
        name: cleanName,
        password,
        role: 'owner',
      });
      const starterAgent = this.createAgent({
        orgId: org.id,
        name: 'Hardware Ops Agent',
        maxSingleMandateCents: 50000,
        dailySpendLimitCents: 100000,
        humanApprovalAboveCents: 15000,
        allowedCategories: ['hardware_bench', 'beta_testing', 'field_maintenance'],
        requireCoiCategories: ['field_maintenance'],
        requireNda: true,
      });
      return { user, org: sanitizeOrg(org), starter_agent: starterAgent };
    });
  }

  authenticateUser({ email, password }) {
    const normalizedEmail = String(email || '').trim().toLowerCase();
    if (!normalizedEmail || !password) {
      throw new AuthError('Email and password are required');
    }
    const row = this.db.prepare('SELECT * FROM users WHERE email = ?').get(normalizedEmail);
    if (!row || !verifyPassword(password, row.password_hash)) {
      throw new AuthError('Invalid email or password');
    }
    const org = this.getOrg(row.org_id);
    return { user: sanitizeUser(row), org: sanitizeOrg(org) };
  }

  getUserById(userId) {
    if (!userId) return null;
    const row = this.db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
    return row ? sanitizeUser(row) : null;
  }

  getUserByEmail(email) {
    if (!email) return null;
    const row = this.db.prepare('SELECT * FROM users WHERE email = ?').get(String(email).trim().toLowerCase());
    return row ? sanitizeUser(row) : null;
  }

  updateOrgWebhook({ orgId, webhookUrl, actor = 'operator' }) {
    const org = this.getOrg(orgId);
    if (!org) throw new NotFoundError(`Org '${orgId}' not found`);
    const cleaned = webhookUrl ? String(webhookUrl).trim() : null;
    if (cleaned && !/^https?:\/\//i.test(cleaned)) {
      throw new ValidationError('webhook_url must start with http:// or https://');
    }
    const secret = org.webhook_secret || generateToken('whsec');
    this.db
      .prepare('UPDATE orgs SET webhook_url = ?, webhook_secret = ? WHERE id = ?')
      .run(cleaned, secret, org.id);
    this.appendAudit(
      'WEBHOOK_UPDATED',
      null,
      actor,
      { webhook_url: cleaned, configured: Boolean(cleaned) },
      org.id
    );
    return sanitizeOrg(this.getOrg(org.id));
  }

  listWebhookDeliveries(orgId, limit = 25) {
    const safeLimit = Math.min(Math.max(Number(limit) || 25, 1), 100);
    const rows = this.db
      .prepare('SELECT * FROM webhook_deliveries WHERE org_id = ? ORDER BY created_at DESC LIMIT ?')
      .all(orgId, safeLimit);
    return rows.map((r) => ({ ...r, ok: Boolean(r.ok) }));
  }

  async dispatchWebhookForEvent({ orgId, mandateId = null, eventType, payload }) {
    const org = this.getOrg(orgId);
    if (!org || !org.webhook_url) return null;
    return deliverOutboundWebhook({ db: this.db, org, mandateId, eventType, payload });
  }

  applySubscriptionEvent({
    orgId,
    stripeCustomerId = null,
    stripeSubscriptionId = null,
    planTier = 'founding',
    subscriptionStatus = 'active',
    actor = 'stripe-webhook',
  }) {
    return this._inTx(() => {
      let org = orgId ? this.getOrg(orgId) : null;
      if (!org && stripeCustomerId) {
        org = this.db.prepare('SELECT * FROM orgs WHERE stripe_customer_id = ?').get(stripeCustomerId) || null;
      }
      if (!org && stripeSubscriptionId) {
        org = this.db.prepare('SELECT * FROM orgs WHERE stripe_subscription_id = ?').get(stripeSubscriptionId) || null;
      }
      if (!org) {
        throw new NotFoundError('No matching organization found for subscription event');
      }

      const plan = PLANS[planTier] || null;
      const nextFeeBps = plan ? plan.escrow_fee_bps : org.platform_fee_bps;
      const nextPlanTier = planTier || org.plan_tier;
      this.db
        .prepare(
          `UPDATE orgs
           SET plan_tier = ?,
               subscription_status = ?,
               platform_fee_bps = ?,
               stripe_customer_id = COALESCE(?, stripe_customer_id),
               stripe_subscription_id = COALESCE(?, stripe_subscription_id)
           WHERE id = ?`
        )
        .run(
          nextPlanTier,
          subscriptionStatus,
          nextFeeBps,
          stripeCustomerId,
          stripeSubscriptionId,
          org.id
        );

      const eventType = subscriptionStatus === 'active' ? 'SUBSCRIPTION_ACTIVATED' : 'SUBSCRIPTION_UPDATED';
      this.appendAudit(
        eventType,
        null,
        actor,
        {
          plan_tier: nextPlanTier,
          subscription_status: subscriptionStatus,
          platform_fee_bps: nextFeeBps,
          stripe_customer_id: stripeCustomerId,
          stripe_subscription_id: stripeSubscriptionId,
        },
        org.id
      );

      return sanitizeOrg(this.getOrg(org.id));
    });
  }

  recordWaitlistLead({ email, company = '', vertical = '', monthlySpend = '', notes = '' }) {
    const normalizedEmail = String(email || '').trim().toLowerCase();
    if (!normalizedEmail || !normalizedEmail.includes('@')) {
      throw new ValidationError('A valid email address is required');
    }
    const id = generateToken('lead');
    const createdAt = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO waitlist_leads (id, email, company, vertical, monthly_spend, notes, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        normalizedEmail,
        String(company || '').trim(),
        String(vertical || '').trim(),
        String(monthlySpend || '').trim(),
        String(notes || '').trim(),
        createdAt
      );
    this.appendAudit('WAITLIST_LEAD_CAPTURED', null, normalizedEmail, {
      lead_id: id,
      company: String(company || '').trim(),
      vertical: String(vertical || '').trim(),
    });
    return this.db.prepare('SELECT * FROM waitlist_leads WHERE id = ?').get(id);
  }

  listWaitlistLeads(limit = 100) {
    const safeLimit = Math.min(Math.max(Number(limit) || 100, 1), 500);
    return this.db
      .prepare('SELECT * FROM waitlist_leads ORDER BY created_at DESC LIMIT ?')
      .all(safeLimit);
  }

  fundOrgWallet({ orgId, amountCents, actor = 'operator', note = 'Escrow deposit' }) {
    if (!Number.isInteger(amountCents) || amountCents <= 0) {
      throw new ValidationError('amountCents must be a positive integer');
    }
    return this._inTx(() => {
      const org = this.getOrg(orgId);
      if (!org) throw new NotFoundError(`Org '${orgId}' not found`);
      const nextBalance = org.wallet_balance_cents + amountCents;
      this.db
        .prepare('UPDATE orgs SET wallet_balance_cents = ? WHERE id = ?')
        .run(nextBalance, org.id);
      this.appendAudit(
        'WALLET_FUNDED',
        null,
        actor,
        {
          org_id: org.id,
          amount_cents: amountCents,
          previous_balance_cents: org.wallet_balance_cents,
          new_balance_cents: nextBalance,
          note,
        },
        org.id
      );
      return sanitizeOrg(this.getOrg(org.id));
    });
  }

  createAgent({
    id,
    orgId,
    name,
    rawApiKey,
    maxSingleMandateCents,
    dailySpendLimitCents,
    humanApprovalAboveCents,
    allowedCategories = [],
    requireCoiCategories = [],
    requireNda = false,
    active = true,
  }) {
    const org = this.getOrg(orgId);
    if (!org) throw new NotFoundError(`Org '${orgId}' not found`);
    const agentId = id || generateToken('agent');
    const apiKey = rawApiKey || generateToken('pg_live');
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO agents (
          id, org_id, name, api_key_hash, api_key_prefix,
          max_single_mandate_cents, daily_spend_limit_cents, human_approval_above_cents,
          allowed_categories_json, require_coi_categories_json, require_nda, active, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        agentId,
        org.id,
        name,
        hashApiKey(apiKey),
        apiKey.slice(0, 12),
        maxSingleMandateCents,
        dailySpendLimitCents,
        humanApprovalAboveCents,
        JSON.stringify(allowedCategories),
        JSON.stringify(requireCoiCategories),
        requireNda ? 1 : 0,
        active ? 1 : 0,
        now
      );
    this.appendAudit(
      'AGENT_REGISTERED',
      null,
      'operator',
      {
        agent_id: agentId,
        name,
        max_single_mandate_cents: maxSingleMandateCents,
        daily_spend_limit_cents: dailySpendLimitCents,
        human_approval_above_cents: humanApprovalAboveCents,
        allowed_categories: allowedCategories,
      },
      org.id
    );
    return { ...hydrateAgent(this.db.prepare('SELECT * FROM agents WHERE id = ?').get(agentId)), api_key: apiKey };
  }

  authenticateAgent(rawApiKey) {
    if (!rawApiKey) return null;
    const row = this.db
      .prepare('SELECT * FROM agents WHERE api_key_hash = ?')
      .get(hashApiKey(rawApiKey));
    return row ? hydrateAgent(row) : null;
  }

  getAgentRow(agentId, orgId = null) {
    if (agentId) {
      const row = this.db.prepare('SELECT * FROM agents WHERE id = ?').get(agentId) || null;
      if (row && orgId && row.org_id !== orgId) return null;
      return row;
    }
    if (orgId) {
      return this.db.prepare('SELECT * FROM agents WHERE org_id = ? AND active = 1 ORDER BY created_at ASC LIMIT 1').get(orgId) || null;
    }
    return this.db.prepare('SELECT * FROM agents WHERE active = 1 ORDER BY created_at ASC LIMIT 1').get() || null;
  }

  getAgentDailySpentCents(agentId, nowIso = new Date().toISOString()) {
    const cutoffIso = new Date(Date.parse(nowIso) - 24 * 3600 * 1000).toISOString();
    const row = this.db
      .prepare(
        `SELECT COALESCE(SUM(budget_cents), 0) AS total
         FROM mandates
         WHERE agent_id = ?
           AND status IN ('DISPATCHED', 'HELD_FOR_REVIEW', 'SETTLED')
           AND created_at >= ?`
      )
      .get(agentId, cutoffIso);
    return Number(row?.total || 0);
  }

  getAgentBudgetSummary(agentId, orgId = null) {
    const row = this.getAgentRow(agentId, orgId);
    if (!row) throw new NotFoundError(`Agent '${agentId}' not found`);
    const org = this.getOrg(row.org_id);
    const dailySpentCents = this.getAgentDailySpentCents(row.id);
    return {
      ...hydrateAgent(row),
      org_wallet_balance_cents: org ? org.wallet_balance_cents : 0,
      platform_fee_bps: org ? org.platform_fee_bps : 200,
      daily_spent_24h_cents: dailySpentCents,
      daily_remaining_cents: Math.max(0, row.daily_spend_limit_cents - dailySpentCents),
    };
  }

  registerContractor({
    id,
    orgId = null,
    name,
    email,
    specialty,
    categories = [],
    skills = [],
    equipment = [],
    location = 'Remote',
    hourlyRateCents = 7500,
    coiVerified = false,
    coiExpiresAt = null,
    ndaSigned = false,
    rating = 5.0,
    completedJobs = 0,
    active = true,
  }) {
    if (!name || !email || !specialty) {
      throw new ValidationError('name, email, and specialty are required');
    }
    const hourly = Number(hourlyRateCents);
    if (!Number.isInteger(hourly) || hourly < 0) {
      throw new ValidationError('hourlyRateCents must be a non-negative integer');
    }
    const contractorId = id || generateToken('ctr');
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO contractors (
          id, org_id, name, email, specialty, categories_json, skills_json, equipment_json,
          location, hourly_rate_cents, coi_verified, coi_expires_at, nda_signed,
          rating, completed_jobs, wallet_payout_cents, active, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`
      )
      .run(
        contractorId,
        orgId || null,
        String(name).trim(),
        String(email).trim(),
        String(specialty).trim(),
        JSON.stringify(Array.isArray(categories) ? categories : [categories].filter(Boolean)),
        JSON.stringify(Array.isArray(skills) ? skills : String(skills).split(',').map((s) => s.trim()).filter(Boolean)),
        JSON.stringify(Array.isArray(equipment) ? equipment : String(equipment).split(',').map((s) => s.trim()).filter(Boolean)),
        String(location).trim(),
        hourly,
        coiVerified ? 1 : 0,
        coiExpiresAt || null,
        ndaSigned ? 1 : 0,
        Number(rating) || 5.0,
        Number(completedJobs) || 0,
        active ? 1 : 0,
        now
      );
    this.appendAudit(
      'CONTRACTOR_REGISTERED',
      null,
      'operator',
      {
        contractor_id: contractorId,
        name,
        categories,
        coi_verified: Boolean(coiVerified),
        nda_signed: Boolean(ndaSigned),
      },
      orgId || null
    );
    return hydrateContractor(this.db.prepare('SELECT * FROM contractors WHERE id = ?').get(contractorId));
  }

  _contractorMap() {
    const rows = this.db.prepare('SELECT * FROM contractors').all();
    const map = new Map();
    for (const r of rows) {
      map.set(r.id, hydrateContractor(r));
    }
    return map;
  }

  searchSpecialists({ orgId = null, category, query, maxHourlyRateCents, requireCoi = false, requireNda = false } = {}) {
    const nowIso = new Date().toISOString();
    const rows = orgId
      ? this.db
          .prepare('SELECT * FROM contractors WHERE active = 1 AND (org_id IS NULL OR org_id = ?)')
          .all(orgId)
      : this.db.prepare('SELECT * FROM contractors WHERE active = 1').all();
    const tokens = String(query || '')
      .toLowerCase()
      .split(/\s+/)
      .filter(Boolean);

    const results = [];
    for (const row of rows) {
      const c = hydrateContractor(row);
      if (category && !c.categories.includes(category)) continue;
      if (typeof maxHourlyRateCents === 'number' && c.hourly_rate_cents > maxHourlyRateCents) continue;
      const coiValid = c.coi_verified && (!c.coi_expires_at || c.coi_expires_at >= nowIso);
      if (requireCoi && !coiValid) continue;
      if (requireNda && !c.nda_signed) continue;

      let matchScore = 0;
      if (tokens.length > 0) {
        const haystack = [c.name, c.specialty, c.location, ...c.skills, ...c.equipment, ...c.categories]
          .join(' ')
          .toLowerCase();
        for (const t of tokens) {
          if (haystack.includes(t)) matchScore += 1;
        }
        if (matchScore === 0) continue;
      }
      results.push({ ...c, coi_active: coiValid, match_score: matchScore });
    }

    results.sort((a, b) => {
      if (b.match_score !== a.match_score) return b.match_score - a.match_score;
      if (b.rating !== a.rating) return b.rating - a.rating;
      return a.hourly_rate_cents - b.hourly_rate_cents;
    });
    return results;
  }

  createMandate({
    agentId,
    orgId = null,
    title,
    description = '',
    category,
    budgetCents,
    rubric,
    contractorId = null,
    nowIso = new Date().toISOString(),
  }) {
    if (!title || !category) {
      throw new ValidationError('title and category are required');
    }
    if (!rubric || !Array.isArray(rubric.checks) || rubric.checks.length === 0) {
      throw new ValidationError('rubric with at least one check is required');
    }
    const normalizedBudget = Number(budgetCents);

    return this._inTx(() => {
      const agent = this.getAgentRow(agentId, orgId);
      if (!agent) throw new NotFoundError(`Agent '${agentId || 'default'}' not found`);
      const org = this.getOrg(agent.org_id);
      if (!org) throw new NotFoundError(`Org '${agent.org_id}' not found`);
      const contractor = contractorId
        ? this.db.prepare('SELECT * FROM contractors WHERE id = ?').get(contractorId) || null
        : null;
      if (contractorId && (!contractor || (contractor.org_id && contractor.org_id !== org.id))) {
        throw new NotFoundError(`Contractor '${contractorId}' not found`);
      }

      const platformFeeCents = Number.isInteger(normalizedBudget) && normalizedBudget > 0
        ? Math.round((normalizedBudget * org.platform_fee_bps) / 10000)
        : 0;
      const dailySpentCents = this.getAgentDailySpentCents(agent.id, nowIso);

      const policy = evaluateMandatePolicy({
        agent,
        contractor,
        org,
        category,
        budgetCents: normalizedBudget,
        platformFeeCents,
        dailySpentCents,
        nowIso,
      });

      if (policy.decision === 'BLOCKED') {
        this.appendAudit(
          'POLICY_BLOCKED',
          null,
          agent.id,
          {
            title,
            category,
            contractor_id: contractorId,
            budget_cents: normalizedBudget,
            reasons: policy.reasons,
          },
          org.id
        );
        throw new PolicyError(
          `Mandate blocked by agent policy: ${policy.reasons.join('; ')}`,
          policy.reasons,
          policy
        );
      }

      const mandateId = generateToken('mnd');
      const submitToken = generateToken('sub');
      const totalLockCents = normalizedBudget + platformFeeCents;
      const status = policy.decision === 'AUTO_APPROVED' ? 'DISPATCHED' : 'PENDING_APPROVAL';

      this.db
        .prepare(
          `INSERT INTO mandates (
            id, org_id, agent_id, contractor_id, submit_token, title, description,
            category, budget_cents, platform_fee_cents, total_lock_cents,
            rubric_json, status, policy_decision_json, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          mandateId,
          org.id,
          agent.id,
          contractorId || null,
          submitToken,
          String(title).trim(),
          String(description || '').trim(),
          category,
          normalizedBudget,
          platformFeeCents,
          totalLockCents,
          JSON.stringify(rubric),
          status,
          JSON.stringify(policy),
          nowIso,
          nowIso
        );

      this.appendAudit(
        'MANDATE_CREATED',
        mandateId,
        agent.id,
        {
          title,
          category,
          contractor_id: contractorId,
          budget_cents: normalizedBudget,
          platform_fee_cents: platformFeeCents,
          total_lock_cents: totalLockCents,
          decision: policy.decision,
        },
        org.id
      );

      if (status === 'DISPATCHED') {
        this.db
          .prepare('UPDATE orgs SET wallet_balance_cents = wallet_balance_cents - ? WHERE id = ?')
          .run(totalLockCents, org.id);
        this.appendAudit(
          'ESCROW_LOCKED',
          mandateId,
          'system',
          {
            org_id: org.id,
            locked_cents: totalLockCents,
            budget_cents: normalizedBudget,
            platform_fee_cents: platformFeeCents,
          },
          org.id
        );
      } else {
        this.appendAudit(
          'APPROVAL_REQUIRED',
          mandateId,
          'policy-engine',
          {
            reasons: policy.reasons,
            budget_cents: normalizedBudget,
            threshold_cents: agent.human_approval_above_cents,
          },
          org.id
        );
      }

      return this.getMandateById(mandateId);
    });
  }

  approveMandate({ mandateId, orgId = null, approver = 'operator', note = 'Approved by operator', contractorId = undefined }) {
    return this._inTx(() => {
      const row = this.db.prepare('SELECT * FROM mandates WHERE id = ?').get(mandateId);
      if (!row || (orgId && row.org_id !== orgId)) {
        throw new NotFoundError(`Mandate '${mandateId}' not found`);
      }
      if (row.status !== 'PENDING_APPROVAL') {
        throw new ValidationError(`Mandate is '${row.status}', cannot approve (must be PENDING_APPROVAL)`, 409);
      }

      const org = this.getOrg(row.org_id);
      const agent = this.getAgentRow(row.agent_id);
      const nextContractorId = contractorId !== undefined ? contractorId : row.contractor_id;
      const contractor = nextContractorId
        ? this.db.prepare('SELECT * FROM contractors WHERE id = ?').get(nextContractorId) || null
        : null;
      if (nextContractorId && !contractor) {
        throw new NotFoundError(`Contractor '${nextContractorId}' not found`);
      }

      const compliance = evaluateContractorCompliance({ agent, contractor, category: row.category });
      if (!compliance.ok) {
        throw new PolicyError(`Contractor compliance failed: ${compliance.reasons.join('; ')}`, compliance.reasons);
      }

      if (org.wallet_balance_cents < row.total_lock_cents) {
        throw new PolicyError(
          `Insufficient organization escrow balance (${org.wallet_balance_cents} < ${row.total_lock_cents} cents)`,
          ['Insufficient organization escrow balance']
        );
      }

      const now = new Date().toISOString();
      this.db
        .prepare('UPDATE orgs SET wallet_balance_cents = wallet_balance_cents - ? WHERE id = ?')
        .run(row.total_lock_cents, org.id);
      this.db
        .prepare(
          `UPDATE mandates
           SET status = 'DISPATCHED', contractor_id = ?, approved_by = ?, approval_note = ?, updated_at = ?
           WHERE id = ?`
        )
        .run(nextContractorId || null, approver, note, now, mandateId);

      this.appendAudit('HUMAN_APPROVED', mandateId, approver, { note, contractor_id: nextContractorId || null }, org.id);
      this.appendAudit(
        'ESCROW_LOCKED',
        mandateId,
        'system',
        {
          org_id: org.id,
          locked_cents: row.total_lock_cents,
          budget_cents: row.budget_cents,
          platform_fee_cents: row.platform_fee_cents,
        },
        org.id
      );

      return this.getMandateById(mandateId);
    });
  }

  rejectMandate({ mandateId, orgId = null, approver = 'operator', note = 'Rejected by operator' }) {
    return this._inTx(() => {
      const row = this.db.prepare('SELECT * FROM mandates WHERE id = ?').get(mandateId);
      if (!row || (orgId && row.org_id !== orgId)) {
        throw new NotFoundError(`Mandate '${mandateId}' not found`);
      }
      if (row.status !== 'PENDING_APPROVAL') {
        throw new ValidationError(`Mandate is '${row.status}', cannot reject (must be PENDING_APPROVAL)`, 409);
      }
      const now = new Date().toISOString();
      this.db
        .prepare(
          `UPDATE mandates SET status = 'REJECTED', approved_by = ?, approval_note = ?, updated_at = ? WHERE id = ?`
        )
        .run(approver, note, now, mandateId);
      this.appendAudit('HUMAN_REJECTED', mandateId, approver, { note }, row.org_id);
      return this.getMandateById(mandateId);
    });
  }

  cancelMandate({ mandateId, orgId = null, actor = 'agent', reason = 'Cancelled by agent' }) {
    return this._inTx(() => {
      const row = this.db.prepare('SELECT * FROM mandates WHERE id = ?').get(mandateId);
      if (!row || (orgId && row.org_id !== orgId)) {
        throw new NotFoundError(`Mandate '${mandateId}' not found`);
      }
      const now = new Date().toISOString();
      if (row.status === 'PENDING_APPROVAL') {
        this.db
          .prepare(
            `UPDATE mandates SET status = 'REJECTED', approved_by = ?, approval_note = ?, updated_at = ? WHERE id = ?`
          )
          .run(actor, reason, now, mandateId);
        this.appendAudit(
          'MANDATE_CANCELLED',
          mandateId,
          actor,
          { previous_status: 'PENDING_APPROVAL', refunded_cents: 0, reason },
          row.org_id
        );
        return this.getMandateById(mandateId);
      }
      if (row.status === 'DISPATCHED') {
        const subCount = this.db
          .prepare('SELECT COUNT(*) AS c FROM submissions WHERE mandate_id = ?')
          .get(mandateId).c;
        if (subCount > 0) {
          throw new ValidationError('Cannot cancel a mandate that already has proof submissions', 409);
        }
        this.db
          .prepare('UPDATE orgs SET wallet_balance_cents = wallet_balance_cents + ? WHERE id = ?')
          .run(row.total_lock_cents, row.org_id);
        this.db
          .prepare(`UPDATE mandates SET status = 'REFUNDED', approval_note = ?, updated_at = ? WHERE id = ?`)
          .run(reason, now, mandateId);
        this.appendAudit(
          'MANDATE_CANCELLED',
          mandateId,
          actor,
          {
            org_id: row.org_id,
            previous_status: 'DISPATCHED',
            refunded_cents: row.total_lock_cents,
            reason,
          },
          row.org_id
        );
        return this.getMandateById(mandateId);
      }
      throw new ValidationError(`Mandate is '${row.status}' and cannot be cancelled`, 409);
    });
  }

  assignContractor({ mandateId, orgId = null, contractorId, actor = 'operator' }) {
    return this._inTx(() => {
      const row = this.db.prepare('SELECT * FROM mandates WHERE id = ?').get(mandateId);
      if (!row || (orgId && row.org_id !== orgId)) {
        throw new NotFoundError(`Mandate '${mandateId}' not found`);
      }
      if (!['PENDING_APPROVAL', 'DISPATCHED', 'HELD_FOR_REVIEW'].includes(row.status)) {
        throw new ValidationError(`Cannot assign contractor when mandate status is '${row.status}'`, 409);
      }
      const agent = this.getAgentRow(row.agent_id);
      const contractor = this.db.prepare('SELECT * FROM contractors WHERE id = ?').get(contractorId);
      if (!contractor || (contractor.org_id && contractor.org_id !== row.org_id)) {
        throw new NotFoundError(`Contractor '${contractorId}' not found`);
      }

      const compliance = evaluateContractorCompliance({ agent, contractor, category: row.category });
      if (!compliance.ok) {
        throw new PolicyError(`Contractor compliance failed: ${compliance.reasons.join('; ')}`, compliance.reasons);
      }

      const now = new Date().toISOString();
      this.db
        .prepare('UPDATE mandates SET contractor_id = ?, updated_at = ? WHERE id = ?')
        .run(contractorId, now, mandateId);
      this.appendAudit(
        'CONTRACTOR_ASSIGNED',
        mandateId,
        actor,
        { contractor_id: contractorId, contractor_name: contractor.name },
        row.org_id
      );
      return this.getMandateById(mandateId);
    });
  }

  getMandateById(mandateId, orgId = null) {
    const row = this.db.prepare('SELECT * FROM mandates WHERE id = ?').get(mandateId);
    if (!row || (orgId && row.org_id !== orgId)) return null;
    const cmap = this._contractorMap();
    const mandate = hydrateMandate(row, cmap);
    const submissions = this.db
      .prepare('SELECT * FROM submissions WHERE mandate_id = ? ORDER BY submitted_at DESC')
      .all(mandateId)
      .map(hydrateSubmission);
    return { ...mandate, submissions };
  }

  getMandateBySubmitToken(submitToken) {
    const row = this.db.prepare('SELECT * FROM mandates WHERE submit_token = ?').get(submitToken);
    if (!row) return null;
    const cmap = this._contractorMap();
    const mandate = hydrateMandate(row, cmap);
    const submissions = this.db
      .prepare('SELECT * FROM submissions WHERE mandate_id = ? ORDER BY submitted_at DESC')
      .all(row.id)
      .map(hydrateSubmission);
    return { ...mandate, submissions };
  }

  listMandates({ orgId = null, status, category, limit = 50 } = {}) {
    const safeLimit = Math.min(Math.max(Number(limit) || 50, 1), 200);
    const clauses = [];
    const params = [];
    if (orgId) {
      clauses.push('org_id = ?');
      params.push(orgId);
    }
    if (status) {
      clauses.push('status = ?');
      params.push(status);
    }
    if (category) {
      clauses.push('category = ?');
      params.push(category);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = this.db
      .prepare(`SELECT * FROM mandates ${where} ORDER BY created_at DESC LIMIT ?`)
      .all(...params, safeLimit);
    const cmap = this._contractorMap();
    return rows.map((r) => hydrateMandate(r, cmap));
  }

  submitProof({ submitToken, contractorId, metrics = {}, artifacts = [], notes = '', nowIso = new Date().toISOString() }) {
    return this._inTx(() => {
      const row = this.db.prepare('SELECT * FROM mandates WHERE submit_token = ?').get(submitToken);
      if (!row) throw new NotFoundError('Submission token not found');
      if (!['DISPATCHED', 'HELD_FOR_REVIEW'].includes(row.status)) {
        throw new ValidationError(`Mandate is '${row.status}' and not accepting proof submissions`, 409);
      }

      const rubric = parseJson(row.rubric_json, { min_pass_score: 0.85, checks: [] });
      const effectiveContractorId = contractorId || row.contractor_id || null;
      const verification = verifySubmission({
        rubric,
        submission: { metrics, artifacts, notes },
        nowIso,
      });

      const submissionId = generateToken('prsub');
      this.db
        .prepare(
          `INSERT INTO submissions (
            id, mandate_id, contractor_id, metrics_json, artifacts_json, notes,
            verification_json, passed, score, submitted_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          submissionId,
          row.id,
          effectiveContractorId,
          JSON.stringify(metrics || {}),
          JSON.stringify(Array.isArray(artifacts) ? artifacts : []),
          String(notes || ''),
          JSON.stringify(verification),
          verification.passed ? 1 : 0,
          verification.score,
          nowIso
        );

      this.appendAudit(
        'PROOF_SUBMITTED',
        row.id,
        effectiveContractorId || 'contractor',
        {
          submission_id: submissionId,
          artifact_count: Array.isArray(artifacts) ? artifacts.length : 0,
          artifact_hashes: (Array.isArray(artifacts) ? artifacts : []).map((a) => ({ name: a.name, sha256: a.sha256 })),
        },
        row.org_id
      );
      this.appendAudit(
        'PROOF_VERIFIED',
        row.id,
        'verifier-engine',
        {
          submission_id: submissionId,
          passed: verification.passed,
          score: verification.score,
          min_pass_score: verification.min_pass_score,
          required_failures: verification.required_failures,
        },
        row.org_id
      );

      let receipt = null;
      if (verification.passed) {
        if (effectiveContractorId) {
          this.db
            .prepare(
              `UPDATE contractors
               SET wallet_payout_cents = wallet_payout_cents + ?, completed_jobs = completed_jobs + 1
               WHERE id = ?`
            )
            .run(row.budget_cents, effectiveContractorId);
        }
        this.db
          .prepare('UPDATE orgs SET platform_revenue_cents = platform_revenue_cents + ? WHERE id = ?')
          .run(row.platform_fee_cents, row.org_id);

        const settledAudit = this.appendAudit(
          'ESCROW_SETTLED',
          row.id,
          'escrow-engine',
          {
            contractor_id: effectiveContractorId,
            payout_cents: row.budget_cents,
            platform_fee_cents: row.platform_fee_cents,
            score: verification.score,
          },
          row.org_id
        );

        receipt = this._buildReceiptPayload({
          mandate: { ...row, contractor_id: effectiveContractorId },
          verification,
          artifacts,
          auditEntryHash: settledAudit.entry_hash,
          settledAt: nowIso,
          settlementSource: 'AUTO_VERIFIED',
        });

        this.db
          .prepare(
            `UPDATE mandates
             SET status = 'SETTLED', contractor_id = ?, verification_result_json = ?, receipt_json = ?, updated_at = ?
             WHERE id = ?`
          )
          .run(effectiveContractorId, JSON.stringify(verification), JSON.stringify(receipt), nowIso, row.id);
      } else {
        this.db
          .prepare(
            `UPDATE mandates
             SET status = 'HELD_FOR_REVIEW', verification_result_json = ?, updated_at = ?
             WHERE id = ?`
          )
          .run(JSON.stringify(verification), nowIso, row.id);
        this.appendAudit(
          'DISPUTE_HELD',
          row.id,
          'escrow-engine',
          {
            submission_id: submissionId,
            score: verification.score,
            required_failures: verification.required_failures,
          },
          row.org_id
        );
      }

      const submission = hydrateSubmission(
        this.db.prepare('SELECT * FROM submissions WHERE id = ?').get(submissionId)
      );
      return {
        mandate: this.getMandateById(row.id),
        submission,
        verification,
        receipt,
      };
    });
  }

  resolveHeldMandate({ mandateId, orgId = null, action, arbitrator = 'operator', note = '' }) {
    const normalizedAction = String(action || '').toUpperCase();
    if (!['SETTLE', 'REFUND'].includes(normalizedAction)) {
      throw new ValidationError("action must be 'SETTLE' or 'REFUND'");
    }
    return this._inTx(() => {
      const row = this.db.prepare('SELECT * FROM mandates WHERE id = ?').get(mandateId);
      if (!row || (orgId && row.org_id !== orgId)) {
        throw new NotFoundError(`Mandate '${mandateId}' not found`);
      }
      if (row.status !== 'HELD_FOR_REVIEW') {
        throw new ValidationError(`Mandate is '${row.status}', cannot arbitrate (must be HELD_FOR_REVIEW)`, 409);
      }
      const now = new Date().toISOString();

      if (normalizedAction === 'SETTLE') {
        if (row.contractor_id) {
          this.db
            .prepare(
              `UPDATE contractors
               SET wallet_payout_cents = wallet_payout_cents + ?, completed_jobs = completed_jobs + 1
               WHERE id = ?`
            )
            .run(row.budget_cents, row.contractor_id);
        }
        this.db
          .prepare('UPDATE orgs SET platform_revenue_cents = platform_revenue_cents + ? WHERE id = ?')
          .run(row.platform_fee_cents, row.org_id);

        const settledAudit = this.appendAudit(
          'ARBITRATION_SETTLED',
          mandateId,
          arbitrator,
          {
            contractor_id: row.contractor_id,
            payout_cents: row.budget_cents,
            platform_fee_cents: row.platform_fee_cents,
            note,
          },
          row.org_id
        );
        const latestSub = this.db
          .prepare('SELECT * FROM submissions WHERE mandate_id = ? ORDER BY submitted_at DESC LIMIT 1')
          .get(mandateId);
        const receipt = this._buildReceiptPayload({
          mandate: row,
          verification: parseJson(row.verification_result_json, null),
          artifacts: latestSub ? parseJson(latestSub.artifacts_json, []) : [],
          auditEntryHash: settledAudit.entry_hash,
          settledAt: now,
          settlementSource: 'HUMAN_ARBITRATION',
        });

        this.db
          .prepare(`UPDATE mandates SET status = 'SETTLED', receipt_json = ?, updated_at = ? WHERE id = ?`)
          .run(JSON.stringify(receipt), now, mandateId);
      } else {
        this.db
          .prepare('UPDATE orgs SET wallet_balance_cents = wallet_balance_cents + ? WHERE id = ?')
          .run(row.total_lock_cents, row.org_id);
        this.db
          .prepare(`UPDATE mandates SET status = 'REFUNDED', updated_at = ? WHERE id = ?`)
          .run(now, mandateId);
        this.appendAudit(
          'ARBITRATION_REFUNDED',
          mandateId,
          arbitrator,
          { org_id: row.org_id, refunded_cents: row.total_lock_cents, note },
          row.org_id
        );
      }

      return this.getMandateById(mandateId);
    });
  }

  getDashboardSummary(orgId = null) {
    const org = this.getOrg(orgId);
    const effectiveOrgId = org ? org.id : null;
    const mandates = effectiveOrgId ? this.listMandates({ orgId: effectiveOrgId, limit: 100 }) : [];
    const agentRows = effectiveOrgId
      ? this.db.prepare('SELECT * FROM agents WHERE org_id = ? ORDER BY created_at ASC').all(effectiveOrgId)
      : this.db.prepare('SELECT * FROM agents ORDER BY created_at ASC').all();
    const agents = agentRows.map((a) => {
      const spent = this.getAgentDailySpentCents(a.id);
      return {
        ...hydrateAgent(a),
        daily_spent_24h_cents: spent,
        daily_remaining_cents: Math.max(0, a.daily_spend_limit_cents - spent),
      };
    });
    const contractors = this.searchSpecialists({ orgId: effectiveOrgId });
    const auditIntegrity = this.verifyAuditChain();

    const statusCounts = {
      PENDING_APPROVAL: 0,
      DISPATCHED: 0,
      HELD_FOR_REVIEW: 0,
      SETTLED: 0,
      REJECTED: 0,
      REFUNDED: 0,
    };
    let lockedEscrowCents = 0;
    let settledGmvCents = 0;

    for (const m of mandates) {
      statusCounts[m.status] = (statusCounts[m.status] || 0) + 1;
      if (m.status === 'DISPATCHED' || m.status === 'HELD_FOR_REVIEW') {
        lockedEscrowCents += m.total_lock_cents;
      }
      if (m.status === 'SETTLED') {
        settledGmvCents += m.budget_cents;
      }
    }

    return {
      org: sanitizeOrg(org),
      metrics: {
        wallet_balance_cents: org ? org.wallet_balance_cents : 0,
        locked_escrow_cents: lockedEscrowCents,
        settled_gmv_cents: settledGmvCents,
        platform_revenue_cents: org ? org.platform_revenue_cents : 0,
        status_counts: statusCounts,
        total_mandates: mandates.length,
        total_contractors: contractors.length,
      },
      agents,
      contractors,
      mandates,
      audit_chain: auditIntegrity,
      key_id: this.keyPair.keyId,
    };
  }
}
