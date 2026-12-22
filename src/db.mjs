import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';

export const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS orgs (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  wallet_balance_cents INTEGER NOT NULL DEFAULT 0,
  platform_fee_bps INTEGER NOT NULL DEFAULT 200,
  platform_revenue_cents INTEGER NOT NULL DEFAULT 0,
  plan_tier TEXT NOT NULL DEFAULT 'sandbox',
  subscription_status TEXT NOT NULL DEFAULT 'inactive',
  stripe_customer_id TEXT,
  stripe_subscription_id TEXT,
  stripe_connect_account_id TEXT,
  webhook_url TEXT,
  webhook_secret TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id),
  email TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'owner',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id),
  name TEXT NOT NULL,
  api_key_hash TEXT UNIQUE NOT NULL,
  api_key_prefix TEXT NOT NULL,
  max_single_mandate_cents INTEGER NOT NULL,
  daily_spend_limit_cents INTEGER NOT NULL,
  human_approval_above_cents INTEGER NOT NULL,
  allowed_categories_json TEXT NOT NULL,
  require_coi_categories_json TEXT NOT NULL,
  require_nda INTEGER NOT NULL DEFAULT 0,
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS contractors (
  id TEXT PRIMARY KEY,
  org_id TEXT REFERENCES orgs(id),
  name TEXT NOT NULL,
  email TEXT NOT NULL,
  specialty TEXT NOT NULL,
  categories_json TEXT NOT NULL,
  skills_json TEXT NOT NULL,
  equipment_json TEXT NOT NULL,
  location TEXT NOT NULL,
  hourly_rate_cents INTEGER NOT NULL,
  coi_verified INTEGER NOT NULL DEFAULT 0,
  coi_expires_at TEXT,
  nda_signed INTEGER NOT NULL DEFAULT 0,
  rating REAL NOT NULL DEFAULT 5.0,
  completed_jobs INTEGER NOT NULL DEFAULT 0,
  wallet_payout_cents INTEGER NOT NULL DEFAULT 0,
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mandates (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id),
  agent_id TEXT NOT NULL REFERENCES agents(id),
  contractor_id TEXT REFERENCES contractors(id),
  submit_token TEXT UNIQUE NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  category TEXT NOT NULL,
  budget_cents INTEGER NOT NULL,
  platform_fee_cents INTEGER NOT NULL,
  total_lock_cents INTEGER NOT NULL,
  rubric_json TEXT NOT NULL,
  status TEXT NOT NULL,
  policy_decision_json TEXT NOT NULL,
  approval_note TEXT,
  approved_by TEXT,
  verification_result_json TEXT,
  receipt_json TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS submissions (
  id TEXT PRIMARY KEY,
  mandate_id TEXT NOT NULL REFERENCES mandates(id),
  contractor_id TEXT REFERENCES contractors(id),
  metrics_json TEXT NOT NULL,
  artifacts_json TEXT NOT NULL,
  notes TEXT,
  verification_json TEXT NOT NULL,
  passed INTEGER NOT NULL,
  score REAL NOT NULL,
  submitted_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_chain (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  timestamp TEXT NOT NULL,
  event_type TEXT NOT NULL,
  org_id TEXT REFERENCES orgs(id),
  mandate_id TEXT,
  actor TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL,
  signature TEXT NOT NULL,
  key_id TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS waitlist_leads (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL,
  company TEXT,
  vertical TEXT,
  monthly_spend TEXT,
  notes TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id),
  mandate_id TEXT,
  event_type TEXT NOT NULL,
  target_url TEXT NOT NULL,
  status_code INTEGER,
  ok INTEGER NOT NULL DEFAULT 0,
  error TEXT,
  signature TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS funnel_events (
  id TEXT PRIMARY KEY,
  event_type TEXT NOT NULL,
  path TEXT,
  referrer TEXT,
  org_id TEXT,
  meta_json TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_mandates_status ON mandates(status);
CREATE INDEX IF NOT EXISTS idx_mandates_org ON mandates(org_id);
CREATE INDEX IF NOT EXISTS idx_mandates_agent_created ON mandates(agent_id, created_at);
CREATE INDEX IF NOT EXISTS idx_submissions_mandate ON submissions(mandate_id);
CREATE INDEX IF NOT EXISTS idx_audit_mandate ON audit_chain(mandate_id);
CREATE INDEX IF NOT EXISTS idx_users_org ON users(org_id);
CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_org ON webhook_deliveries(org_id, created_at);
CREATE INDEX IF NOT EXISTS idx_funnel_events_type_time ON funnel_events(event_type, created_at);
`;

function ensureColumn(db, tableName, columnName, definitionSql) {
  const cols = db.prepare(`PRAGMA table_info(${tableName})`).all();
  if (!cols.some((c) => c.name === columnName)) {
    db.exec(`ALTER TABLE ${tableName} ADD COLUMN ${columnName} ${definitionSql}`);
  }
}

function runMigrations(db) {
  ensureColumn(db, 'orgs', 'plan_tier', "TEXT NOT NULL DEFAULT 'sandbox'");
  ensureColumn(db, 'orgs', 'subscription_status', "TEXT NOT NULL DEFAULT 'inactive'");
  ensureColumn(db, 'orgs', 'stripe_customer_id', 'TEXT');
  ensureColumn(db, 'orgs', 'stripe_subscription_id', 'TEXT');
  ensureColumn(db, 'orgs', 'stripe_connect_account_id', 'TEXT');
  ensureColumn(db, 'orgs', 'webhook_url', 'TEXT');
  ensureColumn(db, 'orgs', 'webhook_secret', 'TEXT');

  ensureColumn(db, 'contractors', 'org_id', 'TEXT REFERENCES orgs(id)');
  ensureColumn(db, 'audit_chain', 'org_id', 'TEXT REFERENCES orgs(id)');
  db.exec('CREATE INDEX IF NOT EXISTS idx_audit_org ON audit_chain(org_id);');
  db.exec('CREATE INDEX IF NOT EXISTS idx_contractors_org ON contractors(org_id);');
}

export function openDatabase(dbPath = ':memory:') {
  const isMemory = !dbPath || dbPath === ':memory:';
  if (!isMemory) {
    fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
  }
  const db = new DatabaseSync(isMemory ? ':memory:' : path.resolve(dbPath));
  db.exec('PRAGMA foreign_keys = ON;');
  if (!isMemory) {
    db.exec('PRAGMA journal_mode = WAL;');
    db.exec('PRAGMA busy_timeout = 5000;');
  }
  db.exec(SCHEMA_SQL);
  runMigrations(db);
  return db;
}
