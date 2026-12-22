import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadOrCreateKeyPair, sha256Hex } from './crypto.mjs';
import { openDatabase } from './db.mjs';
import { ProofGateService } from './service.mjs';

export const DEMO_AGENT_KEYS = {
  hwOps: 'pg_live_hw_ops_demo_key_2026',
  fieldOps: 'pg_live_field_ops_demo_key_2026',
};

export const DEMO_OPERATOR = {
  email: 'demo@proofgate.dev',
  password: 'DemoPass123!',
  name: 'Demo Operator',
};

export function seedDatabase(service, { force = false } = {}) {
  const existingOrg = service.getOrg();
  if (existingOrg && !force) {
    return { seeded: false, reason: 'Database already contains an organization' };
  }

  const org = service.createOrg({
    id: 'org_apical_labs',
    name: 'Apical & Hardware Labs',
    walletBalanceCents: 250000, // $2,500.00
    platformFeeBps: 200, // 2.0%
    planTier: 'sandbox',
    subscriptionStatus: 'inactive',
  });

  const demoUser = service.createUser({
    id: 'usr_demo_operator',
    orgId: org.id,
    email: DEMO_OPERATOR.email,
    name: DEMO_OPERATOR.name,
    password: DEMO_OPERATOR.password,
    role: 'owner',
  });

  const hwAgent = service.createAgent({
    id: 'agent_hw_ops',
    orgId: org.id,
    name: 'Hardware Ops Agent',
    rawApiKey: DEMO_AGENT_KEYS.hwOps,
    maxSingleMandateCents: 50000, // $500
    dailySpendLimitCents: 100000, // $1,000
    humanApprovalAboveCents: 15000, // $150
    allowedCategories: ['hardware_bench', 'beta_testing'],
    requireCoiCategories: [],
    requireNda: true,
  });

  const fieldAgent = service.createAgent({
    id: 'agent_field_ops',
    orgId: org.id,
    name: 'Field Dispatch Agent',
    rawApiKey: DEMO_AGENT_KEYS.fieldOps,
    maxSingleMandateCents: 150000, // $1,500
    dailySpendLimitCents: 300000, // $3,000
    humanApprovalAboveCents: 25000, // $250
    allowedCategories: ['field_maintenance'],
    requireCoiCategories: ['field_maintenance'],
    requireNda: false,
  });

  // Global vetted directory (orgId: null so all new SaaS signups see them)
  const contractors = [
    service.registerContractor({
      id: 'ctr_elena',
      orgId: null,
      name: 'Elena Vance',
      email: 'elena@rfbench.example',
      specialty: 'Embedded & RF Bench Engineer',
      categories: ['hardware_bench'],
      skills: ['ESP32', 'PCB bring-up', 'CAN bus', 'thermal', 'power rail'],
      equipment: ['Rigol MSO5074', 'FLIR E8', 'Saleae Logic Pro 16', 'Siglent SPD3303X'],
      location: 'Midland, MI',
      hourlyRateCents: 8500,
      coiVerified: true,
      coiExpiresAt: '2027-12-31T23:59:59.000Z',
      ndaSigned: true,
      rating: 4.95,
      completedJobs: 18,
    }),
    service.registerContractor({
      id: 'ctr_marcus',
      orgId: null,
      name: 'Marcus Cole',
      email: 'marcus@bleqa.example',
      specialty: 'Mobile & BLE Beta QA Lab',
      categories: ['beta_testing'],
      skills: ['Android', 'iOS', 'BLE stress testing', 'crash log triage', 'battery profiling'],
      equipment: ['8-device Android/iOS farm', 'Nordic nRF Sniffer', 'Monsoon Power Monitor'],
      location: 'Austin, TX',
      hourlyRateCents: 5500,
      coiVerified: false,
      ndaSigned: true,
      rating: 4.88,
      completedJobs: 31,
    }),
    service.registerContractor({
      id: 'ctr_devon',
      orgId: null,
      name: 'Devon Brooks',
      email: 'devon@tricityarbor.example',
      specialty: 'ISA Certified Arborist & Field Tech',
      categories: ['field_maintenance'],
      skills: ['storm damage inspection', 'ice-dam roof clearance', 'tree risk assessment', 'rigging'],
      equipment: ['bucket truck', 'thermal camera', 'chainsaw kit', 'drone camera'],
      location: 'Saginaw, MI',
      hourlyRateCents: 9500,
      coiVerified: true,
      coiExpiresAt: '2027-12-31T23:59:59.000Z',
      ndaSigned: true,
      rating: 4.92,
      completedJobs: 24,
    }),
    service.registerContractor({
      id: 'ctr_priya',
      orgId: null,
      name: 'Priya Nair',
      email: 'priya@rapidfab.example',
      specialty: 'Rapid Enclosure & CNC Prototyper',
      categories: ['hardware_bench'],
      skills: ['CAD', 'SLA 3D printing', 'FDM', 'IP65 gasket testing', 'CNC aluminum'],
      equipment: ['Bambu X1C', 'Formlabs Form 4', 'digital calipers', 'pressure leak rig'],
      location: 'Detroit, MI',
      hourlyRateCents: 7500,
      coiVerified: true,
      coiExpiresAt: '2027-11-30T23:59:59.000Z',
      ndaSigned: true,
      rating: 4.9,
      completedJobs: 14,
    }),
    service.registerContractor({
      id: 'ctr_kyle_uninsured',
      orgId: null,
      name: 'Kyle Vance (Uninsured)',
      email: 'kyle@sidegigs.example',
      specialty: 'General Handyman (No COI on file)',
      categories: ['field_maintenance'],
      skills: ['ladder work', 'roof patching', 'debris removal'],
      equipment: ['extension ladder', 'basic hand tools'],
      location: 'Bay City, MI',
      hourlyRateCents: 4000,
      coiVerified: false,
      coiExpiresAt: null,
      ndaSigned: false,
      rating: 4.1,
      completedJobs: 2,
    }),
  ];

  // Mandate 1: Auto-approved and settled with passing proof & Ed25519 receipt
  const m1 = service.createMandate({
    agentId: hwAgent.id,
    contractorId: 'ctr_elena',
    title: 'ESP32-S3 Power Rail & Brownout Bench Validation',
    description: 'Load-test 3.3V buck regulator rail under 450mA TX bursts, capture oscilloscope ripple waveform, and verify zero brownout resets over 100 cycles.',
    category: 'hardware_bench',
    budgetCents: 12000, // $120.00
    rubric: {
      min_pass_score: 0.85,
      checks: [
        { id: 'rail_voltage_v', label: '3.3V Rail Loaded Voltage (V)', type: 'numeric_range', field: 'rail_voltage_v', min: 3.15, max: 3.45, required: true, weight: 2 },
        { id: 'ripple_mvpp', label: 'Peak-to-Peak Ripple (mVpp)', type: 'numeric_range', field: 'ripple_mvpp', min: 0, max: 45, required: true, weight: 2 },
        { id: 'thermal_ok', label: 'Peak IC Temp Below 65C Confirmed', type: 'boolean_true', field: 'thermal_ok', required: true, weight: 1 },
        { id: 'boot_log', label: 'UART Boot Log Shows PASS', type: 'regex', field: 'boot_log', pattern: 'BROWNOUT_COUNT=0.*PASS', required: true, weight: 2 },
        { id: 'scope_csv', label: 'Oscilloscope Capture CSV (SHA-256)', type: 'artifact_present', artifact_name: 'scope_capture.csv', min_bytes: 64, required: true, weight: 2 },
      ],
    },
  });

  service.submitProof({
    submitToken: m1.submit_token,
    contractorId: 'ctr_elena',
    metrics: {
      rail_voltage_v: 3.31,
      ripple_mvpp: 28,
      thermal_ok: true,
      boot_log: 'cycles=100 BROWNOUT_COUNT=0 v_min=3.24V RESULT=PASS',
    },
    artifacts: [
      {
        name: 'scope_capture.csv',
        kind: 'telemetry',
        sha256: sha256Hex('rigol-mso5074-esp32s3-3v3-rail-capture-v1'),
        size_bytes: 18432,
      },
    ],
    notes: 'Tested with Siglent load at 450mA pulses; max buck inductor temp 49.4C.',
  });

  // Mandate 2: Paused at Human Approval Brake Pedal ($450 > $250 threshold)
  const m2 = service.createMandate({
    agentId: fieldAgent.id,
    contractorId: 'ctr_devon',
    title: 'Commercial Roof Ice-Dam & Limb Clearance Inspection',
    description: 'On-site inspection of north eaves at 777 W Gordonville Rd, clear overhanging deadwood limbs, submit GPS-stamped thermal photos and safety sign-off.',
    category: 'field_maintenance',
    budgetCents: 45000, // $450.00
    rubric: {
      min_pass_score: 0.9,
      checks: [
        { id: 'site_gps', label: 'On-Site Geofence Verification (Midland)', type: 'geofence', field: 'gps', lat: 43.5801, lng: -84.2472, max_meters: 500, required: true, weight: 2 },
        { id: 'inspected_at', label: 'Inspection Timestamp Freshness (<48h)', type: 'timestamp_within_hours', field: 'inspected_at', max_age_hours: 48, required: true, weight: 1 },
        { id: 'clearance_ft', label: 'Roofline Limb Clearance (ft)', type: 'numeric_range', field: 'clearance_ft', min: 6, max: 30, required: true, weight: 2 },
        { id: 'coi_confirmed', label: 'Active GL/COI Confirmed On-Site', type: 'boolean_true', field: 'coi_confirmed', required: true, weight: 2 },
        { id: 'after_photo', label: 'Completion Photo (SHA-256)', type: 'artifact_present', artifact_name: 'after_roof.jpg', min_bytes: 100, required: true, weight: 2 },
      ],
    },
  });

  // Mandate 3: Dispatched & open for live proof submission in the Contractor Portal
  const m3 = service.createMandate({
    agentId: hwAgent.id,
    contractorId: 'ctr_marcus',
    title: 'Android BLE Reconnect & Battery Drain Beta Test',
    description: 'Run 50 forced BLE disconnect/reconnect cycles across 3 Android versions, verify reconnect rate >= 96%, average latency <= 2500ms, and upload logcat dump.',
    category: 'beta_testing',
    budgetCents: 9500, // $95.00
    rubric: {
      min_pass_score: 0.85,
      checks: [
        { id: 'reconnect_rate_pct', label: 'BLE Reconnect Success Rate (%)', type: 'numeric_range', field: 'reconnect_rate_pct', min: 96, max: 100, required: true, weight: 3 },
        { id: 'avg_reconnect_ms', label: 'Average Reconnect Latency (ms)', type: 'numeric_range', field: 'avg_reconnect_ms', min: 50, max: 2500, required: true, weight: 2 },
        { id: 'zero_crashes', label: 'Zero Fatal App Crashes Confirmed', type: 'boolean_true', field: 'zero_crashes', required: true, weight: 2 },
        { id: 'summary_line', label: 'Test Summary Contains VERDICT=PASS', type: 'regex', field: 'summary_line', pattern: 'VERDICT=PASS', required: true, weight: 1 },
        { id: 'logcat_txt', label: 'Android Logcat Bundle (SHA-256)', type: 'artifact_present', artifact_name: 'ble_logcat.txt', min_bytes: 50, required: true, weight: 2 },
      ],
    },
  });

  return {
    seeded: true,
    org: { id: org.id, name: org.name, plan_tier: org.plan_tier },
    demo_operator: { id: demoUser.id, email: demoUser.email, password: DEMO_OPERATOR.password },
    agents: [
      { id: hwAgent.id, name: hwAgent.name, api_key: DEMO_AGENT_KEYS.hwOps },
      { id: fieldAgent.id, name: fieldAgent.name, api_key: DEMO_AGENT_KEYS.fieldOps },
    ],
    contractorsCount: contractors.length,
    mandates: [
      { id: m1.id, status: 'SETTLED', title: m1.title },
      { id: m2.id, status: 'PENDING_APPROVAL', title: m2.title },
      { id: m3.id, status: 'DISPATCHED', title: m3.title, submit_url: m3.submit_url },
    ],
  };
}

const isDirectRun =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectRun) {
  const dbPath = process.env.PROOFGATE_DB || path.resolve(process.cwd(), 'data', 'proofgate.db');
  const keyFilePath = process.env.PROOFGATE_KEY || path.resolve(process.cwd(), 'data', 'signing-key.json');
  const reset = process.argv.includes('--reset');

  const db = openDatabase(dbPath);
  if (reset) {
    db.exec('DELETE FROM webhook_deliveries; DELETE FROM waitlist_leads; DELETE FROM audit_chain; DELETE FROM submissions; DELETE FROM mandates; DELETE FROM contractors; DELETE FROM agents; DELETE FROM users; DELETE FROM orgs;');
    try {
      db.exec('DELETE FROM sqlite_sequence;');
    } catch {
      // sqlite_sequence only exists once an AUTOINCREMENT table has had an insert
    }
  }
  const keyPair = loadOrCreateKeyPair(keyFilePath);
  const service = new ProofGateService({ db, keyPair });
  const result = seedDatabase(service, { force: reset });

  console.log(JSON.stringify({ dbPath, keyId: keyPair.keyId, ...result, audit_chain: service.verifyAuditChain() }, null, 2));
  db.close();
}
