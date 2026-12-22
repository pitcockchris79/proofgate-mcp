const SHA256_RE = /^[a-f0-9]{64}$/i;

export function haversineMeters(lat1, lng1, lat2, lng2) {
  const R = 6371000;
  const toRad = (deg) => (deg * Math.PI) / 180;
  const dLat = toRad(lat2 - lat1);
  const dLng = toRad(lng2 - lng1);
  const a =
    Math.sin(dLat / 2) * Math.sin(dLat / 2) +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLng / 2) * Math.sin(dLng / 2);
  const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
  return R * c;
}

function getMetric(metrics, field) {
  if (!metrics || typeof metrics !== 'object' || !field) return undefined;
  if (Object.prototype.hasOwnProperty.call(metrics, field)) {
    return metrics[field];
  }
  // Support dotted field access like "gps.lat"
  const parts = String(field).split('.');
  let cur = metrics;
  for (const part of parts) {
    if (cur === null || typeof cur !== 'object' || !Object.prototype.hasOwnProperty.call(cur, part)) {
      return undefined;
    }
    cur = cur[part];
  }
  return cur;
}

function evaluateCheck(check, metrics, artifacts, nowMs) {
  const id = check.id || check.field || check.artifact_name || check.type;
  const type = check.type;
  const label = check.label || id;
  const required = Boolean(check.required);
  const weight = typeof check.weight === 'number' && check.weight > 0 ? check.weight : 1;

  let passed = false;
  let actual = null;
  let detail = '';

  switch (type) {
    case 'numeric_range': {
      const val = getMetric(metrics, check.field);
      actual = val ?? null;
      const min = check.min ?? -Infinity;
      const max = check.max ?? Infinity;
      if (typeof val === 'number' && Number.isFinite(val)) {
        passed = val >= min && val <= max;
        detail = passed
          ? `${val} is within [${min}, ${max}]`
          : `${val} is outside [${min}, ${max}]`;
      } else {
        passed = false;
        detail = `Expected finite number for '${check.field}', got ${val === undefined ? 'missing' : typeof val}`;
      }
      break;
    }

    case 'boolean_true': {
      const val = getMetric(metrics, check.field);
      actual = val ?? null;
      passed = val === true;
      detail = passed ? 'Confirmed true' : `Expected true, got ${JSON.stringify(val)}`;
      break;
    }

    case 'equals': {
      const val = getMetric(metrics, check.field);
      actual = val ?? null;
      passed = val === check.expected;
      detail = passed
        ? `Matched expected value ${JSON.stringify(check.expected)}`
        : `Expected ${JSON.stringify(check.expected)}, got ${JSON.stringify(val)}`;
      break;
    }

    case 'regex': {
      const val = getMetric(metrics, check.field);
      actual = typeof val === 'string' ? val.slice(0, 200) : (val ?? null);
      if (typeof val !== 'string') {
        passed = false;
        detail = `Expected string for '${check.field}', got ${val === undefined ? 'missing' : typeof val}`;
        break;
      }
      try {
        const re = new RegExp(check.pattern, check.flags || '');
        passed = re.test(val);
        detail = passed
          ? `Matched /${check.pattern}/${check.flags || ''}`
          : `Did not match /${check.pattern}/${check.flags || ''}`;
      } catch (err) {
        passed = false;
        detail = `Invalid regex pattern: ${err.message}`;
      }
      break;
    }

    case 'artifact_present': {
      const minBytes = typeof check.min_bytes === 'number' ? check.min_bytes : 1;
      const matches = (Array.isArray(artifacts) ? artifacts : []).filter((a) => {
        if (!a || typeof a !== 'object') return false;
        if (check.artifact_name && a.name !== check.artifact_name) return false;
        if (check.kind && a.kind !== check.kind) return false;
        return true;
      });
      const validMatch = matches.find(
        (a) => typeof a.sha256 === 'string' && SHA256_RE.test(a.sha256) && Number(a.size_bytes) >= minBytes
      );
      if (validMatch) {
        passed = true;
        actual = { name: validMatch.name, sha256: validMatch.sha256, size_bytes: Number(validMatch.size_bytes) };
        detail = `Artifact '${validMatch.name}' (${validMatch.size_bytes} bytes) verified with SHA-256`;
      } else if (matches.length > 0) {
        const first = matches[0];
        actual = { name: first.name, sha256: first.sha256 || null, size_bytes: Number(first.size_bytes) || 0 };
        if (!SHA256_RE.test(String(first.sha256 || ''))) {
          detail = `Artifact '${first.name}' is missing a valid 64-char hex SHA-256 digest`;
        } else {
          detail = `Artifact '${first.name}' size ${first.size_bytes} bytes is below minimum ${minBytes} bytes`;
        }
      } else {
        passed = false;
        actual = null;
        detail = `Missing required artifact${check.artifact_name ? ` '${check.artifact_name}'` : ''}${check.kind ? ` (kind: ${check.kind})` : ''}`;
      }
      break;
    }

    case 'geofence': {
      const val = getMetric(metrics, check.field);
      actual = val ?? null;
      if (val && typeof val.lat === 'number' && typeof val.lng === 'number' && Number.isFinite(val.lat) && Number.isFinite(val.lng)) {
        const dist = haversineMeters(val.lat, val.lng, check.lat, check.lng);
        const rounded = Math.round(dist * 10) / 10;
        passed = dist <= check.max_meters;
        detail = passed
          ? `Within geofence (${rounded}m <= ${check.max_meters}m)`
          : `Outside geofence (${rounded}m > ${check.max_meters}m)`;
        actual = { lat: val.lat, lng: val.lng, distance_meters: rounded };
      } else {
        passed = false;
        detail = `Expected { lat, lng } coordinates for '${check.field}'`;
      }
      break;
    }

    case 'timestamp_within_hours': {
      const val = getMetric(metrics, check.field);
      actual = val ?? null;
      if (typeof val !== 'string' && typeof val !== 'number') {
        passed = false;
        detail = `Missing ISO timestamp for '${check.field}'`;
        break;
      }
      const tsMs = Date.parse(val);
      if (Number.isNaN(tsMs)) {
        passed = false;
        detail = `Invalid timestamp '${val}'`;
        break;
      }
      const ageHours = (nowMs - tsMs) / 3600000;
      const maxAge = typeof check.max_age_hours === 'number' ? check.max_age_hours : 24;
      // Allow up to 5 minutes (-0.083h) of minor clock skew
      passed = ageHours >= -0.083 && ageHours <= maxAge;
      const roundedAge = Math.round(ageHours * 100) / 100;
      detail = passed
        ? `Timestamp freshness OK (${roundedAge}h old, max ${maxAge}h)`
        : ageHours < -0.083
          ? `Timestamp is in the future (${roundedAge}h)`
          : `Timestamp too old (${roundedAge}h > ${maxAge}h max)`;
      break;
    }

    default: {
      passed = false;
      detail = `Unsupported check type '${type}'`;
      break;
    }
  }

  return { id, label, type, required, weight, passed, actual, detail };
}

/**
 * Deterministically evaluates a contractor's proof submission against a mandate rubric.
 */
export function verifySubmission({ rubric, submission, nowIso = new Date().toISOString() }) {
  const checks = Array.isArray(rubric?.checks) ? rubric.checks : [];
  const minPassScore = typeof rubric?.min_pass_score === 'number' ? rubric.min_pass_score : 0.85;
  const metrics = submission?.metrics && typeof submission.metrics === 'object' ? submission.metrics : {};
  const artifacts = Array.isArray(submission?.artifacts) ? submission.artifacts : [];
  const nowMs = Date.parse(nowIso);

  const results = checks.map((c) => evaluateCheck(c, metrics, artifacts, nowMs));
  const totalWeight = results.reduce((sum, r) => sum + r.weight, 0);
  const passedWeight = results.reduce((sum, r) => sum + (r.passed ? r.weight : 0), 0);
  const score = totalWeight > 0 ? Math.round((passedWeight / totalWeight) * 10000) / 10000 : 0;
  const requiredFailures = results.filter((r) => r.required && !r.passed).map((r) => r.id);
  const passed = results.length > 0 && requiredFailures.length === 0 && score >= minPassScore;

  return {
    passed,
    score,
    min_pass_score: minPassScore,
    total_weight: totalWeight,
    passed_weight: passedWeight,
    required_failures: requiredFailures,
    results,
    verified_at: nowIso,
  };
}
