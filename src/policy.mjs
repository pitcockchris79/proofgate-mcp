function parseJsonArray(raw) {
  if (Array.isArray(raw)) return raw;
  try {
    const parsed = JSON.parse(raw || '[]');
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function formatCents(cents) {
  const sign = cents < 0 ? '-' : '';
  const abs = Math.abs(Math.round(Number(cents) || 0));
  return `${sign}$${(abs / 100).toFixed(2)}`;
}

/**
 * Evaluates hard policy blocks and human-in-the-loop approval thresholds
 * before an AI agent can lock escrow or dispatch a contractor.
 * All money values are integer cents.
 */
export function evaluateMandatePolicy({
  agent,
  contractor = null,
  org,
  category,
  budgetCents,
  platformFeeCents,
  dailySpentCents = 0,
  nowIso = new Date().toISOString(),
}) {
  const reasons = [];
  const totalLockCents = budgetCents + platformFeeCents;
  const allowedCategories = parseJsonArray(agent?.allowed_categories_json ?? agent?.allowed_categories);
  const requireCoiCategories = parseJsonArray(agent?.require_coi_categories_json ?? agent?.require_coi_categories);

  if (!agent || !agent.active) {
    reasons.push('Agent is deactivated');
  }

  if (!Number.isInteger(budgetCents) || budgetCents <= 0) {
    reasons.push('Budget must be a positive integer in cents');
  }

  if (!category || !allowedCategories.includes(category)) {
    reasons.push(`Category '${category}' is not in agent's allowed categories (${allowedCategories.join(', ') || 'none'})`);
  }

  if (agent && Number.isInteger(budgetCents) && budgetCents > agent.max_single_mandate_cents) {
    reasons.push(
      `Budget ${formatCents(budgetCents)} exceeds single-mandate cap of ${formatCents(agent.max_single_mandate_cents)}`
    );
  }

  if (agent && Number.isInteger(budgetCents) && dailySpentCents + budgetCents > agent.daily_spend_limit_cents) {
    reasons.push(
      `Exceeds rolling 24h daily spend cap (${formatCents(dailySpentCents)} spent + ${formatCents(budgetCents)} requested > ${formatCents(agent.daily_spend_limit_cents)} limit)`
    );
  }

  if (org && Number.isInteger(totalLockCents) && org.wallet_balance_cents < totalLockCents) {
    reasons.push(
      `Insufficient organization escrow balance (${formatCents(org.wallet_balance_cents)} available < ${formatCents(totalLockCents)} required including fee)`
    );
  }

  if (contractor) {
    if (!contractor.active) {
      reasons.push(`Contractor '${contractor.name}' is inactive`);
    }
    if (requireCoiCategories.includes(category)) {
      const coiExpired = contractor.coi_expires_at && contractor.coi_expires_at < nowIso;
      if (!contractor.coi_verified || coiExpired) {
        const detail = !contractor.coi_verified
          ? 'not verified'
          : `expired ${contractor.coi_expires_at}`;
        reasons.push(
          `Contractor '${contractor.name}' lacks active verified Certificate of Insurance (COI ${detail}) for '${category}'`
        );
      }
    }
    if (agent && Boolean(agent.require_nda) && !contractor.nda_signed) {
      reasons.push(`Contractor '${contractor.name}' has not signed required NDA`);
    }
  }

  let decision = 'AUTO_APPROVED';
  if (reasons.length > 0) {
    decision = 'BLOCKED';
  } else if (budgetCents > agent.human_approval_above_cents) {
    decision = 'REQUIRES_HUMAN_APPROVAL';
    reasons.push(
      `Budget ${formatCents(budgetCents)} exceeds auto-approve threshold of ${formatCents(agent.human_approval_above_cents)} — paused for human sign-off`
    );
  }

  return {
    decision,
    reasons,
    budgetCents,
    platformFeeCents,
    totalLockCents,
    dailySpentCents,
    dailyRemainingAfterCents: Math.max(0, (agent?.daily_spend_limit_cents ?? 0) - dailySpentCents - (Number.isInteger(budgetCents) ? budgetCents : 0)),
  };
}

/**
 * Checks contractor COI/NDA compliance independently (used when assigning or approving).
 */
export function evaluateContractorCompliance({ agent, contractor, category, nowIso = new Date().toISOString() }) {
  const reasons = [];
  if (!contractor) return { ok: true, reasons };
  if (!contractor.active) {
    reasons.push(`Contractor '${contractor.name}' is inactive`);
  }
  const requireCoiCategories = parseJsonArray(agent?.require_coi_categories_json ?? agent?.require_coi_categories);
  if (requireCoiCategories.includes(category)) {
    const coiExpired = contractor.coi_expires_at && contractor.coi_expires_at < nowIso;
    if (!contractor.coi_verified || coiExpired) {
      const detail = !contractor.coi_verified
        ? 'not verified'
        : `expired ${contractor.coi_expires_at}`;
      reasons.push(
        `Contractor '${contractor.name}' lacks active verified Certificate of Insurance (COI ${detail}) for '${category}'`
      );
    }
  }
  if (agent && Boolean(agent.require_nda) && !contractor.nda_signed) {
    reasons.push(`Contractor '${contractor.name}' has not signed required NDA`);
  }
  return { ok: reasons.length === 0, reasons };
}
