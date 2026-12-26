/**
 * Airlock Firewall — Core Interceptor
 * Every outbound agent action passes through here before firing
 */

const crypto = require('crypto');
const { scoreAction, verdictFor } = require('./rules');
const { CHECK_SCORES, checkFacts, checkAgreement, actionKey } = require('./checks');
const { appendEntry, readLedger } = require('./ledger');

/** Has an action with this fingerprint been allowed, and not rolled back since? */
function alreadyAllowed(fingerprint) {
  const entries = readLedger();
  const rolledBack = new Set(entries.filter((e) => e.type === 'ROLLBACK').map((e) => e.target_id));
  return entries.some((e) => e.type === 'INTERCEPT' && e.verdict === 'ALLOW'
    && e.fingerprint === fingerprint && !rolledBack.has(e.id));
}

/**
 * Intercept an outbound action
 * @param {Object} action - { method, endpoint, payload, headers, agent_id, source,
 *                            facts, samples, agree_on, idempotency_key }
 * @returns {Object} - { allowed, verdict, score, reasons, ledger_id }
 */
function intercept(action) {
  const rules = scoreAction(action);
  const reasons = [...rules.reasons];
  let { score } = rules;

  const add = (found, points) => {
    if (found.length === 0) return;
    score += points;
    reasons.push(...found);
  };
  add(checkFacts(action.payload, action.facts), CHECK_SCORES.FACTS);
  add(checkAgreement(action.payload, action.samples, action.agree_on), CHECK_SCORES.DISAGREEMENT);

  const key = actionKey(action);
  const fingerprint = key && crypto.createHash('sha256').update(key).digest('hex');
  add(fingerprint && alreadyAllowed(fingerprint) ? ['Duplicate check: this action was already allowed'] : [],
    CHECK_SCORES.DUPLICATE);

  const verdict = verdictFor(score);
  const allowed = verdict === 'ALLOW';

  // Log everything to the append-only ledger
  const entry = appendEntry({
    type: 'INTERCEPT',
    verdict,
    score,
    reasons,
    ...(fingerprint && { fingerprint }),
    action: {
      method: action.method,
      endpoint: action.endpoint,
      agent_id: action.agent_id || 'unknown',
      source: action.source || 'unknown',
      payload_size: JSON.stringify(action.payload || {}).length,
    },
  });

  const result = {
    allowed,
    verdict,
    score,
    reasons,
    ledger_id: entry.id,
    timestamp: entry.timestamp,
  };

  if (!allowed) {
    console.warn(`[AIRLOCK] ${verdict} — Score: ${score} — ${action.method} ${action.endpoint}`);
    if (reasons.length) console.warn(`[AIRLOCK] Reasons: ${reasons.join(' | ')}`);
  } else {
    console.log(`[AIRLOCK] ALLOW — Score: ${score} — ${action.method} ${action.endpoint}`);
  }

  return result;
}

/**
 * Trigger rollback for a previously allowed action
 * @param {string} ledger_id - ID of the action to roll back
 * @param {string} reason - Why rollback was triggered
 */
function triggerRollback(ledger_id, reason) {
  const entry = appendEntry({
    type: 'ROLLBACK',
    target_id: ledger_id,
    reason,
  });

  console.warn(`[AIRLOCK] ROLLBACK triggered for action ${ledger_id} — ${reason}`);
  return { rollback_id: entry.id, target_id: ledger_id, reason };
}

module.exports = { intercept, triggerRollback };
