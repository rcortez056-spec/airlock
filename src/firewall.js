/**
 * Airlock Firewall — Core Interceptor
 * Every outbound agent action passes through here before firing
 */

const { scoreAction } = require('./rules');
const { appendEntry } = require('./ledger');

/**
 * Intercept an outbound action
 * @param {Object} action - { method, endpoint, payload, headers, agent_id, source }
 * @returns {Object} - { allowed, verdict, score, reasons, ledger_id }
 */
function intercept(action) {
  const { verdict, score, reasons } = scoreAction(action);
  const allowed = verdict === 'ALLOW';

  // Log everything to the append-only ledger
  const entry = appendEntry({
    type: 'INTERCEPT',
    verdict,
    score,
    reasons,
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
