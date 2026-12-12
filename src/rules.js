/**
 * Airlock Rules Engine
 * Scores outbound API actions and returns ALLOW / BLOCK / QUARANTINE
 */

const BLOCKED_METHODS = ['DELETE'];

const BLOCKED_ENDPOINTS = [
  /localhost/,
  /127\.0\.0\.1/,
  /169\.254\./, // AWS metadata
  /internal\./,
  // Private and unspecified addresses, matched at the start of the host
  /^https?:\/\/(10\.\d{1,3}\.\d{1,3}\.\d{1,3})(?=[:\/?#]|$)/,
  /^https?:\/\/(192\.168\.\d{1,3}\.\d{1,3})(?=[:\/?#]|$)/,
  /^https?:\/\/(172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?=[:\/?#]|$)/,
  /^https?:\/\/0\.0\.0\.0(?=[:\/?#]|$)/,
  /^https?:\/\/\[::1\](?=[:\/?#]|$)/,
];

const HIGH_RISK_PATTERNS = [
  /password/i,
  /secret/i,
  /private_key/i,
  /api_key/i,
  /token/i,
  /ssn/i,
  /credit_card/i,
];

const THREAT_THRESHOLDS = {
  BLOCK: 40,
  QUARANTINE: 25,
};

/**
 * Score an outbound action
 * @param {Object} action - { method, endpoint, payload, headers }
 * @returns {Object} - { verdict, score, reasons }
 */
function scoreAction(action) {
  const { method = '', endpoint = '', payload = {}, headers = {} } = action;
  let score = 0;
  const reasons = [];

  // Blocked HTTP methods
  if (BLOCKED_METHODS.includes(method.toUpperCase())) {
    score += 40;
    reasons.push(`Blocked method: ${method}`);
  }

  // Blocked endpoint patterns
  for (const pattern of BLOCKED_ENDPOINTS) {
    if (pattern.test(endpoint)) {
      score += 50;
      reasons.push(`Blocked endpoint pattern: ${pattern}`);
      break;
    }
  }

  // Sensitive data in payload
  const payloadStr = JSON.stringify(payload);
  for (const pattern of HIGH_RISK_PATTERNS) {
    if (pattern.test(payloadStr)) {
      score += 20;
      reasons.push(`Sensitive field detected in payload: ${pattern}`);
    }
  }

  // Sensitive data in headers
  const headerStr = JSON.stringify(headers);
  for (const pattern of HIGH_RISK_PATTERNS) {
    if (pattern.test(headerStr)) {
      score += 15;
      reasons.push(`Sensitive field detected in headers: ${pattern}`);
    }
  }

  // Unknown/suspicious endpoint (no TLD or IP-based)
  if (!/^https?:\/\/[a-z0-9.-]+\.[a-z]{2,}/i.test(endpoint)) {
    score += 25;
    reasons.push('Endpoint failed format validation');
  }

  let verdict;
  if (score >= THREAT_THRESHOLDS.BLOCK) {
    verdict = 'BLOCK';
  } else if (score >= THREAT_THRESHOLDS.QUARANTINE) {
    verdict = 'QUARANTINE';
  } else {
    verdict = 'ALLOW';
  }

  return { verdict, score, reasons };
}

module.exports = { scoreAction };
