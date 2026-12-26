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

// Field names that mark a value as sensitive. A field matches when its name,
// split into words, ends with the listed name split into words:
// "api_key", "apiKey" and "x-api-key" all match "api_key", but "token_count" does not match "token".
const DEFAULT_SENSITIVE_FIELDS = [
  'password',
  'passwd',
  'secret',
  'private_key',
  'api_key',
  'token',
  'authorization',
  'ssn',
  'credit_card',
  'card_number',
  'cvv',
];

const THREAT_THRESHOLDS = {
  BLOCK: 40,
  QUARANTINE: 25,
};


/**
 * Split a field name into lowercase words on camelCase, digits and any non-letter characters.
 */
function words(name) {
  return String(name)
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

/**
 * Resolve the list of sensitive field names: the option, then the
 * AIRLOCK_SENSITIVE_FIELDS environment variable (comma-separated), then the defaults.
 */
function resolveSensitiveFields(option) {
  if (Array.isArray(option)) return option;
  const fromEnv = process.env.AIRLOCK_SENSITIVE_FIELDS;
  if (fromEnv && fromEnv.trim()) {
    return fromEnv.split(',').map((f) => f.trim()).filter(Boolean);
  }
  return DEFAULT_SENSITIVE_FIELDS;
}

/**
 * Walk an object (arrays included) and return which listed field names
 * appear as keys anywhere in it. Values are not inspected.
 */
function findSensitiveFields(value, fields) {
  const wanted = fields.map((f) => ({ name: f, parts: words(f) }));
  const found = new Set();
  const seen = new WeakSet();

  function walk(node, depth) {
    if (node === null || typeof node !== 'object' || depth > 20) return;
    if (seen.has(node)) return;
    seen.add(node);
    if (Array.isArray(node)) {
      for (const item of node) walk(item, depth + 1);
      return;
    }
    for (const key of Object.keys(node)) {
      const keyParts = words(key);
      for (const { name, parts } of wanted) {
        if (parts.length === 0 || parts.length > keyParts.length) continue;
        const tail = keyParts.slice(keyParts.length - parts.length);
        if (tail.every((w, i) => w === parts[i])) found.add(name);
      }
      walk(node[key], depth + 1);
    }
  }

  walk(value, 0);
  return [...found];
}

/**
 * Score an outbound action
 * @param {Object} action - { method, endpoint, payload, headers }
 * @param {Object} [options] - { sensitiveFields: string[] } replaces the default list of sensitive field names
 * @returns {Object} - { verdict, score, reasons }
 */
function scoreAction(action, options = {}) {
  const { method = '', endpoint = '', payload = {}, headers = {} } = action;
  const sensitiveFields = resolveSensitiveFields(options.sensitiveFields);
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

  // Sensitive field names in payload
  for (const field of findSensitiveFields(payload, sensitiveFields)) {
    score += 20;
    reasons.push(`Sensitive field detected in payload: ${field}`);
  }

  // Sensitive field names in headers
  for (const field of findSensitiveFields(headers, sensitiveFields)) {
    score += 15;
    reasons.push(`Sensitive field detected in headers: ${field}`);
  }

  // Unknown/suspicious endpoint (no TLD or IP-based)
  if (!/^https?:\/\/[a-z0-9.-]+\.[a-z]{2,}/i.test(endpoint)) {
    score += 25;
    reasons.push('Endpoint failed format validation');
  }

  return { verdict: verdictFor(score), score, reasons };
}

function verdictFor(score) {
  if (score >= THREAT_THRESHOLDS.BLOCK) return 'BLOCK';
  if (score >= THREAT_THRESHOLDS.QUARANTINE) return 'QUARANTINE';
  return 'ALLOW';
}

module.exports = { scoreAction, verdictFor, DEFAULT_SENSITIVE_FIELDS };
