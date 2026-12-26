/**
 * Airlock Action Checks
 * Three checks on top of the rules engine: facts, repeats and agreement.
 * Pure functions: no files, no network, no dependencies.
 */

const CHECK_SCORES = { FACTS: 40, DUPLICATE: 40, DISAGREEMENT: 25 };

// Methods that change something, so sending one twice matters.
const CHANGING_METHODS = ['POST', 'PUT', 'PATCH'];

/** JSON text with object keys sorted, so key order never matters. */
function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value === undefined ? null : value);
}

/** Every value stored under `name`, at any depth. */
function valuesOf(node, name, found = [], depth = 0) {
  if (node === null || typeof node !== 'object' || depth > 20) return found;
  for (const [key, value] of Object.entries(node)) {
    if (!Array.isArray(node) && key === name) found.push(value);
    valuesOf(value, name, found, depth + 1);
  }
  return found;
}

/**
 * Facts check: each field in `facts` must be in the payload, with exactly that value.
 * Reasons name the field, never the value, so values do not end up in the ledger.
 */
function checkFacts(payload, facts) {
  if (facts === undefined) return [];
  if (facts === null || typeof facts !== 'object' || Array.isArray(facts)) {
    return ['Facts check: "facts" must be an object'];
  }
  const reasons = [];
  for (const [name, expected] of Object.entries(facts)) {
    const found = valuesOf(payload, name);
    if (found.length === 0) reasons.push(`Facts check: "${name}" is missing from the payload`);
    else if (found.some((v) => canonical(v) !== canonical(expected))) {
      reasons.push(`Facts check: "${name}" does not match your record`);
    }
  }
  return reasons;
}

/**
 * Agreement check: `samples` are other payloads the agent produced for the same task.
 * They must all agree with the payload, on the fields in `agreeOn` or on everything.
 */
function checkAgreement(payload, samples, agreeOn) {
  if (samples === undefined) return [];
  if (!Array.isArray(samples)) return ['Agreement check: "samples" must be a list'];
  if (samples.length === 0) return [];
  if (agreeOn !== undefined && (!Array.isArray(agreeOn) || agreeOn.length === 0)) {
    return ['Agreement check: "agree_on" must be a list of field names'];
  }
  if (!agreeOn) {
    const differing = samples.filter((s) => canonical(s) !== canonical(payload)).length;
    return differing ? [`Agreement check: ${differing} of ${samples.length} samples differ from the payload`] : [];
  }
  const reasons = [];
  for (const name of agreeOn) {
    const mine = valuesOf(payload, name);
    const differing = samples.filter((s) => mine.length === 0 || canonical(valuesOf(s, name)) !== canonical(mine)).length;
    if (differing) reasons.push(`Agreement check: "${name}" differs in ${differing} of ${samples.length} samples`);
  }
  return reasons;
}

/**
 * What makes two actions "the same one", or null for methods that change nothing.
 * With an idempotency_key the key decides; without one, the payload does.
 */
function actionKey({ method = '', endpoint = '', payload, idempotency_key }) {
  const verb = String(method).toUpperCase();
  if (!CHANGING_METHODS.includes(verb)) return null;
  const same = idempotency_key ? { key: String(idempotency_key) } : { payload: payload === undefined ? {} : payload };
  return canonical({ verb, endpoint, ...same });
}

module.exports = { CHECK_SCORES, canonical, valuesOf, checkFacts, checkAgreement, actionKey };
