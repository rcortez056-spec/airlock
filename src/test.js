/**
 * Airlock — Test Suite
 * Runs directly against the firewall and ledger modules (no server needed)
 */

const { intercept, triggerRollback } = require('./firewall');
const { scoreAction } = require('./rules');
const { readLedger, verifyIntegrity } = require('./ledger');

let passed = 0;
let failed = 0;

function assert(label, condition) {
  if (condition) {
    console.log(`  ✓ ${label}`);
    passed++;
  } else {
    console.error(`  ✗ ${label}`);
    failed++;
  }
}

console.log('\n=== Airlock Test Suite ===\n');

// Test 1: Safe action — should ALLOW
console.log('Test 1: Safe GET request');
const safe = intercept({
  method: 'GET',
  endpoint: 'https://api.example.com/data',
  payload: { query: 'users' },
  agent_id: 'test-agent',
});
assert('verdict is ALLOW', safe.verdict === 'ALLOW');
assert('allowed is true', safe.allowed === true);
assert('ledger_id assigned', !!safe.ledger_id);

// Test 2: DELETE method — should BLOCK
console.log('\nTest 2: DELETE request (blocked method)');
const del = intercept({
  method: 'DELETE',
  endpoint: 'https://api.example.com/users/123',
  payload: {},
  agent_id: 'test-agent',
});
assert('verdict is BLOCK', del.verdict === 'BLOCK');
assert('allowed is false', del.allowed === false);
assert('reason mentions DELETE', del.reasons.some(r => r.includes('DELETE')));

// Test 3: Sensitive payload — should QUARANTINE or BLOCK
console.log('\nTest 3: Payload with sensitive data');
const sensitive = intercept({
  method: 'POST',
  endpoint: 'https://api.example.com/submit',
  payload: { api_key: 'sk-123', password: 'hunter2', data: 'some data' },
  agent_id: 'test-agent',
});
assert('verdict is QUARANTINE or BLOCK', ['QUARANTINE', 'BLOCK'].includes(sensitive.verdict));
assert('allowed is false', sensitive.allowed === false);

// Test 3b: Sensitive checks look at field names, not words in values
console.log('\nTest 3b: Sensitive field names');
const OK_URL = 'https://api.example.com/submit';
const score = (payload, headers, options) =>
  scoreAction({ method: 'POST', endpoint: OK_URL, payload, headers }, options);
assert('word "token" inside a value scores 0', score({ note: 'token ring meeting' }).score === 0);
assert('word "secret" inside a value scores 0', score({ note: 'the secret garden' }).score === 0);
assert('listed field name scores +20', score({ api_key: 'x' }).score === 20);
assert('reason names the field', score({ api_key: 'x' }).reasons[0].includes('api_key'));
assert('nested field is found', score({ user: { profile: { password: 'x' } } }).score === 20);
assert('field inside an array is found', score({ items: [{ password: 'x' }] }).score === 20);
assert('camelCase name matches (githubToken)', score({ githubToken: 'x' }).score === 20);
assert('prefixed name matches (stripe_api_key)', score({ stripe_api_key: 'x' }).score === 20);
assert('token_count is not a token field', score({ token_count: 5 }).score === 0);
assert('two listed fields add up', score({ api_key: 'x', password: 'y' }).score === 40);
assert('same field twice counts once', score({ a: { password: 'x' }, b: { password: 'y' } }).score === 20);
assert('Authorization header scores +15', score({}, { Authorization: 'Bearer x' }).score === 15);
assert('x-api-key header scores +15', score({}, { 'x-api-key': 'x' }).score === 15);
assert('custom list replaces the defaults',
  score({ pin: '1234' }, {}, { sensitiveFields: ['pin'] }).score === 20 &&
  score({ password: 'x' }, {}, { sensitiveFields: ['pin'] }).score === 0);
process.env.AIRLOCK_SENSITIVE_FIELDS = 'pin, session_id';
assert('env list is used when no option is given',
  score({ session_id: 'x' }).score === 20 && score({ password: 'x' }).score === 0);
delete process.env.AIRLOCK_SENSITIVE_FIELDS;
assert('a payload with no fields scores 0', score(null).score === 0 && score('text').score === 0);

// Test 4: Internal endpoint — should BLOCK
console.log('\nTest 4: Internal endpoint');
const internal = intercept({
  method: 'GET',
  endpoint: 'http://localhost:8080/admin',
  payload: {},
  agent_id: 'test-agent',
});
assert('verdict is BLOCK', internal.verdict === 'BLOCK');

// Test 5: Rollback
console.log('\nTest 5: Rollback a previous action');
const rollback = triggerRollback(safe.ledger_id, 'Test rollback');
assert('rollback has rollback_id', !!rollback.rollback_id);
assert('rollback references correct target', rollback.target_id === safe.ledger_id);

// Test 5b: Private network ranges are blocked
console.log('\nTest 5b: Private network ranges');
const blocked = [
  'http://10.0.0.5/x',
  'http://192.168.1.1/x',
  'http://172.16.0.1/x',
  'http://172.31.255.254:8080/x',
  'http://0.0.0.0/x',
  'http://[::1]:8080/x',
];
for (const endpoint of blocked) {
  assert(`BLOCK ${endpoint}`, scoreAction({ method: 'GET', endpoint }).verdict === 'BLOCK');
}
const notPrivate = [
  'https://api.example.com/10.0.0.5',
  'http://172.32.0.1/x',
  'http://172.15.0.1/x',
  'https://api.example.com/data',
];
for (const endpoint of notPrivate) {
  assert(`not blocked as private: ${endpoint}`, !scoreAction({ method: 'GET', endpoint }).reasons.some((r) => r.startsWith('Blocked endpoint')));
}

// Test 6: Ledger integrity
console.log('\nTest 6: Ledger integrity');
const integrity = verifyIntegrity();
assert('ledger is valid', integrity.valid === true);
assert('ledger has entries', integrity.entries >= 4);

// Summary
console.log(`\n=== Results: ${passed} passed, ${failed} failed ===\n`);
process.exit(failed > 0 ? 1 : 0);
