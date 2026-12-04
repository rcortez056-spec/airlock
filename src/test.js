/**
 * Airlock — Test Suite
 * Runs directly against the firewall and ledger modules (no server needed)
 */

const { intercept, triggerRollback } = require('./firewall');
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
  payload: { api_key: 'sk-secret123', data: 'some data' },
  agent_id: 'test-agent',
});
assert('verdict is QUARANTINE or BLOCK', ['QUARANTINE', 'BLOCK'].includes(sensitive.verdict));
assert('allowed is false', sensitive.allowed === false);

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

// Test 6: Ledger integrity
console.log('\nTest 6: Ledger integrity');
const integrity = verifyIntegrity();
assert('ledger is valid', integrity.valid === true);
assert('ledger has entries', integrity.entries >= 4);

// Summary
console.log(`\n=== Results: ${passed} passed, ${failed} failed ===\n`);
process.exit(failed > 0 ? 1 : 0);
