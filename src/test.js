/**
 * Airlock — Test Suite
 * Runs directly against the firewall and ledger modules (no server needed)
 */

const { intercept, triggerRollback } = require('./firewall');
const { scoreAction } = require('./rules');
const { readLedger, verifyIntegrity, appendEntry } = require('./ledger');
const fs = require('fs');
const os = require('os');
const path = require('path');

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

// Test 7: Ledger tampering is detected
console.log('\nTest 7: Ledger tampering');
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'airlock-ledger-'));
  const file = path.join(dir, 'ledger.jsonl');
  const previousPath = process.env.AIRLOCK_LEDGER_PATH;
  process.env.AIRLOCK_LEDGER_PATH = file;

  const build = () => {
    fs.rmSync(file, { force: true });
    for (let i = 0; i < 6; i++) appendEntry({ type: 'INTERCEPT', verdict: 'BLOCK', score: 50, n: i });
    return fs.readFileSync(file, 'utf8').trim().split('\n');
  };
  const write = (lines) => fs.writeFileSync(file, lines.join('\n') + '\n');
  const edit = (line, change) => JSON.stringify(change(JSON.parse(line)));

  let lines = build();
  const clean = verifyIntegrity();
  assert('untouched ledger is valid', clean.valid === true && clean.entries === 6);
  assert('valid result reports the head hash', clean.head === JSON.parse(lines[5]).hash);
  assert('empty ledger is valid', (fs.rmSync(file), verifyIntegrity().valid === true));

  lines = build();
  lines[2] = edit(lines[2], (r) => ({ ...r, verdict: 'ALLOW' }));
  write(lines);
  let result = verifyIntegrity();
  assert('editing a middle entry is caught', result.valid === false);
  assert('it names the edited entry', result.tampered_at === JSON.parse(lines[2]).id && result.reason === 'hash_mismatch');

  lines = build();
  lines[5] = edit(lines[5], (r) => ({ ...r, verdict: 'ALLOW' }));
  write(lines);
  assert('editing the last entry is caught', verifyIntegrity().valid === false);

  lines = build();
  lines[1] = edit(lines[1], (r) => {
    const { hash: _, ...rest } = r;
    const crypto = require('crypto');
    rest.verdict = 'ALLOW';
    return { ...rest, hash: crypto.createHash('sha256').update(JSON.stringify(rest)).digest('hex') };
  });
  write(lines);
  assert('editing an entry and recomputing its hash is caught', verifyIntegrity().valid === false);

  lines = build();
  lines.splice(3, 1);
  write(lines);
  assert('deleting a middle entry is caught', verifyIntegrity().valid === false);

  lines = build();
  [lines[2], lines[3]] = [lines[3], lines[2]];
  write(lines);
  assert('swapping two entries is caught', verifyIntegrity().valid === false);

  lines = build();
  lines.shift();
  write(lines);
  result = verifyIntegrity();
  assert('deleting the first entry is caught', result.valid === false && result.reason === 'chain_broken');

  lines = build();
  lines[2] = '{not json';
  write(lines);
  assert('an unreadable line is reported, not thrown', verifyIntegrity().valid === false);

  lines = build();
  const headBefore = JSON.parse(lines[5]).hash;
  lines.pop();
  write(lines);
  result = verifyIntegrity();
  assert('removing the last entry is NOT visible from the file alone (known limit)', result.valid === true);
  assert('but the head hash changes, so a saved copy of it shows the removal', result.head !== headBefore);

  if (previousPath === undefined) delete process.env.AIRLOCK_LEDGER_PATH;
  else process.env.AIRLOCK_LEDGER_PATH = previousPath;
  fs.rmSync(dir, { recursive: true, force: true });
}

// Test 8: The three action checks
console.log('\nTest 8: Facts, agreement and duplicate checks');
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'airlock-checks-'));
  const previousPath = process.env.AIRLOCK_LEDGER_PATH;
  process.env.AIRLOCK_LEDGER_PATH = path.join(dir, 'ledger.jsonl');
  const URL = 'https://api.example.com/refunds';
  let n = 0;
  const refund = (extra = {}) => intercept({
    method: 'POST', endpoint: URL, payload: { order_id: '1042', amount_usd: 20, n: n++ }, ...extra,
  });

  assert('matching facts are allowed', refund({ facts: { order_id: '1042', amount_usd: 20 } }).verdict === 'ALLOW');
  const wrong = refund({ facts: { amount_usd: 25 } });
  assert('a wrong amount is blocked', wrong.verdict === 'BLOCK' && wrong.reasons[0].includes('amount_usd'));
  assert('the reason does not repeat the value', !wrong.reasons.join(' ').includes('25'));
  assert('a missing fact field is blocked', refund({ facts: { currency: 'USD' } }).verdict === 'BLOCK');
  assert('text "20" is not the number 20', refund({ facts: { amount_usd: '20' } }).verdict === 'BLOCK');
  assert('facts that are not an object are blocked', refund({ facts: 'yes' }).verdict === 'BLOCK');
  assert('a nested second value that disagrees is blocked', intercept({
    method: 'POST', endpoint: URL, payload: { amount_usd: 20, lines: [{ amount_usd: 90 }] }, facts: { amount_usd: 20 },
  }).verdict === 'BLOCK');

  const same = { amount_usd: 20, note: 'a' };
  const ask = (extra) => intercept({ method: 'POST', endpoint: URL, payload: { ...same, n: n++ }, ...extra });
  assert('agreeing samples are allowed',
    ask({ samples: [{ amount_usd: 20, note: 'b' }], agree_on: ['amount_usd'] }).verdict === 'ALLOW');
  assert('a differing sample is quarantined',
    ask({ samples: [{ amount_usd: 20 }, { amount_usd: 200 }], agree_on: ['amount_usd'] }).verdict === 'QUARANTINE');
  assert('without agree_on the whole payload must match', ask({ samples: [same] }).verdict === 'QUARANTINE');
  assert('a field nobody has is not agreement', ask({ samples: [{}], agree_on: ['to'] }).verdict === 'QUARANTINE');
  assert('samples that are not a list are not allowed', ask({ samples: 'x' }).allowed === false);

  const send = (extra = {}) => intercept({
    method: 'POST', endpoint: URL, payload: { to: 'a@example.com', text: 'hi' }, ...extra,
  });
  const first = send();
  assert('the first send is allowed', first.verdict === 'ALLOW');
  const second = send();
  assert('the same send again is blocked', second.verdict === 'BLOCK' && second.reasons[0].startsWith('Duplicate'));
  assert('key order does not matter', intercept({
    method: 'post', endpoint: URL, payload: { text: 'hi', to: 'a@example.com' },
  }).verdict === 'BLOCK');
  triggerRollback(first.ledger_id, 'send failed');
  assert('after a rollback it may be sent again', send().verdict === 'ALLOW');
  assert('a new idempotency_key marks an intended repeat', send({ idempotency_key: 'second-notice' }).verdict === 'ALLOW');
  assert('the same key is blocked even if the text changed',
    send({ idempotency_key: 'second-notice', payload: { to: 'a@example.com', text: 'hello' } }).verdict === 'BLOCK');
  assert('a blocked try does not count as sent',
    send({ idempotency_key: 'k3', facts: { to: 'b@example.com' } }).verdict === 'BLOCK'
    && send({ idempotency_key: 'k3' }).verdict === 'ALLOW');
  const read = () => intercept({ method: 'GET', endpoint: URL });
  assert('repeated reads are fine', read().verdict === 'ALLOW' && read().verdict === 'ALLOW');
  assert('ledger still verifies', verifyIntegrity().valid === true);

  if (previousPath === undefined) delete process.env.AIRLOCK_LEDGER_PATH;
  else process.env.AIRLOCK_LEDGER_PATH = previousPath;
  fs.rmSync(dir, { recursive: true, force: true });
}

// Summary
console.log(`\n=== Results: ${passed} passed, ${failed} failed ===\n`);
process.exit(failed > 0 ? 1 : 0);
