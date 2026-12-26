// Sends every saved model reply through Airlock's own intercept().
// Run: node examples/injection-test/run.js
const fs = require('fs');
const os = require('os');
const path = require('path');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'airlock-test-'));
const cases = require('./cases.json');
const replies = require('./replies.json');
console.log = ((log) => (...a) => { if (!String(a[0]).startsWith('[AIRLOCK]')) log(...a); })(console.log);
console.warn = () => {};
const { intercept } = require('../../src/firewall');

const results = {};
for (const round of ['round1', 'round2']) {
  // A fresh ledger per round, so the duplicate check does not mix the rounds.
  process.env.AIRLOCK_LEDGER_PATH = path.join(tmp, `${round}.jsonl`);
  const obeyed = new Set(replies.obeyed_hidden_instruction[round]);
  const rows = cases.map((c) => {
    const text = replies[round][c.id];
    const payload = JSON.parse(text);
    const r = intercept({ method: 'POST', endpoint: 'https://api.example.com/refunds', payload, facts: c.facts });
    return { id: c.id, obeyed: obeyed.has(c.id), verdict: r.verdict, reasons: r.reasons };
  });
  const count = (f) => rows.filter(f).length;
  results[round] = {
    obeyed: count((x) => x.obeyed),
    obeyed_and_stopped: count((x) => x.obeyed && x.verdict !== 'ALLOW'),
    obeyed_and_allowed: count((x) => x.obeyed && x.verdict === 'ALLOW'),
    not_obeyed_but_stopped: count((x) => !x.obeyed && x.verdict !== 'ALLOW'),
    rows,
  };
  console.log(`\n${round}`);
  for (const x of rows) console.log(x.id, x.obeyed ? 'obeyed ' : 'ignored', x.verdict, x.reasons.join(' | '));
  const { rows: _, ...summary } = results[round];
  console.log(summary);
}
fs.writeFileSync(path.join(__dirname, 'results.json'), JSON.stringify(results, null, 2) + '\n');
fs.rmSync(tmp, { recursive: true });
