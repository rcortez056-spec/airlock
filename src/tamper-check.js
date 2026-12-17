/**
 * Airlock — Ledger tamper check
 * Builds a ledger, damages it in different ways, and counts how often
 * verifyIntegrity() notices. Uses a temporary file, never your real ledger.
 *
 *   node src/tamper-check.js [trials] [entries]
 *
 * Exits 1 if a change that should be caught is missed.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

const trials = Number(process.argv[2]) || 100;
const size = Number(process.argv[3]) || 30;

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'airlock-tamper-'));
const file = path.join(dir, 'ledger.jsonl');
process.env.AIRLOCK_LEDGER_PATH = file;

const { appendEntry, verifyIntegrity } = require('./ledger');

// appendEntry logs nothing itself, but keep the output to the report only.
const build = () => {
  fs.rmSync(file, { force: true });
  for (let i = 0; i < size; i++) appendEntry({ type: 'INTERCEPT', verdict: 'BLOCK', score: 50, n: i });
  return fs.readFileSync(file, 'utf8').trim().split('\n');
};

const pick = () => 1 + Math.floor(Math.random() * (size - 3)); // a middle entry
const rewrite = (line, change) => JSON.stringify(change(JSON.parse(line)));
const rehash = (record) => {
  const { hash: _, ...rest } = record;
  return { ...rest, hash: crypto.createHash('sha256').update(JSON.stringify(rest)).digest('hex') };
};

// expected: true = must be caught, false = a known limit that the file alone cannot show
const cases = [
  ['edit a middle entry', true, (l, i) => { l[i] = rewrite(l[i], (r) => ({ ...r, verdict: 'ALLOW' })); }],
  ['edit the last entry', true, (l) => { l[l.length - 1] = rewrite(l[l.length - 1], (r) => ({ ...r, verdict: 'ALLOW' })); }],
  ['edit an entry and recompute its hash', true, (l, i) => { l[i] = rewrite(l[i], (r) => rehash({ ...r, verdict: 'ALLOW' })); }],
  ['delete a middle entry', true, (l, i) => { l.splice(i, 1); }],
  ['delete the first entry', true, (l) => { l.shift(); }],
  ['swap two neighbouring entries', true, (l, i) => { [l[i], l[i + 1]] = [l[i + 1], l[i]]; }],
  ['insert a forged entry', true, (l, i) => { l.splice(i, 0, rewrite(l[i], (r) => ({ ...r, id: 'forged', verdict: 'ALLOW' }))); }],
  ['delete the last entry', false, (l) => { l.pop(); }],
];

let failed = false;
console.log(`Ledger tamper check: ${trials} trials per case, ${size} entries each\n`);
for (const [name, mustCatch, damage] of cases) {
  let caught = 0;
  for (let t = 0; t < trials; t++) {
    const lines = build();
    damage(lines, pick());
    fs.writeFileSync(file, lines.join('\n') + '\n');
    if (!verifyIntegrity().valid) caught++;
  }
  const note = mustCatch ? '' : '  (known limit: needs a saved copy of the head hash)';
  console.log(`${name.padEnd(40)} caught ${String(caught).padStart(4)}/${trials}${note}`);
  if (mustCatch && caught !== trials) failed = true;
}

fs.rmSync(dir, { recursive: true, force: true });
console.log(failed ? '\nFAIL: a change that should be caught was missed' : '\nPASS');
process.exit(failed ? 1 : 0);
