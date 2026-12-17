/**
 * Airlock Append-Only Ledger
 * Append-only log of every intercepted action — no deletes, no edits
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DEFAULT_LEDGER_PATH = path.join(__dirname, '..', 'ledger.jsonl');

// AIRLOCK_LEDGER_PATH overrides where the ledger file lives (used by the tests).
function ledgerPath() {
  return process.env.AIRLOCK_LEDGER_PATH || DEFAULT_LEDGER_PATH;
}

/**
 * Append an entry to the append-only ledger
 * Each entry is chained to the previous via hash (tamper-evident)
 */
function appendEntry(entry) {
  const previous = getLastHash();
  const timestamp = new Date().toISOString();
  const id = crypto.randomUUID();

  const record = {
    id,
    timestamp,
    previous_hash: previous,
    ...entry,
  };

  record.hash = hashRecord(record);

  fs.appendFileSync(ledgerPath(), JSON.stringify(record) + '\n', 'utf8');
  return record;
}

/**
 * Read all ledger entries
 */
function readLedger() {
  if (!fs.existsSync(ledgerPath())) return [];
  const lines = fs.readFileSync(ledgerPath(), 'utf8').trim().split('\n').filter(Boolean);
  return lines.map(line => JSON.parse(line));
}

/**
 * Verify ledger integrity.
 * Checks, for every entry: its own hash matches its contents, and it points at
 * the hash of the entry before it (the first entry must point at GENESIS).
 * Returns { valid, entries, head } or { valid: false, tampered_at, reason }.
 * `head` is the hash of the last entry: keep a copy somewhere else to notice
 * when entries were removed from the end, which the file alone cannot show.
 */
function verifyIntegrity() {
  let entries;
  try {
    entries = readLedger();
  } catch {
    return { valid: false, reason: 'unreadable_ledger' };
  }
  for (let i = 0; i < entries.length; i++) {
    const curr = entries[i];
    if (curr === null || typeof curr !== 'object' || Array.isArray(curr)) {
      return { valid: false, tampered_at: `line ${i + 1}`, reason: 'bad_entry' };
    }
    const expectedPrevious = i === 0 ? 'GENESIS' : entries[i - 1].hash;
    if (curr.previous_hash !== expectedPrevious) {
      return { valid: false, tampered_at: curr.id, reason: 'chain_broken' };
    }
    if (curr.hash !== hashRecord(curr)) {
      return { valid: false, tampered_at: curr.id, reason: 'hash_mismatch' };
    }
  }
  const head = entries.length === 0 ? 'GENESIS' : entries[entries.length - 1].hash;
  return { valid: true, entries: entries.length, head };
}

function getLastHash() {
  const entries = readLedger();
  if (entries.length === 0) return 'GENESIS';
  return entries[entries.length - 1].hash;
}

function hashRecord(record) {
  const { hash: _, ...data } = record;
  return crypto.createHash('sha256').update(JSON.stringify(data)).digest('hex');
}

module.exports = { appendEntry, readLedger, verifyIntegrity };
