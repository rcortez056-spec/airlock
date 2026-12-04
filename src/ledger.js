/**
 * Airlock Immutable Ledger
 * Append-only log of every intercepted action — no deletes, no edits
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const LEDGER_PATH = path.join(__dirname, '..', 'ledger.jsonl');

/**
 * Append an entry to the immutable ledger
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

  fs.appendFileSync(LEDGER_PATH, JSON.stringify(record) + '\n', 'utf8');
  return record;
}

/**
 * Read all ledger entries
 */
function readLedger() {
  if (!fs.existsSync(LEDGER_PATH)) return [];
  const lines = fs.readFileSync(LEDGER_PATH, 'utf8').trim().split('\n').filter(Boolean);
  return lines.map(line => JSON.parse(line));
}

/**
 * Verify ledger integrity — checks hash chain
 */
function verifyIntegrity() {
  const entries = readLedger();
  for (let i = 1; i < entries.length; i++) {
    const prev = entries[i - 1];
    const curr = entries[i];
    if (curr.previous_hash !== prev.hash) {
      return { valid: false, tampered_at: curr.id };
    }
  }
  return { valid: true, entries: entries.length };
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
