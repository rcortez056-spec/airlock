/**
 * Airlock — Egress & API Action Firewall
 * HTTP server that proxies agent action requests through the firewall
 *
 * POST /intercept  — evaluate an action before it fires
 * POST /rollback   — trigger rollback on a previously allowed action
 * GET  /ledger     — read the full append-only action log
 * GET  /verify     — verify ledger integrity
 * GET  /health     — health check
 */

const http = require('http');
const { intercept, triggerRollback } = require('./firewall');
const { readLedger, verifyIntegrity } = require('./ledger');

const PORT = process.env.PORT || 3000;

function parseBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', chunk => (body += chunk));
    req.on('end', () => {
      try {
        resolve(body ? JSON.parse(body) : {});
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
  });
}

function send(res, status, data) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(data, null, 2));
}

const server = http.createServer(async (req, res) => {
  const url = req.url;
  const method = req.method;

  try {
    // POST /intercept
    if (url === '/intercept' && method === 'POST') {
      const action = await parseBody(req);
      if (!action.method || !action.endpoint) {
        return send(res, 400, { error: 'action.method and action.endpoint are required' });
      }
      const result = intercept(action);
      return send(res, result.allowed ? 200 : 403, result);
    }

    // POST /rollback
    if (url === '/rollback' && method === 'POST') {
      const { ledger_id, reason } = await parseBody(req);
      if (!ledger_id) return send(res, 400, { error: 'ledger_id is required' });
      const result = triggerRollback(ledger_id, reason || 'Manual rollback');
      return send(res, 200, result);
    }

    // GET /ledger
    if (url === '/ledger' && method === 'GET') {
      const entries = readLedger();
      return send(res, 200, { entries, count: entries.length });
    }

    // GET /verify
    if (url === '/verify' && method === 'GET') {
      const result = verifyIntegrity();
      return send(res, result.valid ? 200 : 500, result);
    }

    // GET /health
    if (url === '/health' && method === 'GET') {
      return send(res, 200, { status: 'ok', service: 'airlock', version: '1.0.0' });
    }

    send(res, 404, { error: 'Not found' });
  } catch (err) {
    console.error('[AIRLOCK] Error:', err.message);
    send(res, 500, { error: err.message });
  }
});

server.listen(PORT, () => {
  console.log(`[AIRLOCK] Running on port ${PORT}`);
  console.log('[AIRLOCK] Endpoints: POST /intercept | POST /rollback | GET /ledger | GET /verify | GET /health');
});
