# Airlock 🔒

![tests](https://github.com/rcortez056-spec/airlock/actions/workflows/tests.yml/badge.svg) [![Live demo](https://img.shields.io/badge/Live_demo-simulated-0a66c2?style=flat)](https://ramoncortezai-demos.vercel.app/airlock-demo.html)

**Egress & API Action Firewall for Autonomous AI Agents**

Airlock checks each outbound API call your agent hands it, before it fires: a threat rules engine, then a facts check, a duplicate check and an agreement check. Blocked and quarantined actions are logged to a tamper-evident, append-only, hash-chained ledger. Nothing gets out without clearance.

Built to bridge threat detection and a tamper-evident record into an active defense layer.

---

## Why Airlock

Autonomous agents make decisions fast. Too fast. Without a firewall layer, a misconfigured agent can:

- Exfiltrate sensitive data through an unguarded API call
- Hit internal endpoints it was never meant to reach
- Fire DELETE requests that can't be undone
- Leak credentials or tokens in outbound payloads

Airlock stops all of that — before it happens.

---

## Architecture

```
Agent Action Request
        │
        ▼
┌───────────────────┐
│   Airlock Server  │  POST /intercept
│                   │
│  ┌─────────────┐  │
│  │ Rules Engine │  │  Scores: method, endpoint, payload, headers
│  └──────┬──────┘  │
│         │         │
│  ┌──────▼──────┐  │
│  │Action Checks│  │  Facts, agreement, duplicates
│  └──────┬──────┘  │
│         │         │
│  ┌──────▼──────┐  │
│  │   Verdict   │  │  ALLOW / QUARANTINE / BLOCK
│  └──────┬──────┘  │
│         │         │
│  ┌──────▼──────┐  │
│  │   Ledger    │  │  Append-only, hash-chained, tamper-evident
│  └─────────────┘  │
└───────────────────┘
        │
        ▼
  200 ALLOW or 403 BLOCK
```

---

## Endpoints

| Method | Route | Description |
|--------|-------|-------------|
| `POST` | `/intercept` | Evaluate an action before it fires |
| `POST` | `/rollback` | Trigger rollback on a previously allowed action |
| `GET` | `/ledger` | Read the full append-only action log |
| `GET` | `/verify` | Verify ledger integrity (hash chain check) |
| `GET` | `/health` | Health check |

---

## Quickstart

```bash
git clone https://github.com/rcortez056-spec/airlock.git
cd airlock
node src/index.js
```

Server starts on port `3000` (configurable via `PORT` env var). All settings are listed in `.env.example`.

---

## Usage

### Intercept an action

```bash
curl -X POST http://localhost:3000/intercept \
  -H "Content-Type: application/json" \
  -d '{
    "method": "POST",
    "endpoint": "https://api.example.com/submit",
    "payload": { "data": "clean payload" },
    "agent_id": "my-agent",
    "source": "relevance-ai"
  }'
```

**ALLOW response (200):**
```json
{
  "allowed": true,
  "verdict": "ALLOW",
  "score": 0,
  "reasons": [],
  "ledger_id": "uuid-here",
  "timestamp": "2026-12-04T..."
}
```

**BLOCK response (403):**
```json
{
  "allowed": false,
  "verdict": "BLOCK",
  "score": 75,
  "reasons": ["Blocked endpoint pattern: /localhost/", "Endpoint failed format validation"],
  "ledger_id": "uuid-here",
  "timestamp": "2026-12-04T..."
}
```

### Trigger a rollback

```bash
curl -X POST http://localhost:3000/rollback \
  -H "Content-Type: application/json" \
  -d '{ "ledger_id": "uuid-of-action", "reason": "Agent misfired" }'
```

### Verify ledger integrity

```bash
curl http://localhost:3000/verify
```

---

## Scoring Rules

| Trigger | Score Added |
|---------|-------------|
| Blocked HTTP method (DELETE) | +40 |
| Blocked endpoint (localhost, private ranges, internal, AWS metadata) | +50 |
| Sensitive field name in payload (password, api_key, token, etc.) | +20 per listed name |
| Sensitive field name in headers (authorization, x-api-key, etc.) | +15 per listed name |
| Endpoint fails format validation | +25 |

**Thresholds:**
- `BLOCK` → score ≥ 40
- `QUARANTINE` → score ≥ 25
- `ALLOW` → score < 25

**Sensitive field names.** Airlock walks the payload and headers (nested objects and arrays included) and checks the field *names*, not the values. A field matches when its name, split into words, ends with a listed name: `api_key`, `apiKey`, `stripe_api_key` and `x-api-key` all match `api_key`, while `token_count` does not match `token`. Each listed name counts once, however many times it appears.

The default list is `password`, `passwd`, `secret`, `private_key`, `api_key`, `token`, `authorization`, `ssn`, `credit_card`, `card_number`, `cvv`. To use your own list, set `AIRLOCK_SENSITIVE_FIELDS` to a comma-separated list (for example `pin,session_id`), or pass `{ sensitiveFields: [...] }` as the second argument to `scoreAction`. Either one replaces the defaults.

---

## Action Checks

The rules above ask "is this call dangerous?". These ask "is this call right?". Their points add to the same score.

| Check | What it catches | Score | On its own |
|-------|-----------------|-------|------------|
| Facts | A payload field that is missing, or differs from your record | +40 | BLOCK |
| Duplicate | A `POST`, `PUT` or `PATCH` that was already allowed | +40 | BLOCK |
| Agreement | The agent gave different answers for the same task | +25 | QUARANTINE |

```json
{
  "method": "POST",
  "endpoint": "https://api.example.com/refunds",
  "payload": { "order_id": "1042", "amount_usd": 20 },
  "facts": { "order_id": "1042", "amount_usd": 20 },
  "samples": [{ "order_id": "1042", "amount_usd": 20 }],
  "agree_on": ["order_id", "amount_usd"],
  "idempotency_key": "refund-1042"
}
```

- **`facts`** is what your own system says is true. Your code must fill it in, never the model, or the check means nothing. Values must match exactly (`"20"` is not `20`), wherever that field name appears in the payload. Reasons name the field, not the value.
- **`samples`** are other payloads the agent produced when you asked it again. Airlock does not call a model. Use `agree_on` for the fields that must match; without it the whole payload must.
- **Duplicates** are found from the ledger, so they are still caught after a restart. Two calls are the same when method, endpoint and `idempotency_key` match, or, with no key, method, endpoint and payload. Set the key in your code. Give an intended repeat a new key. If an allowed call then failed to send, roll it back and it can be tried again.

Limits: the checks only run on fields you send, an allowed call is counted as sent, and the duplicate check assumes one Airlock process per ledger file.

---

## What was run

On 2026-12-25:

- `npm test`: 73 checks passed, 0 failed.
- `npm run tamper-check`: passed, with its known limit (removing the last entry needs a saved copy of the head hash).
- The server, sent the same refund twice: the first got `200 ALLOW`, the second `403 BLOCK` (duplicate).
- The demo page and this code gave the same verdict and score on 22 of 22 actions.

No AI model was called for the four runs above: the checks judge the actions they are given.

Also on 2026-12-25, a [hidden instruction test](examples/injection-test/) on Claude Haiku: in the harder round the model obeyed 7 of 12 planted notes, and Airlock blocked all 7, one of them only by luck. It also blocked 2 correct requests.

---

## Append-Only Ledger

Every intercepted action is logged to `ledger.jsonl` as an append-only, hash-chained record. Each entry includes:

- Unique ID and timestamp
- Hash of the previous entry (tamper-evident chain)
- Verdict, score, and reasons
- Action metadata (method, endpoint, agent_id, payload size)

The `/verify` endpoint recomputes every entry's hash, checks that each entry points at the one before it (the first must point at `GENESIS`), and names the first entry that fails. A valid result includes `head`, the hash of the last entry. Keep a copy of it somewhere else: removing entries from the end of the file cannot be seen from the file alone, but the head hash changes.

### Tamper check

```bash
npm run tamper-check
```

Builds a ledger in a temporary file, damages it in different ways, and counts how often `/verify` notices. In a run of 100 trials per case, it caught editing a middle or last entry, editing and recomputing a hash, deleting a middle or first entry, swapping two entries, and inserting a forged entry, every time (100 of 100). Deleting the last entry was not caught (0 of 100), which is the limit described below.

---

## Run Tests

```bash
node src/test.js
```

All 73 checks pass. Covers: safe actions, blocked methods, sensitive field names (nested, arrays, headers, custom lists), internal endpoints, rollback, and ledger integrity, including edits, deletions, swaps and unreadable lines.

---

## Honest limits

- **It gives a verdict; it does not send or hold the request.** Airlock scores an action and logs it. Your agent has to call `/intercept` first and respect the answer. `/rollback` records that a rollback was requested; it does not undo anything.
- **Internal-address coverage is partial.** `localhost`, `127.0.0.1`, `169.254.x`, hosts containing `internal.`, and the private ranges `10.x`, `172.16-31.x`, `192.168.x`, plus `0.0.0.0` and `[::1]`, are blocked. A public hostname that resolves to a private address is not caught, and neither are other IPv6 loopback forms or numeric tricks like `http://2130706433/`.
- **Sensitive-data checks read field names only.** A secret stored under a name that is not on the list, or placed inside a string value, is missed. One listed field on its own scores +20, which is below the QUARANTINE threshold of 25, so it takes a second signal to hold the action.
- **Fixed rules, no learning.** Scores and thresholds are constants in `src/rules.js`.
- **The ledger is tamper-evident, not tamper-proof.** Anyone who can write the file can rebuild the whole chain from the start, and removing the last entries cannot be seen from the file alone. Keep a copy of the `head` hash that `/verify` returns, and compare it later, to notice either.

---

## Stack

- **Runtime:** Node.js (zero dependencies)
- **Storage:** Append-only JSONL ledger
- **Integrity:** SHA-256 hash chain
- **Transport:** HTTP (deploy behind your existing infrastructure)

---

## Connect

Built by [Ramon Cortez](https://www.linkedin.com/in/ramon-cortez-a227a2112) — AI Systems Architect

Part of the autonomous defense stack alongside:
- [GitBridge AI](https://github.com/rcortez056-spec/gitbridge-ai) — GitHub event automation
- Sentinel Guard Engine — pre-execution safety layer
- Email Threat Detector — AI triage pipeline
