# Eke Hive Gateway

Distributed, OpenAI-compatible API gateway, anonymous (zero-PII) credit ledger, and real-time operations console for **[Eke Hive](https://github.com/yepapa-nest/eke-hive)**.

## Key Features

- **Stateless Horizontal Scaling (`GATEWAY_ROLE=all|edge|admin`)**: Run `edge` nodes next to GPU workers pointing at a shared **PostgreSQL** (`DATABASE_URL`) and **Redis** (`REDIS_URL`), with a dedicated `admin` node serving the `/admin` console.
- **Zero-PII Anonymous Ledger**: Device IDs and OAuth `sub` claims are stored strictly as salted SHA-256 hashes (`IDENTITY_PEPPER`). No email addresses, usernames, or conversation payloads are written to the database or audit logs.
- **Dual-Limit Distributed Concurrency Control**:
  - Atomic Redis Lua scripts enforce concurrent request counts, active context token budgets, per-profile concurrency, and per-key concurrency across all gateway nodes, with TTL safety expiry.
  - Real-time policy, profile, and worker edits broadcast instantly across nodes via Redis Pub/Sub.
- **Seamless Policy Clamping**: Requests exceeding configured `max_thinking_level` (default `high`), `max_tokens`, or `max_context_length` (default `256K`) are clamped to the configured ceiling rather than abruptly rejected.
- **Two-Phase Atomic Credit Reservation & Idempotent Settlement**:
  - Credits are atomically reserved in PostgreSQL before dispatching to an upstream worker and settled on completion (`usage_ledger.request_id` idempotency prevents double charging).
  - Streaming cleanup and settlement run inside an AnyIO shielded cancel scope so early HTTP/2 client disconnects never leak reserved credits.
  - A background reaper (`credit_reservations` TTL table) automatically recovers orphaned reservations after unclean process shutdowns.
- **Structured Zero-PII Audit Logging**: Daily-rotated `requests.jsonl` and `errors.jsonl` metadata logs plus compact stdout/stderr summaries.
- **Real-Time Operations Console (`/admin`)**: Live worker health/VRAM telemetry, stacked token timeseries, live policy & profile editor, anonymous identity/device/key/ticket controls, and searchable request ledger with deep-link URLs.

## Architecture

```text
Clients (OpenAI SDK / Mobile / Desktop)
        │
        ▼
Reverse Proxy (TLS + oauth2-proxy for /admin*)
        │
        ├── /v1/*      ──► eke-hive-gateway (role=edge|all)
        │                      ├── Redis (Lua concurrency limits, rate limits, pub/sub, telemetry)
        │                      ├── PostgreSQL (anonymous accounts, keys, reservations, usage ledger)
        │                      └── Upstream Eke Hive workers (/v1/chat/completions, /health)
        │
        └── /admin*    ──► eke-hive-gateway (role=admin|all)
```

## Quick Start

### 1. Prerequisites

- Python 3.12+
- PostgreSQL 15+
- Redis 7+
- One or more running [Eke Hive](https://github.com/yepapa-nest/eke-hive) worker instances

### 2. Install

```bash
git clone https://github.com/yepapa-nest/eke-hive-gateway.git
cd eke-hive-gateway
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

### 3. Configure

Copy `.env.example` to `.env` and set strong random secrets:

```bash
cp .env.example .env
# Example secret generation:
python3 -c 'import secrets; print(secrets.token_hex(32))'
```

Startup validation fails fast if `IDENTITY_PEPPER`, `KEY_ISSUE_HMAC_SECRET` (when `KEY_ISSUE_REQUIRE_HMAC=true`), or admin credentials (`ADMIN_ALLOWED_EMAIL` or `ADMIN_INTERNAL_TOKEN`) are missing or left as placeholders. Set `ALLOW_INSECURE_DEFAULTS=true` only for local development.

### 4. Run

```bash
.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8098 --workers 1
```

On startup, the gateway automatically creates all PostgreSQL tables and seeds default runtime settings, the default inference profile (`qwen4-assistant`, supporting `none` / `low` / `high` reasoning efforts), and the default worker entry.

Sample production deployment templates are provided in [`deploy/eke-hive-gateway.service.example`](deploy/eke-hive-gateway.service.example) and [`deploy/nginx.example.conf`](deploy/nginx.example.conf).

## Configuration Reference

| Variable | Default | Description |
| --- | --- | --- |
| `GATEWAY_HOST` / `GATEWAY_PORT` | `127.0.0.1` / `8098` | Bind host and port |
| `GATEWAY_ROLE` | `all` | `all`, `edge` (`/v1/*` only), or `admin` (`/admin*` only) |
| `GATEWAY_NODE_ID` | `gateway-1` | Unique identifier for this gateway node |
| `GATEWAY_PUBLIC_URL` | `http://localhost:8098` | Public base URL returned in key issuance responses |
| `DATABASE_URL` | `postgresql://...` | Shared PostgreSQL connection DSN |
| `REDIS_URL` | `redis://127.0.0.1:6379/0` | Shared Redis connection URL |
| `DEFAULT_UPSTREAM_URL` | `http://127.0.0.1:8001` | Initial Eke Hive upstream worker URL |
| `DEFAULT_WORKER_ID` / `DEFAULT_WORKER_NAME` | `worker-1` / `Primary Eke Hive Worker` | Initial worker metadata |
| `IDENTITY_PEPPER` | *(required)* | Server-side secret pepper for hashing device IDs and OAuth `sub` claims |
| `KEY_ISSUE_HMAC_SECRET` | *(required if HMAC on)* | Shared HMAC-SHA256 secret for `POST /v1/keys/issue` |
| `KEY_ISSUE_REQUIRE_HMAC` | `true` | Enforce HMAC-SHA256 timestamped signature on key issuance |
| `KEY_ISSUE_RATE_LIMIT_PER_MIN` | `30` | Per-IP rate limit on `POST /v1/keys/issue` |
| `ADMIN_ALLOWED_EMAIL` | *(empty)* | Comma-separated admin email allowlist verified from reverse-proxy headers |
| `ADMIN_TRUST_PROXY_EMAIL` | `true` | Trust `X-Forwarded-Email` / `X-Auth-Request-Email` set by your reverse proxy |
| `ADMIN_INTERNAL_TOKEN` | *(empty)* | Optional bearer secret accepted in `X-Admin-Token` header |
| `GOOGLE_ALLOWED_CLIENT_IDS` | *(empty)* | Comma-separated OAuth client IDs enforced against Google ID token `aud` |
| `TRUST_PROXY_HEADERS` | `true` | Resolve client IP from `CF-Connecting-IP`, `X-Real-IP`, or rightmost `X-Forwarded-For` |
| `MAX_REQUEST_BODY_BYTES` | `26214400` | Maximum HTTP request body size in bytes (25 MiB) |
| `SLOT_TTL_S` / `RESERVATION_TTL_S` | `900` / `1200` | Safety TTLs for Redis concurrency slots and DB credit reservations |
| `LOG_DIR` / `LOG_RETENTION_DAYS` | `logs` / `30` | Directory and retention window for daily-rotated JSONL audit logs |

## Endpoints

### Client / OpenAI-Compatible (`/v1`)

- `GET /v1/models` — List enabled inference profiles and their limits (requires valid API key)
- `POST /v1/chat/completions` — OpenAI-compatible chat completions (streaming & non-streaming) with policy enforcement, worker selection, and atomic credit settlement
- `POST /v1/keys/issue` — Issue or rotate an anonymous API key bound to a hashed `device_id` (+ optional verified Google ID token `sub`)
- `GET /v1/me` — Inspect remaining credits, limits, and available reset/top-up tickets
- `POST /v1/tickets/{ticket_id}/redeem` — Atomically redeem a credit top-up or usage-reset ticket
- `DELETE /v1/me` — Permanently delete the anonymous account and revoke all associated keys

### Operations Console (`/admin`)

- `GET /admin`, `/admin/overview`, `/admin/policy`, `/admin/identities`, `/admin/identities/{account_id}`, `/admin/workers`, `/admin/ledger`
- `GET/PUT /admin/api/policy`, `PUT /admin/api/profiles/{profile_id}`, `PUT/DELETE /admin/api/workers/{worker_id}`
- `GET/PATCH /admin/api/identities`, `POST /admin/api/identities/manual-key`, `POST /admin/api/identities/{account_id}/tickets`
- `PATCH /admin/api/devices/{device_id_hash}`, `PATCH /admin/api/keys/{key_id}`, `GET /admin/api/ledger`

### Health

- `GET /health` — Returns HTTP `200` when both PostgreSQL and Redis are reachable, `503` otherwise.

## Security & Zero-PII Notes

- Always place `/admin*` behind an authenticating reverse proxy (such as `oauth2-proxy`) and **strip `X-Forwarded-Email`, `X-Auth-Request-Email`, and `X-Admin-Token` on all public `/v1/*` and `/health` routes** (see [`deploy/nginx.example.conf`](deploy/nginx.example.conf)).
- Client IP extraction prioritizes proxy-appended headers (`X-Real-IP` and rightmost `X-Forwarded-For`) so clients cannot spoof arbitrary leftmost `X-Forwarded-For` addresses to bypass rate limits.
- Configure `GOOGLE_ALLOWED_CLIENT_IDS` in production whenever accepting Google ID tokens so token `aud` claims are strictly verified.

## Testing

Run unit tests (no external PostgreSQL or Redis required):

```bash
.venv/bin/pytest
```

Run full integration tests against a test PostgreSQL and Redis instance:

```bash
EHG_RUN_INTEGRATION_TESTS=1 \
DATABASE_URL=postgresql://postgres:postgres@127.0.0.1:5432/eke_hive_gateway_test \
REDIS_URL=redis://127.0.0.1:6379/1 \
.venv/bin/pytest
```

## License

MIT License. See [`LICENSE`](LICENSE).
