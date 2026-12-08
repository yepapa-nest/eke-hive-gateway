from __future__ import annotations

import json
from typing import Any

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS accounts (
    account_id          TEXT PRIMARY KEY,
    auth_provider       TEXT NOT NULL DEFAULT 'device_only',  -- device_only | google | apple
    provider_sub_hash   TEXT,
    plan_tier           TEXT NOT NULL DEFAULT 'default',
    quota_credits       BIGINT NOT NULL DEFAULT 30000000,
    used_credits        BIGINT NOT NULL DEFAULT 0,
    reserved_credits    BIGINT NOT NULL DEFAULT 0,
    override_json       JSONB NOT NULL DEFAULT '{}'::jsonb,
    status              TEXT NOT NULL DEFAULT 'active',       -- active | suspended | banned | deleted
    note                TEXT NOT NULL DEFAULT '',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reset_at            TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '30 days')
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_accounts_provider_sub
    ON accounts (auth_provider, provider_sub_hash)
    WHERE provider_sub_hash IS NOT NULL AND status <> 'deleted';

CREATE INDEX IF NOT EXISTS idx_accounts_status ON accounts (status);

CREATE TABLE IF NOT EXISTS devices (
    device_id_hash      TEXT PRIMARY KEY,
    device_hint         TEXT NOT NULL,                        -- non-PII short hash prefix for display
    account_id          TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    platform            TEXT NOT NULL DEFAULT 'unknown',      -- android | ios | macos | windows | linux | unknown
    app_version         TEXT NOT NULL DEFAULT '',
    pubkey_fingerprint  TEXT NOT NULL DEFAULT '',
    integrity_level     TEXT NOT NULL DEFAULT 'unverified',
    free_grant_claimed  BOOLEAN NOT NULL DEFAULT FALSE,
    status              TEXT NOT NULL DEFAULT 'active',       -- active | suspended | banned
    first_seen_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_devices_account_id ON devices (account_id);
CREATE INDEX IF NOT EXISTS idx_devices_status ON devices (status);

CREATE TABLE IF NOT EXISTS api_keys (
    key_id              TEXT PRIMARY KEY,
    key_hash            TEXT NOT NULL UNIQUE,
    key_prefix          TEXT NOT NULL,
    account_id          TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    device_id_hash      TEXT REFERENCES devices(device_id_hash) ON DELETE SET NULL,
    label               TEXT NOT NULL DEFAULT '',
    status              TEXT NOT NULL DEFAULT 'active',       -- active | disabled | revoked
    last_used_at        TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at          TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_api_keys_account_id ON api_keys (account_id);
CREATE INDEX IF NOT EXISTS idx_api_keys_device_id ON api_keys (device_id_hash);
CREATE INDEX IF NOT EXISTS idx_api_keys_prefix ON api_keys (key_prefix);

CREATE TABLE IF NOT EXISTS profiles (
    profile_id              TEXT PRIMARY KEY,
    display_name            TEXT NOT NULL,
    upstream_model          TEXT NOT NULL DEFAULT 'qwen4-35b-a3b',
    max_context_length      INTEGER NOT NULL DEFAULT 262144,
    max_tokens              INTEGER NOT NULL DEFAULT 32768,
    max_thinking_tokens     INTEGER NOT NULL DEFAULT 16384,
    default_thinking_level  TEXT NOT NULL DEFAULT 'high',
    max_thinking_level      TEXT NOT NULL DEFAULT 'high',
    priority                INTEGER NOT NULL DEFAULT 0,
    hanja_filter            BOOLEAN NOT NULL DEFAULT TRUE,
    max_concurrent          INTEGER NOT NULL DEFAULT 10,
    enabled                 BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS workers (
    worker_id           TEXT PRIMARY KEY,
    name                TEXT NOT NULL,
    upstream_url        TEXT NOT NULL,
    max_concurrent      INTEGER NOT NULL DEFAULT 10,
    max_active_ctx      INTEGER NOT NULL DEFAULT 280000,
    weight              INTEGER NOT NULL DEFAULT 100,
    enabled             BOOLEAN NOT NULL DEFAULT TRUE,
    region              TEXT NOT NULL DEFAULT 'local',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS runtime_settings (
    key                 TEXT PRIMARY KEY,
    value_json          JSONB NOT NULL,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS usage_ledger (
    id                  BIGSERIAL PRIMARY KEY,
    request_id          TEXT NOT NULL UNIQUE,
    node_id             TEXT NOT NULL DEFAULT '',
    worker_id           TEXT NOT NULL DEFAULT '',
    account_id          TEXT NOT NULL,
    device_id_hash      TEXT,
    key_id              TEXT,
    profile_id          TEXT NOT NULL,
    requested_model     TEXT NOT NULL DEFAULT '',
    prompt_tokens       INTEGER NOT NULL DEFAULT 0,
    cached_tokens       INTEGER NOT NULL DEFAULT 0,
    completion_tokens   INTEGER NOT NULL DEFAULT 0,
    credits_reserved    BIGINT NOT NULL DEFAULT 0,
    credits_charged     BIGINT NOT NULL DEFAULT 0,
    thinking_requested  TEXT NOT NULL DEFAULT '',
    thinking_applied    TEXT NOT NULL DEFAULT '',
    max_tokens_applied  INTEGER NOT NULL DEFAULT 0,
    status              TEXT NOT NULL DEFAULT 'ok',           -- ok | cancelled | error | quota_exceeded | rate_limited | context_exceeded
    http_status         INTEGER NOT NULL DEFAULT 200,
    error_code          TEXT NOT NULL DEFAULT '',
    error_message       TEXT NOT NULL DEFAULT '',
    ttft_ms             INTEGER NOT NULL DEFAULT 0,
    latency_ms          INTEGER NOT NULL DEFAULT 0,
    concurrency_at_start INTEGER NOT NULL DEFAULT 0,
    active_ctx_at_start INTEGER NOT NULL DEFAULT 0,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE usage_ledger ADD COLUMN IF NOT EXISTS error_code TEXT NOT NULL DEFAULT '';
ALTER TABLE usage_ledger ADD COLUMN IF NOT EXISTS error_message TEXT NOT NULL DEFAULT '';
ALTER TABLE usage_ledger ADD COLUMN IF NOT EXISTS concurrency_at_start INTEGER NOT NULL DEFAULT 0;
ALTER TABLE usage_ledger ADD COLUMN IF NOT EXISTS active_ctx_at_start INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_usage_ledger_created_at ON usage_ledger (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_usage_ledger_account_created ON usage_ledger (account_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_usage_ledger_device_created ON usage_ledger (device_id_hash, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_usage_ledger_profile_created ON usage_ledger (profile_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_usage_ledger_status_created ON usage_ledger (status, created_at DESC);

CREATE TABLE IF NOT EXISTS tickets (
    ticket_id           TEXT PRIMARY KEY,
    account_id          TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    source              TEXT NOT NULL DEFAULT 'admin',        -- admin | iap | referral
    credit_amount       BIGINT NOT NULL DEFAULT 0,            -- 0 = full reset (used_credits=0); >0 = add credits
    status              TEXT NOT NULL DEFAULT 'available',    -- available | used | revoked | expired
    expires_at          TIMESTAMPTZ,
    used_at             TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_tickets_account_status ON tickets (account_id, status);

CREATE TABLE IF NOT EXISTS subscriptions (
    subscription_id     TEXT PRIMARY KEY,
    account_id          TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    store               TEXT NOT NULL,                        -- apple | google | stripe | manual
    external_tx_id      TEXT NOT NULL UNIQUE,
    product_id          TEXT NOT NULL,
    monthly_credits     BIGINT NOT NULL DEFAULT 30000000,
    status              TEXT NOT NULL DEFAULT 'active',       -- active | grace | expired | revoked
    current_period_end  TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS referrals (
    referral_id         TEXT PRIMARY KEY,
    referrer_account_id TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    invitee_account_id  TEXT REFERENCES accounts(account_id) ON DELETE SET NULL,
    invitee_device_hash TEXT UNIQUE,
    code                TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'pending',      -- pending | qualified | rewarded | rejected
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    rewarded_at         TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS credit_reservations (
    request_id          TEXT PRIMARY KEY,
    account_id          TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE CASCADE,
    amount              BIGINT NOT NULL,
    node_id             TEXT NOT NULL DEFAULT '',
    expires_at          TIMESTAMPTZ NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_credit_reservations_expires ON credit_reservations (expires_at);
CREATE INDEX IF NOT EXISTS idx_credit_reservations_account ON credit_reservations (account_id);
"""

DEFAULT_RUNTIME_SETTINGS: dict[str, Any] = {
    "default_quota_credits": 30_000_000,   # 30M uncached input + output (can be set to 0 for disabled-by-default)
    "default_key_status": "active",        # active | disabled
    "require_google_id": False,
    "max_keys_per_device": 5,
    "max_devices_per_account": 10,
    "max_context_length": 262_144,         # 256K global ceiling
    "max_thinking_level": "high",          # off | low | medium | high | xhigh (requests above are clamped to this)
    "default_profile_id": "qwen4-assistant",
    "credit_rates": {
        "uncached_input": 1.0,
        "cached_input": 0.0,               # cached tokens excluded by default
        "output": 1.0,
    },
    "concurrency_limits": {
        "max_concurrent_requests": 10,
        "max_active_ctx_tokens": 280_000,
        "per_key_concurrency": 2,
        "min_reserve_output_tokens": 128,
    },
    "key_issue_enabled": True,
}

DEFAULT_PROFILES: list[dict[str, Any]] = [
    {
        "profile_id": "qwen4-assistant",
        "display_name": "Qwen4 Assistant (Chat / Tools / Browser)",
        "upstream_model": "qwen4-35b-a3b",
        "max_context_length": 262_144,
        "max_tokens": 32_768,
        "max_thinking_tokens": 16_384,
        "default_thinking_level": "high",
        "max_thinking_level": "high",
        "priority": 0,
        "hanja_filter": True,
        "max_concurrent": 10,
        "enabled": True,
    },
    {
        "profile_id": "qwen4-summary",
        "display_name": "Qwen4 Summary (Background / Digest)",
        "upstream_model": "qwen4-35b-a3b",
        "max_context_length": 131_072,
        "max_tokens": 32_768,
        "max_thinking_tokens": 16_384,
        "default_thinking_level": "off",
        "max_thinking_level": "low",
        "priority": 1,
        "hanja_filter": True,
        "max_concurrent": 6,
        "enabled": True,
    },
    {
        "profile_id": "qwen4-dev",
        "display_name": "Qwen4 Dev (Coding / Mini-Apps)",
        "upstream_model": "qwen4-35b-a3b",
        "max_context_length": 262_144,
        "max_tokens": 32_768,
        "max_thinking_tokens": 16_384,
        "default_thinking_level": "high",
        "max_thinking_level": "high",
        "priority": 1,
        "hanja_filter": False,
        "max_concurrent": 2,
        "enabled": True,
    },
]


def json_dumps(val: Any) -> str:
    return json.dumps(val, ensure_ascii=False, separators=(",", ":"))
