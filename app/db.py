from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import asyncpg

from app.config import Settings
from app.policy import normalize_thinking_level
from app.schema import DEFAULT_PROFILES, DEFAULT_RUNTIME_SETTINGS, SCHEMA_SQL, json_dumps
from app.security import generate_api_key, generate_id, hash_api_key, hash_identity

VALID_THINKING_LEVELS = {"none", "low", "high", "xhigh"}
VALID_ACCOUNT_STATUSES = {"active", "suspended", "banned"}
VALID_KEY_DEFAULT_STATUSES = {"active", "disabled"}
VALID_ATTESTATION_MODES = {"strict", "warn", "off"}


def _decode_jsonb(val: Any, default: Any) -> Any:
    if val is None:
        return default
    if isinstance(val, (dict, list, int, float, bool)):
        return val
    if isinstance(val, str):
        try:
            return json.loads(val)
        except ValueError:
            return default
    return default


def _dt_iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


class Database:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.pool: asyncpg.Pool | None = None

    async def connect(self) -> None:
        self.pool = await asyncpg.create_pool(
            dsn=self.settings.database_url,
            min_size=2,
            max_size=20,
            command_timeout=30.0,
        )
        await self.init_schema_and_seed()

    async def close(self) -> None:
        if self.pool is not None:
            await self.pool.close()
            self.pool = None

    async def ping(self) -> bool:
        if self.pool is None:
            return False
        try:
            async with self.pool.acquire() as conn:
                val = await conn.fetchval("SELECT 1")
                return val == 1
        except Exception:
            return False

    async def init_schema_and_seed(self) -> None:
        assert self.pool is not None
        async with self.pool.acquire() as conn:
            await conn.execute(SCHEMA_SQL)
            # Seed runtime_settings
            for k, v in DEFAULT_RUNTIME_SETTINGS.items():
                await conn.execute(
                    """
                    INSERT INTO runtime_settings (key, value_json)
                    VALUES ($1, $2::jsonb)
                    ON CONFLICT (key) DO NOTHING
                    """,
                    k,
                    json_dumps(v),
                )
            # Seed profiles
            for p in DEFAULT_PROFILES:
                await conn.execute(
                    """
                    INSERT INTO profiles (
                        profile_id, display_name, upstream_model,
                        max_context_length, max_tokens, max_thinking_tokens,
                        default_thinking_level, max_thinking_level,
                        priority, hanja_filter, max_concurrent, enabled
                    ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
                    ON CONFLICT (profile_id) DO NOTHING
                    """,
                    p["profile_id"],
                    p["display_name"],
                    p["upstream_model"],
                    p["max_context_length"],
                    p["max_tokens"],
                    p["max_thinking_tokens"],
                    p["default_thinking_level"],
                    p["max_thinking_level"],
                    p["priority"],
                    p["hanja_filter"],
                    p["max_concurrent"],
                    p["enabled"],
                )
            # Seed default worker
            await conn.execute(
                """
                INSERT INTO workers (worker_id, name, upstream_url, max_concurrent, max_active_ctx, weight, enabled, region)
                VALUES ($1, $2, $3, 10, 280000, 100, TRUE, 'local')
                ON CONFLICT (worker_id) DO NOTHING
                """,
                self.settings.default_worker_id,
                self.settings.default_worker_name,
                self.settings.default_upstream_url,
            )

    # ---------- Settings / Profiles / Workers ----------

    async def get_runtime_settings(self) -> dict[str, Any]:
        assert self.pool is not None
        async with self.pool.acquire() as conn:
            rows = await conn.fetch("SELECT key, value_json FROM runtime_settings")
        out = dict(DEFAULT_RUNTIME_SETTINGS)
        for r in rows:
            out[r["key"]] = _decode_jsonb(r["value_json"], out.get(r["key"]))
        return out

    async def update_runtime_settings(self, patch: dict[str, Any]) -> dict[str, Any]:
        assert self.pool is not None
        validated: dict[str, Any] = {}
        for k, v in patch.items():
            if k not in DEFAULT_RUNTIME_SETTINGS:
                continue
            if k == "default_quota_credits":
                iv = int(v)
                if iv < 0:
                    raise ValueError("default_quota_credits must be >= 0")
                validated[k] = iv
            elif k == "default_key_status":
                sv = str(v)
                if sv not in VALID_KEY_DEFAULT_STATUSES:
                    raise ValueError("default_key_status must be active | disabled")
                validated[k] = sv
            elif k == "attestation_mode":
                sv = str(v).strip().lower()
                if sv not in VALID_ATTESTATION_MODES:
                    raise ValueError("attestation_mode must be strict | warn | off")
                validated[k] = sv
            elif k in ("max_keys_per_device", "max_devices_per_account"):
                iv = int(v)
                if iv < 1:
                    raise ValueError(f"{k} must be >= 1")
                validated[k] = iv
            elif k == "max_context_length":
                iv = int(v)
                if iv < 1024:
                    raise ValueError("max_context_length must be >= 1024")
                validated[k] = iv
            elif k == "max_thinking_level":
                sv = normalize_thinking_level(v)
                if sv not in VALID_THINKING_LEVELS:
                    raise ValueError(f"max_thinking_level must be one of {sorted(VALID_THINKING_LEVELS)}")
                validated[k] = sv
            elif k == "credit_rates":
                if not isinstance(v, dict):
                    raise ValueError("credit_rates must be an object")
                cleaned_rates = {}
                for rk in ("uncached_input", "cached_input", "output"):
                    rv = float(v.get(rk, DEFAULT_RUNTIME_SETTINGS["credit_rates"][rk]))
                    if rv < 0.0:
                        raise ValueError(f"credit_rates.{rk} must be >= 0")
                    cleaned_rates[rk] = rv
                validated[k] = cleaned_rates
            elif k == "concurrency_limits":
                if not isinstance(v, dict):
                    raise ValueError("concurrency_limits must be an object")
                cleaned_conc = {}
                for ck, default_val in DEFAULT_RUNTIME_SETTINGS["concurrency_limits"].items():
                    cv = int(v.get(ck, default_val))
                    min_val = 16 if ck == "min_reserve_output_tokens" else 0
                    if cv < min_val:
                        raise ValueError(f"concurrency_limits.{ck} must be >= {min_val}")
                    cleaned_conc[ck] = cv
                validated[k] = cleaned_conc
            elif k in ("require_google_id", "key_issue_enabled"):
                validated[k] = bool(v)
            else:
                validated[k] = str(v).strip()

        async with self.pool.acquire() as conn:
            async with conn.transaction():
                for k, v in validated.items():
                    await conn.execute(
                        """
                        INSERT INTO runtime_settings (key, value_json, updated_at)
                        VALUES ($1, $2::jsonb, NOW())
                        ON CONFLICT (key) DO UPDATE
                        SET value_json = EXCLUDED.value_json, updated_at = NOW()
                        """,
                        k,
                        json_dumps(v),
                    )
        return await self.get_runtime_settings()

    async def list_profiles(self) -> list[dict[str, Any]]:
        assert self.pool is not None
        async with self.pool.acquire() as conn:
            rows = await conn.fetch("SELECT * FROM profiles ORDER BY priority ASC, profile_id ASC")
        return [
            {
                "profile_id": r["profile_id"],
                "display_name": r["display_name"],
                "upstream_model": r["upstream_model"],
                "max_context_length": r["max_context_length"],
                "max_tokens": r["max_tokens"],
                "max_thinking_tokens": r["max_thinking_tokens"],
                "default_thinking_level": r["default_thinking_level"],
                "max_thinking_level": r["max_thinking_level"],
                "priority": r["priority"],
                "hanja_filter": r["hanja_filter"],
                "max_concurrent": r["max_concurrent"],
                "enabled": r["enabled"],
                "updated_at": _dt_iso(r["updated_at"]),
            }
            for r in rows
        ]

    async def upsert_profile(self, profile_id: str, data: dict[str, Any]) -> dict[str, Any]:
        assert self.pool is not None
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow("SELECT * FROM profiles WHERE profile_id = $1", profile_id)
            if row is None:
                merged = {
                    "display_name": data.get("display_name") or profile_id,
                    "upstream_model": data.get("upstream_model") or "qwen4-35b-a3b",
                    "max_context_length": int(data.get("max_context_length", 262144)),
                    "max_tokens": int(data.get("max_tokens", 32768)),
                    "max_thinking_tokens": int(data.get("max_thinking_tokens", 16384)),
                    "default_thinking_level": str(data.get("default_thinking_level", "high")),
                    "max_thinking_level": str(data.get("max_thinking_level", "high")),
                    "priority": int(data.get("priority", 0)),
                    "hanja_filter": bool(data.get("hanja_filter", True)),
                    "max_concurrent": int(data.get("max_concurrent", 10)),
                    "enabled": bool(data.get("enabled", True)),
                }
            else:
                merged = {
                    "display_name": data.get("display_name", row["display_name"]),
                    "upstream_model": data.get("upstream_model", row["upstream_model"]),
                    "max_context_length": int(data.get("max_context_length", row["max_context_length"])),
                    "max_tokens": int(data.get("max_tokens", row["max_tokens"])),
                    "max_thinking_tokens": int(data.get("max_thinking_tokens", row["max_thinking_tokens"])),
                    "default_thinking_level": str(data.get("default_thinking_level", row["default_thinking_level"])),
                    "max_thinking_level": str(data.get("max_thinking_level", row["max_thinking_level"])),
                    "priority": int(data.get("priority", row["priority"])),
                    "hanja_filter": bool(data.get("hanja_filter", row["hanja_filter"])),
                    "max_concurrent": int(data.get("max_concurrent", row["max_concurrent"])),
                    "enabled": bool(data.get("enabled", row["enabled"])),
                }
            if merged["max_context_length"] < 1024:
                raise ValueError("max_context_length must be >= 1024")
            if merged["max_tokens"] < 16:
                raise ValueError("max_tokens must be >= 16")
            if merged["max_thinking_tokens"] < 0:
                raise ValueError("max_thinking_tokens must be >= 0")
            if merged["max_concurrent"] < 1:
                raise ValueError("max_concurrent must be >= 1")
            merged["default_thinking_level"] = normalize_thinking_level(merged["default_thinking_level"]) or ""
            merged["max_thinking_level"] = normalize_thinking_level(merged["max_thinking_level"]) or ""
            if merged["default_thinking_level"] not in VALID_THINKING_LEVELS:
                raise ValueError(f"default_thinking_level must be one of {sorted(VALID_THINKING_LEVELS)}")
            if merged["max_thinking_level"] not in VALID_THINKING_LEVELS:
                raise ValueError(f"max_thinking_level must be one of {sorted(VALID_THINKING_LEVELS)}")
            await conn.execute(
                """
                INSERT INTO profiles (
                    profile_id, display_name, upstream_model,
                    max_context_length, max_tokens, max_thinking_tokens,
                    default_thinking_level, max_thinking_level,
                    priority, hanja_filter, max_concurrent, enabled, updated_at
                ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,NOW())
                ON CONFLICT (profile_id) DO UPDATE SET
                    display_name = EXCLUDED.display_name,
                    upstream_model = EXCLUDED.upstream_model,
                    max_context_length = EXCLUDED.max_context_length,
                    max_tokens = EXCLUDED.max_tokens,
                    max_thinking_tokens = EXCLUDED.max_thinking_tokens,
                    default_thinking_level = EXCLUDED.default_thinking_level,
                    max_thinking_level = EXCLUDED.max_thinking_level,
                    priority = EXCLUDED.priority,
                    hanja_filter = EXCLUDED.hanja_filter,
                    max_concurrent = EXCLUDED.max_concurrent,
                    enabled = EXCLUDED.enabled,
                    updated_at = NOW()
                """,
                profile_id,
                merged["display_name"],
                merged["upstream_model"],
                merged["max_context_length"],
                merged["max_tokens"],
                merged["max_thinking_tokens"],
                merged["default_thinking_level"],
                merged["max_thinking_level"],
                merged["priority"],
                merged["hanja_filter"],
                merged["max_concurrent"],
                merged["enabled"],
            )
            r = await conn.fetchrow("SELECT * FROM profiles WHERE profile_id = $1", profile_id)
        return dict(r)

    async def list_workers(self) -> list[dict[str, Any]]:
        assert self.pool is not None
        async with self.pool.acquire() as conn:
            rows = await conn.fetch("SELECT * FROM workers ORDER BY weight DESC, worker_id ASC")
        return [
            {
                "worker_id": r["worker_id"],
                "name": r["name"],
                "upstream_url": r["upstream_url"],
                "max_concurrent": r["max_concurrent"],
                "max_active_ctx": r["max_active_ctx"],
                "weight": r["weight"],
                "enabled": r["enabled"],
                "region": r["region"],
                "updated_at": _dt_iso(r["updated_at"]),
            }
            for r in rows
        ]

    async def upsert_worker(self, worker_id: str, data: dict[str, Any]) -> dict[str, Any]:
        assert self.pool is not None
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow("SELECT * FROM workers WHERE worker_id = $1", worker_id)
            name = str(data.get("name", row["name"] if row else worker_id)).strip() or worker_id
            upstream_url = str(data.get("upstream_url", row["upstream_url"] if row else "")).strip().rstrip("/")
            parsed_url = urlparse(upstream_url)
            if parsed_url.scheme not in ("http", "https") or not parsed_url.netloc:
                raise ValueError("upstream_url must be a valid http:// or https:// URL")
            max_concurrent = int(data.get("max_concurrent", row["max_concurrent"] if row else 10))
            max_active_ctx = int(data.get("max_active_ctx", row["max_active_ctx"] if row else 280000))
            weight = int(data.get("weight", row["weight"] if row else 100))
            if max_concurrent < 1:
                raise ValueError("max_concurrent must be >= 1")
            if max_active_ctx < 0:
                raise ValueError("max_active_ctx must be >= 0")
            if weight < 0:
                raise ValueError("weight must be >= 0")
            enabled = bool(data.get("enabled", row["enabled"] if row else True))
            region = str(data.get("region", row["region"] if row else "remote")).strip() or "remote"
            await conn.execute(
                """
                INSERT INTO workers (worker_id, name, upstream_url, max_concurrent, max_active_ctx, weight, enabled, region, updated_at)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NOW())
                ON CONFLICT (worker_id) DO UPDATE SET
                    name = EXCLUDED.name,
                    upstream_url = EXCLUDED.upstream_url,
                    max_concurrent = EXCLUDED.max_concurrent,
                    max_active_ctx = EXCLUDED.max_active_ctx,
                    weight = EXCLUDED.weight,
                    enabled = EXCLUDED.enabled,
                    region = EXCLUDED.region,
                    updated_at = NOW()
                """,
                worker_id,
                name,
                upstream_url,
                max_concurrent,
                max_active_ctx,
                weight,
                enabled,
                region,
            )
            r = await conn.fetchrow("SELECT * FROM workers WHERE worker_id = $1", worker_id)
        return dict(r)

    async def delete_worker(self, worker_id: str) -> bool:
        assert self.pool is not None
        async with self.pool.acquire() as conn:
            res = await conn.execute("DELETE FROM workers WHERE worker_id = $1", worker_id)
        return res.endswith("1")

    # ---------- Key Issuance & Identity Lookup (Zero PII) ----------

    async def has_existing_active_account(self, raw_device_id: str, google_sub: str | None = None) -> bool:
        """Return True if raw_device_id or google_sub resolves to an existing non-deleted account."""
        assert self.pool is not None
        pepper = self.settings.identity_pepper
        dev_hash = hash_identity(pepper, "device", raw_device_id)
        sub_hash = hash_identity(pepper, "google", google_sub) if google_sub else None
        async with self.pool.acquire() as conn:
            if sub_hash:
                exists = await conn.fetchval(
                    "SELECT EXISTS(SELECT 1 FROM accounts WHERE auth_provider = 'google' AND provider_sub_hash = $1 AND status <> 'deleted')",
                    sub_hash,
                )
                if exists:
                    return True
            exists = await conn.fetchval(
                """
                SELECT EXISTS(
                    SELECT 1
                    FROM devices d
                    JOIN accounts a ON a.account_id = d.account_id
                    WHERE d.device_id_hash = $1 AND a.status <> 'deleted'
                )
                """,
                dev_hash,
            )
            return bool(exists)

    async def issue_key_for_client(
        self,
        *,
        raw_device_id: str,
        platform: str,
        app_version: str,
        pubkey_fingerprint: str,
        google_sub: str | None,
        label: str,
        runtime_settings: dict[str, Any],
        integrity_level: str = "unverified",
        force_zero_grant: bool = False,
    ) -> dict[str, Any]:
        assert self.pool is not None
        pepper = self.settings.identity_pepper
        dev_hash = hash_identity(pepper, "device", raw_device_id)
        dev_hint = dev_hash[:12]
        sub_hash = hash_identity(pepper, "google", google_sub) if google_sub else None
        grant_keys = [f"device:{dev_hash}"]
        if sub_hash:
            grant_keys.append(f"google:{sub_hash}")

        default_quota = max(0, int(runtime_settings.get("default_quota_credits", 30_000_000)))
        default_key_status = str(runtime_settings.get("default_key_status", "active"))
        if default_key_status not in ("active", "disabled"):
            default_key_status = "active"
        max_keys_per_device = max(1, int(runtime_settings.get("max_keys_per_device", 5)))
        max_devices_per_account = max(1, int(runtime_settings.get("max_devices_per_account", 10)))

        raw_key, key_hash, key_prefix = generate_api_key()
        key_id = generate_id("key", 10)
        clean_integrity = (integrity_level or "unverified").strip()[:32] or "unverified"

        async with self.pool.acquire() as conn:
            async with conn.transaction():
                dev_row = await conn.fetchrow("SELECT * FROM devices WHERE device_id_hash = $1 FOR UPDATE", dev_hash)
                if dev_row and dev_row["status"] == "banned":
                    raise PermissionError("device_banned")

                acct_row = None
                if sub_hash:
                    acct_row = await conn.fetchrow(
                        "SELECT * FROM accounts WHERE auth_provider = 'google' AND provider_sub_hash = $1 AND status <> 'deleted' FOR UPDATE",
                        sub_hash,
                    )

                if acct_row is None and dev_row is not None:
                    acct_row = await conn.fetchrow(
                        "SELECT * FROM accounts WHERE account_id = $1 AND status <> 'deleted' FOR UPDATE",
                        dev_row["account_id"],
                    )
                    # Upgrade device_only account to google-bound account if google_sub is now provided
                    if acct_row is not None and sub_hash and acct_row["provider_sub_hash"] is None:
                        await conn.execute(
                            """
                            UPDATE accounts
                            SET auth_provider = 'google', provider_sub_hash = $1, updated_at = NOW()
                            WHERE account_id = $2
                            """,
                            sub_hash,
                            acct_row["account_id"],
                        )
                        acct_row = await conn.fetchrow("SELECT * FROM accounts WHERE account_id = $1", acct_row["account_id"])

                is_new_account = False
                grant_awarded = 0
                if acct_row is None:
                    is_new_account = True
                    account_id = generate_id("acc", 12)
                    already_claimed = bool(
                        await conn.fetchval(
                            "SELECT EXISTS(SELECT 1 FROM claimed_grants WHERE grant_key_hash = ANY($1::text[]))",
                            grant_keys,
                        )
                    )
                    if force_zero_grant or already_claimed or (dev_row is not None and dev_row["free_grant_claimed"]):
                        grant = 0
                    else:
                        grant = default_quota
                    grant_awarded = grant
                    await conn.execute(
                        """
                        INSERT INTO accounts (account_id, auth_provider, provider_sub_hash, quota_credits, status)
                        VALUES ($1, $2, $3, $4, 'active')
                        """,
                        account_id,
                        "google" if sub_hash else "device_only",
                        sub_hash,
                        grant,
                    )
                    if grant > 0:
                        for gk in grant_keys:
                            await conn.execute(
                                "INSERT INTO claimed_grants (grant_key_hash) VALUES ($1) ON CONFLICT DO NOTHING",
                                gk,
                            )
                    acct_row = await conn.fetchrow("SELECT * FROM accounts WHERE account_id = $1", account_id)
                else:
                    account_id = acct_row["account_id"]
                    if acct_row["status"] == "banned":
                        raise PermissionError("account_banned")
                    # Ensure permanent grant record exists when an active funded account links a new sub/device
                    if acct_row["quota_credits"] > 0:
                        for gk in grant_keys:
                            await conn.execute(
                                "INSERT INTO claimed_grants (grant_key_hash) VALUES ($1) ON CONFLICT DO NOTHING",
                                gk,
                            )

                # Upsert device & link to account
                if dev_row is None:
                    dev_count = await conn.fetchval(
                        "SELECT COUNT(*) FROM devices WHERE account_id = $1 AND status <> 'banned'",
                        account_id,
                    )
                    if dev_count >= max_devices_per_account:
                        raise ValueError("max_devices_per_account_exceeded")
                    await conn.execute(
                        """
                        INSERT INTO devices (
                            device_id_hash, device_hint, account_id, platform, app_version,
                            pubkey_fingerprint, integrity_level, free_grant_claimed, status
                        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'active')
                        """,
                        dev_hash,
                        dev_hint,
                        account_id,
                        platform[:32],
                        app_version[:32],
                        pubkey_fingerprint[:64],
                        clean_integrity,
                        bool(grant_awarded > 0),
                    )
                else:
                    # Re-bind device to the resolved account (e.g. user logged into existing Google account on this device)
                    await conn.execute(
                        """
                        UPDATE devices
                        SET account_id = $1,
                            platform = CASE WHEN $2 <> '' THEN $2 ELSE platform END,
                            app_version = CASE WHEN $3 <> '' THEN $3 ELSE app_version END,
                            pubkey_fingerprint = CASE WHEN $4 <> '' THEN $4 ELSE pubkey_fingerprint END,
                            integrity_level = CASE WHEN $5 <> 'unverified' THEN $5 ELSE integrity_level END,
                            free_grant_claimed = free_grant_claimed OR $6,
                            last_seen_at = NOW()
                        WHERE device_id_hash = $7
                        """,
                        account_id,
                        platform[:32],
                        app_version[:32],
                        pubkey_fingerprint[:64],
                        clean_integrity,
                        bool(grant_awarded > 0),
                        dev_hash,
                    )

                # Rotate oldest active key if device exceeds max_keys_per_device
                active_keys = await conn.fetch(
                    """
                    SELECT key_id FROM api_keys
                    WHERE device_id_hash = $1 AND status <> 'revoked'
                    ORDER BY created_at ASC
                    """,
                    dev_hash,
                )
                if len(active_keys) >= max_keys_per_device:
                    to_revoke = [r["key_id"] for r in active_keys[: len(active_keys) - max_keys_per_device + 1]]
                    await conn.execute(
                        "UPDATE api_keys SET status = 'revoked', revoked_at = NOW() WHERE key_id = ANY($1::text[])",
                        to_revoke,
                    )

                await conn.execute(
                    """
                    INSERT INTO api_keys (key_id, key_hash, key_prefix, account_id, device_id_hash, label, status)
                    VALUES ($1,$2,$3,$4,$5,$6,$7)
                    """,
                    key_id,
                    key_hash,
                    key_prefix,
                    account_id,
                    dev_hash,
                    label[:64],
                    default_key_status,
                )

                remaining = max(0, acct_row["quota_credits"] - acct_row["used_credits"] - acct_row["reserved_credits"])
                return {
                    "api_key": raw_key,
                    "key_id": key_id,
                    "key_prefix": key_prefix,
                    "key_status": default_key_status,
                    "account_id": account_id,
                    "auth_provider": acct_row["auth_provider"],
                    "device_hint": dev_hint,
                    "quota_credits": acct_row["quota_credits"],
                    "used_credits": acct_row["used_credits"],
                    "remaining_credits": remaining,
                    "account_status": acct_row["status"],
                    "is_new_account": is_new_account,
                }

    async def lookup_key_context(self, raw_api_key: str) -> dict[str, Any] | None:
        assert self.pool is not None
        kh = hash_api_key(raw_api_key)
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                """
                SELECT
                    k.key_id, k.key_prefix, k.status AS key_status, k.device_id_hash,
                    a.account_id, a.auth_provider, a.provider_sub_hash, a.plan_tier,
                    a.quota_credits, a.used_credits, a.reserved_credits,
                    a.override_json, a.status AS account_status, a.reset_at,
                    d.device_hint, d.platform, d.status AS device_status
                FROM api_keys k
                JOIN accounts a ON a.account_id = k.account_id
                LEFT JOIN devices d ON d.device_id_hash = k.device_id_hash
                WHERE k.key_hash = $1
                """,
                kh,
            )
        if row is None:
            return None
        return {
            "key_id": row["key_id"],
            "key_prefix": row["key_prefix"],
            "key_status": row["key_status"],
            "device_id_hash": row["device_id_hash"],
            "device_hint": row["device_hint"],
            "platform": row["platform"],
            "device_status": row["device_status"] or "active",
            "account_id": row["account_id"],
            "auth_provider": row["auth_provider"],
            "provider_sub_hash": row["provider_sub_hash"],
            "plan_tier": row["plan_tier"],
            "quota_credits": int(row["quota_credits"]),
            "used_credits": int(row["used_credits"]),
            "reserved_credits": int(row["reserved_credits"]),
            "override_json": _decode_jsonb(row["override_json"], {}),
            "account_status": row["account_status"],
            "reset_at": _dt_iso(row["reset_at"]),
        }

    # ---------- Two-Phase Atomic Credit Reservation & Settlement ----------

    async def reserve_credits(
        self,
        *,
        request_id: str,
        account_id: str,
        amount: int,
        key_id: str,
        device_id_hash: str | None,
        node_id: str = "",
        ttl_s: int = 1200,
    ) -> tuple[bool, int]:
        """Atomically reserve credits and record a TTL-tracked reservation row for orphan recovery."""
        assert self.pool is not None
        amt = max(0, int(amount))
        ttl = max(60, int(ttl_s))
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                row = await conn.fetchrow(
                    """
                    UPDATE accounts
                    SET reserved_credits = reserved_credits + $2,
                        updated_at = NOW()
                    WHERE account_id = $1
                      AND status = 'active'
                      AND quota_credits > 0
                      AND (quota_credits - used_credits - reserved_credits) >= $2
                    RETURNING (quota_credits - used_credits - reserved_credits) AS remaining
                    """,
                    account_id,
                    amt,
                )
                if row is None:
                    return False, 0
                if amt > 0:
                    await conn.execute(
                        """
                        INSERT INTO credit_reservations (request_id, account_id, amount, node_id, expires_at)
                        VALUES ($1, $2, $3, $4, NOW() + make_interval(secs => $5))
                        ON CONFLICT (request_id) DO NOTHING
                        """,
                        request_id,
                        account_id,
                        amt,
                        node_id,
                        float(ttl),
                    )
                await conn.execute("UPDATE api_keys SET last_used_at = NOW() WHERE key_id = $1", key_id)
                if device_id_hash:
                    await conn.execute("UPDATE devices SET last_seen_at = NOW() WHERE device_id_hash = $1", device_id_hash)
                return True, int(row["remaining"])

    async def settle_credits_and_log(
        self,
        *,
        request_id: str,
        node_id: str,
        worker_id: str,
        account_id: str,
        device_id_hash: str | None,
        key_id: str | None,
        profile_id: str,
        requested_model: str,
        prompt_tokens: int,
        cached_tokens: int,
        completion_tokens: int,
        credits_reserved: int,
        credits_charged: int,
        thinking_requested: str,
        thinking_applied: str,
        max_tokens_applied: int,
        status: str,
        http_status: int,
        ttft_ms: int,
        latency_ms: int,
        error_code: str = "",
        error_message: str = "",
        concurrency_at_start: int = 0,
        active_ctx_at_start: int = 0,
    ) -> int:
        assert self.pool is not None
        res_amt = max(0, int(credits_reserved))
        chg_amt = max(0, int(credits_charged))
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                # Insert ledger row first for strict idempotency on request_id
                inserted = await conn.fetchrow(
                    """
                    INSERT INTO usage_ledger (
                        request_id, node_id, worker_id, account_id, device_id_hash, key_id,
                        profile_id, requested_model, prompt_tokens, cached_tokens, completion_tokens,
                        credits_reserved, credits_charged, thinking_requested, thinking_applied,
                        max_tokens_applied, status, http_status, error_code, error_message,
                        ttft_ms, latency_ms, concurrency_at_start, active_ctx_at_start
                    ) VALUES (
                        $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24
                    ) ON CONFLICT (request_id) DO NOTHING
                    RETURNING request_id
                    """,
                    request_id,
                    node_id,
                    worker_id,
                    account_id,
                    device_id_hash,
                    key_id,
                    profile_id,
                    requested_model[:64],
                    max(0, int(prompt_tokens)),
                    max(0, int(cached_tokens)),
                    max(0, int(completion_tokens)),
                    res_amt,
                    chg_amt,
                    thinking_requested[:16],
                    thinking_applied[:16],
                    max(0, int(max_tokens_applied)),
                    status[:32],
                    int(http_status),
                    str(error_code or "")[:64],
                    str(error_message or "")[:240],
                    max(0, int(ttft_ms)),
                    max(0, int(latency_ms)),
                    max(0, int(concurrency_at_start)),
                    max(0, int(active_ctx_at_start)),
                )
                if inserted is None:
                    # Already settled (or reaped); do not double-charge or double-release
                    row = await conn.fetchrow(
                        "SELECT GREATEST(0, quota_credits - used_credits - reserved_credits) AS remaining FROM accounts WHERE account_id = $1",
                        account_id,
                    )
                    return int(row["remaining"]) if row else 0

                del_row = await conn.fetchrow(
                    "DELETE FROM credit_reservations WHERE request_id = $1 RETURNING amount",
                    request_id,
                )
                release_amt = int(del_row["amount"]) if del_row is not None else 0

                if release_amt > 0 or chg_amt > 0:
                    row = await conn.fetchrow(
                        """
                        UPDATE accounts
                        SET reserved_credits = GREATEST(0, reserved_credits - $2),
                            used_credits = used_credits + $3,
                            updated_at = NOW()
                        WHERE account_id = $1
                        RETURNING GREATEST(0, quota_credits - used_credits - reserved_credits) AS remaining
                        """,
                        account_id,
                        release_amt,
                        chg_amt,
                    )
                else:
                    row = await conn.fetchrow(
                        "SELECT GREATEST(0, quota_credits - used_credits - reserved_credits) AS remaining FROM accounts WHERE account_id = $1",
                        account_id,
                    )
        return int(row["remaining"]) if row else 0

    async def reap_expired_reservations(self, limit: int = 100) -> list[dict[str, Any]]:
        """Release orphaned credit reservations whose TTL has expired (e.g. after crash/SIGKILL)."""
        assert self.pool is not None
        reaped: list[dict[str, Any]] = []
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                rows = await conn.fetch(
                    """
                    SELECT request_id, account_id, amount, node_id
                    FROM credit_reservations
                    WHERE expires_at <= NOW()
                    ORDER BY expires_at ASC
                    FOR UPDATE SKIP LOCKED
                    LIMIT $1
                    """,
                    max(1, int(limit)),
                )
                for r in rows:
                    rid = r["request_id"]
                    aid = r["account_id"]
                    amt = max(0, int(r["amount"]))
                    nid = r["node_id"] or ""
                    await conn.execute("DELETE FROM credit_reservations WHERE request_id = $1", rid)
                    await conn.execute(
                        """
                        UPDATE accounts
                        SET reserved_credits = GREATEST(0, reserved_credits - $2),
                            updated_at = NOW()
                        WHERE account_id = $1
                        """,
                        aid,
                        amt,
                    )
                    await conn.execute(
                        """
                        INSERT INTO usage_ledger (
                            request_id, node_id, worker_id, account_id, profile_id,
                            credits_reserved, credits_charged, status, http_status,
                            error_code, error_message
                        ) VALUES ($1, $2, '', $3, '', $4, 0, 'expired', 504, 'reservation_expired', 'Orphaned credit reservation reaped after TTL expiry.')
                        ON CONFLICT (request_id) DO NOTHING
                        """,
                        rid,
                        nid,
                        aid,
                        amt,
                    )
                    reaped.append({"request_id": rid, "account_id": aid, "amount": amt, "node_id": nid})
        return reaped

    async def log_rejected_request(
        self,
        *,
        request_id: str,
        node_id: str,
        account_id: str,
        device_id_hash: str | None,
        key_id: str | None,
        profile_id: str,
        requested_model: str,
        status: str,
        http_status: int,
        error_code: str = "",
        error_message: str = "",
    ) -> None:
        assert self.pool is not None
        async with self.pool.acquire() as conn:
            await conn.execute(
                """
                INSERT INTO usage_ledger (
                    request_id, node_id, worker_id, account_id, device_id_hash, key_id,
                    profile_id, requested_model, status, http_status, error_code, error_message
                ) VALUES ($1,$2,'',$3,$4,$5,$6,$7,$8,$9,$10,$11)
                ON CONFLICT (request_id) DO NOTHING
                """,
                request_id,
                node_id,
                account_id,
                device_id_hash,
                key_id,
                profile_id,
                requested_model[:64],
                status[:32],
                int(http_status),
                str(error_code or "")[:64],
                str(error_message or "")[:240],
            )

    # ---------- Tickets & Self-Service (/v1/me, redeem, delete) ----------

    async def list_account_tickets(self, account_id: str) -> list[dict[str, Any]]:
        assert self.pool is not None
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                """
                SELECT ticket_id, source, credit_amount, status, expires_at, used_at, created_at
                FROM tickets
                WHERE account_id = $1
                ORDER BY created_at DESC
                LIMIT 50
                """,
                account_id,
            )
        return [
            {
                "ticket_id": r["ticket_id"],
                "source": r["source"],
                "credit_amount": int(r["credit_amount"]),
                "status": r["status"],
                "expires_at": _dt_iso(r["expires_at"]),
                "used_at": _dt_iso(r["used_at"]),
                "created_at": _dt_iso(r["created_at"]),
            }
            for r in rows
        ]

    async def grant_ticket(self, account_id: str, source: str = "admin", credit_amount: int = 0) -> dict[str, Any]:
        assert self.pool is not None
        tid = generate_id("tkt", 10)
        async with self.pool.acquire() as conn:
            await conn.execute(
                """
                INSERT INTO tickets (ticket_id, account_id, source, credit_amount, status)
                VALUES ($1,$2,$3,$4,'available')
                """,
                tid,
                account_id,
                source,
                max(0, int(credit_amount)),
            )
            r = await conn.fetchrow("SELECT * FROM tickets WHERE ticket_id = $1", tid)
        return {
            "ticket_id": r["ticket_id"],
            "account_id": r["account_id"],
            "source": r["source"],
            "credit_amount": int(r["credit_amount"]),
            "status": r["status"],
            "created_at": _dt_iso(r["created_at"]),
        }

    async def redeem_ticket(self, account_id: str, ticket_id: str) -> dict[str, Any] | None:
        assert self.pool is not None
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                tkt = await conn.fetchrow(
                    """
                    UPDATE tickets
                    SET status = 'used', used_at = NOW()
                    WHERE ticket_id = $1
                      AND account_id = $2
                      AND status = 'available'
                      AND used_at IS NULL
                      AND (expires_at IS NULL OR expires_at > NOW())
                    RETURNING ticket_id, credit_amount, used_at
                    """,
                    ticket_id,
                    account_id,
                )
                if tkt is None:
                    return None
                amt = int(tkt["credit_amount"])
                if amt > 0:
                    acct = await conn.fetchrow(
                        """
                        UPDATE accounts
                        SET quota_credits = quota_credits + $2, updated_at = NOW()
                        WHERE account_id = $1
                        RETURNING quota_credits, used_credits, reserved_credits
                        """,
                        account_id,
                        amt,
                    )
                else:
                    acct = await conn.fetchrow(
                        """
                        UPDATE accounts
                        SET used_credits = 0, updated_at = NOW()
                        WHERE account_id = $1
                        RETURNING quota_credits, used_credits, reserved_credits
                        """,
                        account_id,
                    )
                return {
                    "ticket_id": tkt["ticket_id"],
                    "mode": "add_credits" if amt > 0 else "reset_used",
                    "credit_amount": amt,
                    "quota_credits": int(acct["quota_credits"]),
                    "used_credits": int(acct["used_credits"]),
                    "remaining_credits": max(0, int(acct["quota_credits"]) - int(acct["used_credits"]) - int(acct["reserved_credits"])),
                    "used_at": _dt_iso(tkt["used_at"]),
                }

    async def delete_account_permanently(self, account_id: str) -> bool:
        assert self.pool is not None
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                # Preserve permanent claimed_grants hashes before clearing provider_sub_hash so re-signup cannot re-claim free quota
                acct = await conn.fetchrow(
                    "SELECT auth_provider, provider_sub_hash, quota_credits FROM accounts WHERE account_id = $1 FOR UPDATE",
                    account_id,
                )
                if acct is not None:
                    dev_rows = await conn.fetch(
                        "SELECT device_id_hash, free_grant_claimed FROM devices WHERE account_id = $1",
                        account_id,
                    )
                    had_grant = bool(acct["quota_credits"] > 0 or any(d["free_grant_claimed"] for d in dev_rows))
                    if had_grant:
                        if acct["provider_sub_hash"]:
                            await conn.execute(
                                "INSERT INTO claimed_grants (grant_key_hash) VALUES ($1) ON CONFLICT DO NOTHING",
                                f"{acct['auth_provider']}:{acct['provider_sub_hash']}",
                            )
                        for d in dev_rows:
                            await conn.execute(
                                "INSERT INTO claimed_grants (grant_key_hash) VALUES ($1) ON CONFLICT DO NOTHING",
                                f"device:{d['device_id_hash']}",
                            )
                await conn.execute(
                    "UPDATE api_keys SET status = 'revoked', revoked_at = NOW() WHERE account_id = $1",
                    account_id,
                )
                res = await conn.execute(
                    """
                    UPDATE accounts
                    SET status = 'deleted', provider_sub_hash = NULL, quota_credits = 0, updated_at = NOW()
                    WHERE account_id = $1 AND status <> 'deleted'
                    """,
                    account_id,
                )
        return res.endswith("1")

    # ---------- Admin Analytics & Identity Management ----------

    async def get_overview_stats(self, hours: int = 24) -> dict[str, Any]:
        assert self.pool is not None
        hours = max(1, min(720, int(hours)))
        bucket = "hour" if hours <= 72 else "day"
        # Exclude unobserved TTFT (0) and legacy buffered single-chunk rows (e.g. buffered tool_calls
        # where a multi-token completion arrived in a single chunk right before stream end, yielding
        # physically impossible >2,500 tok/s single-stream decode spikes or inflated TTFT).
        valid_ttft = (
            "ttft_ms > 0 AND NOT ("
            "completion_tokens >= 16 AND "
            "(latency_ms <= ttft_ms OR (latency_ms - ttft_ms) * 2.5 < completion_tokens)"
            ")"
        )
        valid_decode = (
            "ttft_ms > 0 AND completion_tokens > 0 "
            "AND (latency_ms - ttft_ms) >= 20 "
            "AND (latency_ms - ttft_ms) * 2.5 >= completion_tokens"
        )
        async with self.pool.acquire() as conn:
            summary = await conn.fetchrow(
                f"""
                SELECT
                    COUNT(*)::bigint AS total_requests,
                    COUNT(*) FILTER (WHERE status = 'ok')::bigint AS ok_requests,
                    COUNT(*) FILTER (WHERE status = 'cancelled')::bigint AS cancelled_requests,
                    COUNT(*) FILTER (WHERE status = 'quota_exceeded')::bigint AS quota_rejected,
                    COUNT(*) FILTER (WHERE status = 'rate_limited')::bigint AS rate_limited,
                    COUNT(*) FILTER (WHERE status NOT IN ('ok','cancelled','quota_exceeded','rate_limited'))::bigint AS error_requests,
                    COALESCE(SUM(prompt_tokens), 0)::bigint AS prompt_tokens,
                    COALESCE(SUM(cached_tokens), 0)::bigint AS cached_tokens,
                    COALESCE(SUM(completion_tokens), 0)::bigint AS completion_tokens,
                    COALESCE(SUM(credits_charged), 0)::bigint AS credits_charged,
                    COALESCE(AVG(prompt_tokens) FILTER (WHERE status = 'ok'), 0)::float AS avg_prompt_tokens,
                    COALESCE(PERCENTILE_CONT(0.50) WITHIN GROUP (ORDER BY prompt_tokens) FILTER (WHERE status = 'ok'), 0)::float AS p50_prompt_tokens,
                    COALESCE(PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY prompt_tokens) FILTER (WHERE status = 'ok'), 0)::float AS p95_prompt_tokens,
                    COALESCE(AVG(GREATEST(prompt_tokens - cached_tokens, 0)) FILTER (WHERE status = 'ok'), 0)::float AS avg_uncached_input_tokens,
                    COALESCE(AVG(completion_tokens) FILTER (WHERE status = 'ok'), 0)::float AS avg_completion_tokens,
                    COALESCE(PERCENTILE_CONT(0.50) WITHIN GROUP (ORDER BY completion_tokens) FILTER (WHERE status = 'ok'), 0)::float AS p50_completion_tokens,
                    COALESCE(PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY completion_tokens) FILTER (WHERE status = 'ok'), 0)::float AS p95_completion_tokens,
                    COALESCE(MAX(completion_tokens) FILTER (WHERE status = 'ok'), 0)::bigint AS max_completion_tokens,
                    COALESCE(AVG(ttft_ms) FILTER (WHERE status = 'ok' AND {valid_ttft}), 0)::float AS avg_ttft_ms,
                    COALESCE(PERCENTILE_CONT(0.50) WITHIN GROUP (ORDER BY ttft_ms) FILTER (WHERE status = 'ok' AND {valid_ttft}), 0)::float AS p50_ttft_ms,
                    COALESCE(PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY ttft_ms) FILTER (WHERE status = 'ok' AND {valid_ttft}), 0)::float AS p95_ttft_ms,
                    COALESCE(AVG(latency_ms) FILTER (WHERE status = 'ok' AND latency_ms > 0), 0)::float AS avg_latency_ms,
                    COALESCE(PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY latency_ms) FILTER (WHERE status = 'ok' AND latency_ms > 0), 0)::float AS p95_latency_ms,
                    COALESCE(SUM(completion_tokens) FILTER (WHERE status = 'ok' AND {valid_decode}), 0)::bigint AS dec_tokens_sum,
                    COALESCE(SUM(latency_ms - ttft_ms) FILTER (WHERE status = 'ok' AND {valid_decode}), 0)::bigint AS dec_ms_sum,
                    COALESCE(SUM(completion_tokens) FILTER (WHERE status = 'ok' AND completion_tokens > 0 AND latency_ms > 0), 0)::bigint AS e2e_tokens_sum,
                    COALESCE(SUM(latency_ms) FILTER (WHERE status = 'ok' AND completion_tokens > 0 AND latency_ms > 0), 0)::bigint AS e2e_ms_sum,
                    COALESCE(SUM(GREATEST(prompt_tokens - cached_tokens, 0)) FILTER (WHERE status = 'ok' AND {valid_ttft} AND prompt_tokens > cached_tokens), 0)::bigint AS pf_tokens_sum,
                    COALESCE(SUM(ttft_ms) FILTER (WHERE status = 'ok' AND {valid_ttft} AND prompt_tokens > cached_tokens), 0)::bigint AS pf_ms_sum,
                    COALESCE(PERCENTILE_CONT(0.50) WITHIN GROUP (ORDER BY completion_tokens::float / ((latency_ms - ttft_ms)::float / 1000.0)) FILTER (WHERE status = 'ok' AND completion_tokens >= 16 AND {valid_decode}), 0)::float AS p50_decode_tps,
                    COALESCE(PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY completion_tokens::float / ((latency_ms - ttft_ms)::float / 1000.0)) FILTER (WHERE status = 'ok' AND completion_tokens >= 16 AND {valid_decode}), 0)::float AS p95_decode_tps
                FROM usage_ledger
                WHERE created_at >= NOW() - make_interval(hours => $1)
                """,
                hours,
            )
            counts = await conn.fetchrow(
                """
                SELECT
                    (SELECT COUNT(*) FROM accounts WHERE status <> 'deleted')::bigint AS total_accounts,
                    (SELECT COUNT(*) FROM accounts WHERE status = 'active' AND quota_credits > 0)::bigint AS active_accounts,
                    (SELECT COUNT(*) FROM devices WHERE status = 'active')::bigint AS active_devices,
                    (SELECT COUNT(*) FROM api_keys WHERE status = 'active')::bigint AS active_keys,
                    (SELECT COALESCE(SUM(reserved_credits), 0) FROM accounts)::bigint AS total_reserved_credits
                """
            )
            series_rows = await conn.fetch(
                f"""
                SELECT
                    date_trunc($1, created_at) AS ts,
                    COUNT(*)::bigint AS requests,
                    COUNT(*) FILTER (WHERE status = 'ok')::bigint AS ok_requests,
                    COUNT(*) FILTER (WHERE status <> 'ok')::bigint AS non_ok_requests,
                    COALESCE(SUM(prompt_tokens - cached_tokens), 0)::bigint AS uncached_input,
                    COALESCE(SUM(cached_tokens), 0)::bigint AS cached_input,
                    COALESCE(SUM(completion_tokens), 0)::bigint AS output_tokens,
                    COALESCE(SUM(credits_charged), 0)::bigint AS credits,
                    COALESCE(AVG(ttft_ms) FILTER (WHERE status = 'ok' AND {valid_ttft}), 0)::float AS avg_ttft_ms,
                    COALESCE(SUM(completion_tokens) FILTER (WHERE status = 'ok' AND {valid_decode}), 0)::bigint AS dec_tokens_sum,
                    COALESCE(SUM(latency_ms - ttft_ms) FILTER (WHERE status = 'ok' AND {valid_decode}), 0)::bigint AS dec_ms_sum,
                    COALESCE(MAX(concurrency_at_start), 0)::int AS max_recorded_conc
                FROM usage_ledger
                WHERE created_at >= NOW() - make_interval(hours => $2)
                GROUP BY 1
                ORDER BY 1 ASC
                """,
                bucket,
                hours,
            )
            by_profile_rows = await conn.fetch(
                f"""
                SELECT
                    profile_id,
                    COUNT(*)::bigint AS requests,
                    COUNT(*) FILTER (WHERE status = 'ok')::bigint AS ok_requests,
                    COALESCE(SUM(prompt_tokens), 0)::bigint AS prompt_tokens,
                    COALESCE(SUM(cached_tokens), 0)::bigint AS cached_tokens,
                    COALESCE(SUM(completion_tokens), 0)::bigint AS completion_tokens,
                    COALESCE(SUM(credits_charged), 0)::bigint AS credits,
                    COALESCE(AVG(prompt_tokens) FILTER (WHERE status = 'ok'), 0)::float AS avg_prompt_tokens,
                    COALESCE(AVG(completion_tokens) FILTER (WHERE status = 'ok'), 0)::float AS avg_completion_tokens,
                    COALESCE(AVG(ttft_ms) FILTER (WHERE status = 'ok' AND {valid_ttft}), 0)::float AS avg_ttft_ms,
                    COALESCE(PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY ttft_ms) FILTER (WHERE status = 'ok' AND {valid_ttft}), 0)::float AS p95_ttft_ms,
                    COALESCE(AVG(latency_ms) FILTER (WHERE status = 'ok' AND latency_ms > 0), 0)::float AS avg_latency_ms,
                    COALESCE(SUM(completion_tokens) FILTER (WHERE status = 'ok' AND {valid_decode}), 0)::bigint AS dec_tokens_sum,
                    COALESCE(SUM(latency_ms - ttft_ms) FILTER (WHERE status = 'ok' AND {valid_decode}), 0)::bigint AS dec_ms_sum
                FROM usage_ledger
                WHERE created_at >= NOW() - make_interval(hours => $1)
                GROUP BY profile_id
                ORDER BY credits DESC
                """,
                hours,
            )
            by_concurrency_rows = await conn.fetch(
                f"""
                WITH win AS (
                    SELECT
                        id,
                        created_at,
                        created_at - (GREATEST(latency_ms, 1) * INTERVAL '1 millisecond') AS started_at,
                        prompt_tokens,
                        completion_tokens,
                        ttft_ms,
                        latency_ms,
                        concurrency_at_start,
                        active_ctx_at_start
                    FROM usage_ledger
                    WHERE created_at >= NOW() - make_interval(hours => $1)
                      AND status = 'ok'
                ),
                eff AS (
                    SELECT
                        w.*,
                        CASE
                            WHEN w.concurrency_at_start > 0 THEN w.concurrency_at_start
                            ELSE GREATEST(
                                1,
                                (
                                    SELECT COUNT(*)::int
                                    FROM win w2
                                    WHERE w2.created_at >= w.started_at
                                      AND w2.started_at <= w.created_at
                                )
                            )
                        END AS eff_conc
                    FROM win w
                ),
                bucketed AS (
                    SELECT
                        CASE
                            WHEN eff_conc <= 1 THEN 1
                            WHEN eff_conc = 2 THEN 2
                            WHEN eff_conc <= 4 THEN 3
                            WHEN eff_conc <= 8 THEN 4
                            ELSE 5
                        END AS sort_key,
                        CASE
                            WHEN eff_conc <= 1 THEN 'c=1'
                            WHEN eff_conc = 2 THEN 'c=2'
                            WHEN eff_conc <= 4 THEN 'c=3-4'
                            WHEN eff_conc <= 8 THEN 'c=5-8'
                            ELSE 'c=9+'
                        END AS bucket,
                        eff_conc,
                        prompt_tokens,
                        completion_tokens,
                        ttft_ms,
                        latency_ms,
                        CASE WHEN active_ctx_at_start > 0 THEN active_ctx_at_start ELSE prompt_tokens END AS eff_ctx
                    FROM eff
                )
                SELECT
                    sort_key,
                    bucket,
                    COUNT(*)::bigint AS requests,
                    MAX(eff_conc)::int AS max_conc,
                    COALESCE(AVG(eff_ctx), 0)::float AS avg_active_ctx,
                    COALESCE(AVG(ttft_ms) FILTER (WHERE {valid_ttft}), 0)::float AS avg_ttft_ms,
                    COALESCE(PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY ttft_ms) FILTER (WHERE {valid_ttft}), 0)::float AS p95_ttft_ms,
                    COALESCE(AVG(latency_ms) FILTER (WHERE latency_ms > 0), 0)::float AS avg_latency_ms,
                    COALESCE(PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY latency_ms) FILTER (WHERE latency_ms > 0), 0)::float AS p95_latency_ms,
                    COALESCE(SUM(completion_tokens) FILTER (WHERE {valid_decode}), 0)::bigint AS dec_tokens_sum,
                    COALESCE(SUM(latency_ms - ttft_ms) FILTER (WHERE {valid_decode}), 0)::bigint AS dec_ms_sum
                FROM bucketed
                GROUP BY sort_key, bucket
                ORDER BY sort_key ASC
                """,
                hours,
            )
            by_context_rows = await conn.fetch(
                f"""
                WITH b AS (
                    SELECT
                        CASE
                            WHEN prompt_tokens < 4096 THEN 1
                            WHEN prompt_tokens < 16384 THEN 2
                            WHEN prompt_tokens < 32768 THEN 3
                            WHEN prompt_tokens < 65536 THEN 4
                            ELSE 5
                        END AS sort_key,
                        CASE
                            WHEN prompt_tokens < 4096 THEN '<4K'
                            WHEN prompt_tokens < 16384 THEN '4K-16K'
                            WHEN prompt_tokens < 32768 THEN '16K-32K'
                            WHEN prompt_tokens < 65536 THEN '32K-64K'
                            ELSE '64K+'
                        END AS bucket,
                        prompt_tokens,
                        cached_tokens,
                        completion_tokens,
                        ttft_ms,
                        latency_ms
                    FROM usage_ledger
                    WHERE created_at >= NOW() - make_interval(hours => $1)
                      AND status = 'ok'
                )
                SELECT
                    sort_key,
                    bucket,
                    COUNT(*)::bigint AS requests,
                    COALESCE(SUM(prompt_tokens), 0)::bigint AS prompt_tokens,
                    COALESCE(SUM(cached_tokens), 0)::bigint AS cached_tokens,
                    COALESCE(AVG(completion_tokens), 0)::float AS avg_completion_tokens,
                    COALESCE(AVG(ttft_ms) FILTER (WHERE {valid_ttft}), 0)::float AS avg_ttft_ms,
                    COALESCE(PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY ttft_ms) FILTER (WHERE {valid_ttft}), 0)::float AS p95_ttft_ms,
                    COALESCE(AVG(latency_ms) FILTER (WHERE latency_ms > 0), 0)::float AS avg_latency_ms,
                    COALESCE(SUM(completion_tokens) FILTER (WHERE {valid_decode}), 0)::bigint AS dec_tokens_sum,
                    COALESCE(SUM(latency_ms - ttft_ms) FILTER (WHERE {valid_decode}), 0)::bigint AS dec_ms_sum
                FROM b
                GROUP BY sort_key, bucket
                ORDER BY sort_key ASC
                """,
                hours,
            )
            by_thinking_rows = await conn.fetch(
                f"""
                SELECT
                    CASE
                        WHEN thinking_applied IN ('off', 'none') THEN 'none'
                        WHEN NULLIF(thinking_applied, '') IS NULL THEN 'default'
                        ELSE thinking_applied
                    END AS mode,
                    COUNT(*)::bigint AS requests,
                    COALESCE(AVG(prompt_tokens), 0)::float AS avg_prompt_tokens,
                    COALESCE(AVG(completion_tokens), 0)::float AS avg_completion_tokens,
                    COALESCE(AVG(ttft_ms) FILTER (WHERE {valid_ttft}), 0)::float AS avg_ttft_ms,
                    COALESCE(AVG(latency_ms) FILTER (WHERE latency_ms > 0), 0)::float AS avg_latency_ms,
                    COALESCE(SUM(credits_charged), 0)::bigint AS credits,
                    COALESCE(SUM(completion_tokens) FILTER (WHERE {valid_decode}), 0)::bigint AS dec_tokens_sum,
                    COALESCE(SUM(latency_ms - ttft_ms) FILTER (WHERE {valid_decode}), 0)::bigint AS dec_ms_sum
                FROM usage_ledger
                WHERE created_at >= NOW() - make_interval(hours => $1)
                  AND status = 'ok'
                GROUP BY 1
                ORDER BY requests DESC
                """,
                hours,
            )
            error_rows = await conn.fetch(
                """
                SELECT
                    status,
                    http_status,
                    COALESCE(NULLIF(error_code, ''), status) AS error_code,
                    COUNT(*)::bigint AS count,
                    MAX(created_at) AS last_seen,
                    (ARRAY_AGG(error_message ORDER BY created_at DESC) FILTER (WHERE error_message <> ''))[1] AS sample_message
                FROM usage_ledger
                WHERE created_at >= NOW() - make_interval(hours => $1)
                  AND status <> 'ok'
                GROUP BY status, http_status, COALESCE(NULLIF(error_code, ''), status)
                ORDER BY count DESC, last_seen DESC
                LIMIT 10
                """,
                hours,
            )

        tot_req = int(summary["total_requests"])
        ok_req = int(summary["ok_requests"])
        p_tok = int(summary["prompt_tokens"])
        c_tok = int(summary["cached_tokens"])
        tot_credits = int(summary["credits_charged"])
        cache_hit_pct = round((c_tok / p_tok) * 100.0, 2) if p_tok > 0 else 0.0
        success_rate_pct = round((ok_req / tot_req) * 100.0, 2) if tot_req > 0 else 0.0
        dec_ms = int(summary["dec_ms_sum"])
        avg_decode_tps = round(int(summary["dec_tokens_sum"]) / (dec_ms / 1000.0), 1) if dec_ms > 0 else 0.0
        e2e_ms = int(summary["e2e_ms_sum"])
        avg_e2e_tps = round(int(summary["e2e_tokens_sum"]) / (e2e_ms / 1000.0), 1) if e2e_ms > 0 else 0.0
        pf_ms = int(summary["pf_ms_sum"])
        avg_prefill_tps = round(int(summary["pf_tokens_sum"]) / (pf_ms / 1000.0), 1) if pf_ms > 0 else 0.0
        peak_concurrency = max((int(r["max_conc"]) for r in by_concurrency_rows), default=0)
        return {
            "window_hours": hours,
            "summary": {
                "total_requests": tot_req,
                "ok_requests": ok_req,
                "success_rate_pct": success_rate_pct,
                "cancelled_requests": int(summary["cancelled_requests"]),
                "quota_rejected": int(summary["quota_rejected"]),
                "rate_limited": int(summary["rate_limited"]),
                "error_requests": int(summary["error_requests"]),
                "prompt_tokens": p_tok,
                "cached_tokens": c_tok,
                "uncached_input_tokens": max(0, p_tok - c_tok),
                "completion_tokens": int(summary["completion_tokens"]),
                "credits_charged": tot_credits,
                "cache_hit_pct": cache_hit_pct,
                "avg_prompt_tokens": round(float(summary["avg_prompt_tokens"]), 1),
                "p50_prompt_tokens": round(float(summary["p50_prompt_tokens"]), 1),
                "p95_prompt_tokens": round(float(summary["p95_prompt_tokens"]), 1),
                "avg_uncached_input_tokens": round(float(summary["avg_uncached_input_tokens"]), 1),
                "avg_completion_tokens": round(float(summary["avg_completion_tokens"]), 1),
                "p50_completion_tokens": round(float(summary["p50_completion_tokens"]), 1),
                "p95_completion_tokens": round(float(summary["p95_completion_tokens"]), 1),
                "max_completion_tokens": int(summary["max_completion_tokens"]),
                "avg_ttft_ms": round(float(summary["avg_ttft_ms"]), 1),
                "p50_ttft_ms": round(float(summary["p50_ttft_ms"]), 1),
                "p95_ttft_ms": round(float(summary["p95_ttft_ms"]), 1),
                "avg_latency_ms": round(float(summary["avg_latency_ms"]), 1),
                "p95_latency_ms": round(float(summary["p95_latency_ms"]), 1),
                "avg_decode_tps": avg_decode_tps,
                "p50_decode_tps": round(float(summary["p50_decode_tps"]), 1),
                "p95_decode_tps": round(float(summary["p95_decode_tps"]), 1),
                "avg_e2e_tps": avg_e2e_tps,
                "avg_prefill_tps": avg_prefill_tps,
                "peak_concurrency": peak_concurrency,
            },
            "inventory": {
                "total_accounts": int(counts["total_accounts"]),
                "active_accounts": int(counts["active_accounts"]),
                "active_devices": int(counts["active_devices"]),
                "active_keys": int(counts["active_keys"]),
                "total_reserved_credits": int(counts["total_reserved_credits"]),
            },
            "timeseries": [
                {
                    "ts": _dt_iso(r["ts"]),
                    "requests": int(r["requests"]),
                    "ok_requests": int(r["ok_requests"]),
                    "non_ok_requests": int(r["non_ok_requests"]),
                    "uncached_input": int(r["uncached_input"]),
                    "cached_input": int(r["cached_input"]),
                    "output_tokens": int(r["output_tokens"]),
                    "credits": int(r["credits"]),
                    "avg_ttft_ms": round(float(r["avg_ttft_ms"]), 1),
                    "avg_decode_tps": round(int(r["dec_tokens_sum"]) / (int(r["dec_ms_sum"]) / 1000.0), 1) if int(r["dec_ms_sum"]) > 0 else 0.0,
                    "peak_concurrency": int(r["max_recorded_conc"]),
                }
                for r in series_rows
            ],
            "by_concurrency": [
                {
                    "bucket": r["bucket"],
                    "requests": int(r["requests"]),
                    "share_pct": round((int(r["requests"]) / ok_req) * 100.0, 1) if ok_req > 0 else 0.0,
                    "max_conc": int(r["max_conc"]),
                    "avg_active_ctx": round(float(r["avg_active_ctx"]), 0),
                    "avg_ttft_ms": round(float(r["avg_ttft_ms"]), 1),
                    "p95_ttft_ms": round(float(r["p95_ttft_ms"]), 1),
                    "avg_latency_ms": round(float(r["avg_latency_ms"]), 1),
                    "p95_latency_ms": round(float(r["p95_latency_ms"]), 1),
                    "avg_decode_tps": round(int(r["dec_tokens_sum"]) / (int(r["dec_ms_sum"]) / 1000.0), 1) if int(r["dec_ms_sum"]) > 0 else 0.0,
                }
                for r in by_concurrency_rows
            ],
            "by_context": [
                {
                    "bucket": r["bucket"],
                    "requests": int(r["requests"]),
                    "share_pct": round((int(r["requests"]) / ok_req) * 100.0, 1) if ok_req > 0 else 0.0,
                    "cache_hit_pct": round((int(r["cached_tokens"]) / int(r["prompt_tokens"])) * 100.0, 1) if int(r["prompt_tokens"]) > 0 else 0.0,
                    "avg_completion_tokens": round(float(r["avg_completion_tokens"]), 1),
                    "avg_ttft_ms": round(float(r["avg_ttft_ms"]), 1),
                    "p95_ttft_ms": round(float(r["p95_ttft_ms"]), 1),
                    "avg_latency_ms": round(float(r["avg_latency_ms"]), 1),
                    "avg_decode_tps": round(int(r["dec_tokens_sum"]) / (int(r["dec_ms_sum"]) / 1000.0), 1) if int(r["dec_ms_sum"]) > 0 else 0.0,
                }
                for r in by_context_rows
            ],
            "by_thinking": [
                {
                    "mode": r["mode"],
                    "requests": int(r["requests"]),
                    "share_pct": round((int(r["requests"]) / ok_req) * 100.0, 1) if ok_req > 0 else 0.0,
                    "avg_prompt_tokens": round(float(r["avg_prompt_tokens"]), 1),
                    "avg_completion_tokens": round(float(r["avg_completion_tokens"]), 1),
                    "avg_ttft_ms": round(float(r["avg_ttft_ms"]), 1),
                    "avg_latency_ms": round(float(r["avg_latency_ms"]), 1),
                    "credits": int(r["credits"]),
                    "credit_share_pct": round((int(r["credits"]) / tot_credits) * 100.0, 1) if tot_credits > 0 else 0.0,
                    "avg_decode_tps": round(int(r["dec_tokens_sum"]) / (int(r["dec_ms_sum"]) / 1000.0), 1) if int(r["dec_ms_sum"]) > 0 else 0.0,
                }
                for r in by_thinking_rows
            ],
            "error_breakdown": [
                {
                    "status": r["status"],
                    "http_status": int(r["http_status"]),
                    "error_code": r["error_code"],
                    "count": int(r["count"]),
                    "share_pct": round((int(r["count"]) / tot_req) * 100.0, 1) if tot_req > 0 else 0.0,
                    "last_seen": _dt_iso(r["last_seen"]),
                    "sample_message": r["sample_message"] or "",
                }
                for r in error_rows
            ],
            "by_profile": [
                {
                    "profile_id": r["profile_id"],
                    "requests": int(r["requests"]),
                    "ok_requests": int(r["ok_requests"]),
                    "prompt_tokens": int(r["prompt_tokens"]),
                    "cached_tokens": int(r["cached_tokens"]),
                    "cache_hit_pct": round((int(r["cached_tokens"]) / int(r["prompt_tokens"])) * 100.0, 1) if int(r["prompt_tokens"]) > 0 else 0.0,
                    "completion_tokens": int(r["completion_tokens"]),
                    "credits": int(r["credits"]),
                    "avg_prompt_tokens": round(float(r["avg_prompt_tokens"]), 1),
                    "avg_completion_tokens": round(float(r["avg_completion_tokens"]), 1),
                    "avg_ttft_ms": round(float(r["avg_ttft_ms"]), 1),
                    "p95_ttft_ms": round(float(r["p95_ttft_ms"]), 1),
                    "avg_latency_ms": round(float(r["avg_latency_ms"]), 1),
                    "avg_decode_tps": round(int(r["dec_tokens_sum"]) / (int(r["dec_ms_sum"]) / 1000.0), 1) if int(r["dec_ms_sum"]) > 0 else 0.0,
                }
                for r in by_profile_rows
            ],
        }

    async def search_identities(self, q: str = "", status: str = "", limit: int = 50, offset: int = 0) -> dict[str, Any]:
        assert self.pool is not None
        q = q.strip()
        limit = max(1, min(200, int(limit)))
        offset = max(0, int(offset))

        where = ["a.status <> 'deleted'"]
        params: list[Any] = []
        idx = 1

        if status:
            where.append(f"a.status = ${idx}")
            params.append(status)
            idx += 1

        if q:
            pepper = self.settings.identity_pepper
            dev_hash_exact = hash_identity(pepper, "device", q)
            sub_hash_exact = hash_identity(pepper, "google", q)
            like_pat = f"%{q}%"
            where.append(
                f"""(
                    a.account_id ILIKE ${idx}
                    OR COALESCE(a.provider_sub_hash, '') ILIKE ${idx}
                    OR COALESCE(a.provider_sub_hash, '') = ${idx + 1}
                    OR a.note ILIKE ${idx}
                    OR EXISTS (
                        SELECT 1 FROM devices d
                        WHERE d.account_id = a.account_id
                          AND (d.device_id_hash = ${idx + 2} OR d.device_id_hash ILIKE ${idx} OR d.device_hint ILIKE ${idx})
                    )
                    OR EXISTS (
                        SELECT 1 FROM api_keys k
                        WHERE k.account_id = a.account_id
                          AND (k.key_id ILIKE ${idx} OR k.key_prefix ILIKE ${idx})
                    )
                )"""
            )
            params.extend([like_pat, sub_hash_exact, dev_hash_exact])
            idx += 3

        where_sql = " AND ".join(where)
        async with self.pool.acquire() as conn:
            total = await conn.fetchval(f"SELECT COUNT(*) FROM accounts a WHERE {where_sql}", *params)
            rows = await conn.fetch(
                f"""
                SELECT
                    a.*,
                    (SELECT COUNT(*) FROM devices d WHERE d.account_id = a.account_id) AS device_count,
                    (SELECT COUNT(*) FROM api_keys k WHERE k.account_id = a.account_id AND k.status = 'active') AS active_key_count,
                    (SELECT COALESCE(STRING_AGG(DISTINCT d.platform, ','), '') FROM devices d WHERE d.account_id = a.account_id) AS platforms,
                    (SELECT MAX(k.last_used_at) FROM api_keys k WHERE k.account_id = a.account_id) AS last_used_at,
                    (SELECT COUNT(*) FROM usage_ledger u WHERE u.account_id = a.account_id AND u.created_at >= NOW() - INTERVAL '24 hours') AS reqs_24h
                FROM accounts a
                WHERE {where_sql}
                ORDER BY COALESCE((SELECT MAX(k.last_used_at) FROM api_keys k WHERE k.account_id = a.account_id), a.created_at) DESC
                LIMIT ${idx} OFFSET ${idx + 1}
                """,
                *params,
                limit,
                offset,
            )

        items = []
        for r in rows:
            quota = int(r["quota_credits"])
            used = int(r["used_credits"])
            resv = int(r["reserved_credits"])
            items.append(
                {
                    "account_id": r["account_id"],
                    "auth_provider": r["auth_provider"],
                    "provider_sub_hint": (r["provider_sub_hash"][:12] if r["provider_sub_hash"] else None),
                    "plan_tier": r["plan_tier"],
                    "quota_credits": quota,
                    "used_credits": used,
                    "reserved_credits": resv,
                    "remaining_credits": max(0, quota - used - resv),
                    "override_json": _decode_jsonb(r["override_json"], {}),
                    "status": r["status"],
                    "note": r["note"],
                    "device_count": int(r["device_count"]),
                    "active_key_count": int(r["active_key_count"]),
                    "platforms": r["platforms"] or "",
                    "reqs_24h": int(r["reqs_24h"]),
                    "last_used_at": _dt_iso(r["last_used_at"]),
                    "created_at": _dt_iso(r["created_at"]),
                }
            )
        return {"total": int(total), "items": items}

    async def get_identity_detail(self, account_id: str) -> dict[str, Any] | None:
        assert self.pool is not None
        async with self.pool.acquire() as conn:
            acct = await conn.fetchrow("SELECT * FROM accounts WHERE account_id = $1", account_id)
            if acct is None:
                return None
            devices = await conn.fetch(
                "SELECT * FROM devices WHERE account_id = $1 ORDER BY last_seen_at DESC",
                account_id,
            )
            keys = await conn.fetch(
                "SELECT key_id, key_prefix, device_id_hash, label, status, last_used_at, created_at, revoked_at FROM api_keys WHERE account_id = $1 ORDER BY created_at DESC",
                account_id,
            )
            tickets = await conn.fetch(
                "SELECT * FROM tickets WHERE account_id = $1 ORDER BY created_at DESC LIMIT 30",
                account_id,
            )
            ledger = await conn.fetch(
                "SELECT * FROM usage_ledger WHERE account_id = $1 ORDER BY created_at DESC LIMIT 50",
                account_id,
            )
        quota = int(acct["quota_credits"])
        used = int(acct["used_credits"])
        resv = int(acct["reserved_credits"])
        return {
            "account": {
                "account_id": acct["account_id"],
                "auth_provider": acct["auth_provider"],
                "provider_sub_hint": (acct["provider_sub_hash"][:16] if acct["provider_sub_hash"] else None),
                "plan_tier": acct["plan_tier"],
                "quota_credits": quota,
                "used_credits": used,
                "reserved_credits": resv,
                "remaining_credits": max(0, quota - used - resv),
                "override_json": _decode_jsonb(acct["override_json"], {}),
                "status": acct["status"],
                "note": acct["note"],
                "created_at": _dt_iso(acct["created_at"]),
                "reset_at": _dt_iso(acct["reset_at"]),
            },
            "devices": [
                {
                    "device_id_hash": d["device_id_hash"],
                    "device_hint": d["device_hint"],
                    "platform": d["platform"],
                    "app_version": d["app_version"],
                    "free_grant_claimed": d["free_grant_claimed"],
                    "status": d["status"],
                    "first_seen_at": _dt_iso(d["first_seen_at"]),
                    "last_seen_at": _dt_iso(d["last_seen_at"]),
                }
                for d in devices
            ],
            "keys": [
                {
                    "key_id": k["key_id"],
                    "key_prefix": k["key_prefix"],
                    "device_hint": (k["device_id_hash"][:12] if k["device_id_hash"] else None),
                    "label": k["label"],
                    "status": k["status"],
                    "last_used_at": _dt_iso(k["last_used_at"]),
                    "created_at": _dt_iso(k["created_at"]),
                    "revoked_at": _dt_iso(k["revoked_at"]),
                }
                for k in keys
            ],
            "tickets": [
                {
                    "ticket_id": t["ticket_id"],
                    "source": t["source"],
                    "credit_amount": int(t["credit_amount"]),
                    "status": t["status"],
                    "used_at": _dt_iso(t["used_at"]),
                    "created_at": _dt_iso(t["created_at"]),
                }
                for t in tickets
            ],
            "recent_usage": [
                {
                    "request_id": u["request_id"],
                    "worker_id": u["worker_id"],
                    "profile_id": u["profile_id"],
                    "prompt_tokens": int(u["prompt_tokens"]),
                    "cached_tokens": int(u["cached_tokens"]),
                    "completion_tokens": int(u["completion_tokens"]),
                    "credits_charged": int(u["credits_charged"]),
                    "thinking_requested": u["thinking_requested"],
                    "thinking_applied": u["thinking_applied"],
                    "status": u["status"],
                    "http_status": int(u["http_status"]),
                    "ttft_ms": int(u["ttft_ms"]),
                    "latency_ms": int(u["latency_ms"]),
                    "created_at": _dt_iso(u["created_at"]),
                }
                for u in ledger
            ],
        }

    async def update_account(self, account_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        assert self.pool is not None
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow("SELECT * FROM accounts WHERE account_id = $1", account_id)
            if row is None:
                return None
            quota = int(patch["quota_credits"]) if "quota_credits" in patch and patch["quota_credits"] is not None else int(row["quota_credits"])
            if "add_credits" in patch and patch["add_credits"] is not None:
                quota = max(0, quota + int(patch["add_credits"]))
            used = 0 if patch.get("reset_used") else (int(patch["used_credits"]) if "used_credits" in patch and patch["used_credits"] is not None else int(row["used_credits"]))
            status = str(patch.get("status", row["status"])).strip().lower()
            if status not in VALID_ACCOUNT_STATUSES:
                raise ValueError(f"status must be one of {sorted(VALID_ACCOUNT_STATUSES)}")
            plan_tier = str(patch.get("plan_tier", row["plan_tier"]))
            note = str(patch.get("note", row["note"]))[:120]
            override = _decode_jsonb(row["override_json"], {})
            if "override_json" in patch and isinstance(patch["override_json"], dict):
                override = patch["override_json"]
            await conn.execute(
                """
                UPDATE accounts
                SET quota_credits = $2,
                    used_credits = $3,
                    status = $4,
                    plan_tier = $5,
                    note = $6,
                    override_json = $7::jsonb,
                    updated_at = NOW()
                WHERE account_id = $1
                """,
                account_id,
                max(0, quota),
                max(0, used),
                status,
                plan_tier,
                note,
                json_dumps(override),
            )
        return await self.get_identity_detail(account_id)

    async def update_device_status(self, device_id_hash: str, status: str) -> bool:
        assert self.pool is not None
        async with self.pool.acquire() as conn:
            res = await conn.execute("UPDATE devices SET status = $2 WHERE device_id_hash = $1", device_id_hash, status)
        return res.endswith("1")

    async def update_key_status(self, key_id: str, status: str) -> bool:
        assert self.pool is not None
        async with self.pool.acquire() as conn:
            res = await conn.execute(
                """
                UPDATE api_keys
                SET status = $2,
                    revoked_at = CASE WHEN $2 = 'revoked' THEN NOW() ELSE revoked_at END
                WHERE key_id = $1
                """,
                key_id,
                status,
            )
        return res.endswith("1")

    async def create_manual_account_and_key(self, *, quota_credits: int, note: str, label: str) -> dict[str, Any]:
        assert self.pool is not None
        account_id = generate_id("acc", 12)
        raw_key, key_hash, key_prefix = generate_api_key()
        key_id = generate_id("key", 10)
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                await conn.execute(
                    """
                    INSERT INTO accounts (account_id, auth_provider, quota_credits, status, note)
                    VALUES ($1, 'manual', $2, 'active', $3)
                    """,
                    account_id,
                    max(0, int(quota_credits)),
                    note[:120],
                )
                await conn.execute(
                    """
                    INSERT INTO api_keys (key_id, key_hash, key_prefix, account_id, label, status)
                    VALUES ($1, $2, $3, $4, $5, 'active')
                    """,
                    key_id,
                    key_hash,
                    key_prefix,
                    account_id,
                    label[:64],
                )
        return {
            "account_id": account_id,
            "key_id": key_id,
            "key_prefix": key_prefix,
            "api_key": raw_key,
            "quota_credits": max(0, int(quota_credits)),
        }

    async def list_ledger(
        self,
        *,
        status: str = "",
        profile_id: str = "",
        account_id: str = "",
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        assert self.pool is not None
        limit = max(1, min(300, int(limit)))
        offset = max(0, int(offset))
        where = ["1=1"]
        params: list[Any] = []
        idx = 1
        if status:
            where.append(f"status = ${idx}")
            params.append(status)
            idx += 1
        if profile_id:
            where.append(f"profile_id = ${idx}")
            params.append(profile_id)
            idx += 1
        if account_id:
            where.append(f"account_id = ${idx}")
            params.append(account_id)
            idx += 1
        wsql = " AND ".join(where)
        async with self.pool.acquire() as conn:
            total = await conn.fetchval(f"SELECT COUNT(*) FROM usage_ledger WHERE {wsql}", *params)
            rows = await conn.fetch(
                f"SELECT * FROM usage_ledger WHERE {wsql} ORDER BY created_at DESC LIMIT ${idx} OFFSET ${idx + 1}",
                *params,
                limit,
                offset,
            )
        return {
            "total": int(total),
            "items": [
                {
                    "id": int(r["id"]),
                    "request_id": r["request_id"],
                    "node_id": r["node_id"],
                    "worker_id": r["worker_id"],
                    "account_id": r["account_id"],
                    "device_hint": (r["device_id_hash"][:12] if r["device_id_hash"] else None),
                    "key_id": r["key_id"],
                    "profile_id": r["profile_id"],
                    "requested_model": r["requested_model"],
                    "prompt_tokens": int(r["prompt_tokens"]),
                    "cached_tokens": int(r["cached_tokens"]),
                    "completion_tokens": int(r["completion_tokens"]),
                    "credits_charged": int(r["credits_charged"]),
                    "thinking_requested": r["thinking_requested"],
                    "thinking_applied": r["thinking_applied"],
                    "max_tokens_applied": int(r["max_tokens_applied"]),
                    "status": r["status"],
                    "http_status": int(r["http_status"]),
                    "error_code": r["error_code"] or "",
                    "error_message": r["error_message"] or "",
                    "ttft_ms": int(r["ttft_ms"]),
                    "latency_ms": int(r["latency_ms"]),
                    "created_at": _dt_iso(r["created_at"]),
                }
                for r in rows
            ],
        }
