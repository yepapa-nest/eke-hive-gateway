from __future__ import annotations

import asyncio
import codecs
import hashlib
import json
import logging
import math
import time
from typing import Any

import anyio
import httpx
from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse

from app.audit_log import log_event
from app.config import Settings
from app.db import Database
from app.policy import EffectivePolicy, apply_request_policy, compute_credits
from app.redis_store import RedisStore
from app.security import extract_bearer_token, extract_client_ip, generate_id

_MAX_SSE_LINE_BUF = 1_048_576  # 1 MiB safety cap for unterminated SSE lines
_FAILOVER_HTTP_STATUSES = frozenset({502, 503, 504})
_FAILOVER_EXCEPTIONS = (
    httpx.ConnectError,
    httpx.ConnectTimeout,
    httpx.RemoteProtocolError,
    httpx.WriteError,
    httpx.PoolTimeout,
)
_STICKY_OVERLOAD_RATIO = 0.85
_STICKY_OVERLOAD_PENDING = 2
_CIRCUIT_BREAKER_TTL_S = 15
_MAX_FAILOVER_ATTEMPTS = 2

logger = logging.getLogger("eke_hive_gateway.proxy")


def _rendezvous_rank(sticky_key: str, worker_id: str, weight: int) -> float:
    """Weighted Rendezvous (HRW) score; lower is more preferred."""
    digest = hashlib.sha256(f"{sticky_key}:{worker_id}".encode("utf-8")).digest()
    u = (int.from_bytes(digest[:8], "big") + 1) / ((1 << 64) + 1)
    return -math.log(u) / max(1, int(weight or 100))


def extract_sticky_key(request: Request, raw_body: dict[str, Any], key_ctx: dict[str, Any]) -> str:
    """Derive a Zero-PII conversation stickiness hash so multi-turn chats stay on the same worker."""
    acct = str(key_ctx.get("account_id") or "")
    for hdr in ("x-session-id", "x-conversation-id", "x-hive-session"):
        val = (request.headers.get(hdr) or "").strip()
        if val:
            return hashlib.sha256(f"hdr:{acct}:{val[:256]}".encode("utf-8")).hexdigest()[:32]
    for field in ("session_id", "conversation_id", "user"):
        val = raw_body.get(field)
        if isinstance(val, str) and 1 <= len(val.strip()) <= 256:
            return hashlib.sha256(f"fld:{acct}:{val.strip()}".encode("utf-8")).hexdigest()[:32]
    meta = raw_body.get("metadata")
    if isinstance(meta, dict):
        sid = meta.get("session_id") or meta.get("conversation_id")
        if isinstance(sid, str) and 1 <= len(sid.strip()) <= 256:
            return hashlib.sha256(f"meta:{acct}:{sid.strip()}".encode("utf-8")).hexdigest()[:32]
    msgs = raw_body.get("messages")
    if isinstance(msgs, list) and msgs:
        parts: list[str] = [acct]
        seen_user = False
        for m in msgs[:4]:
            if not isinstance(m, dict):
                continue
            role = str(m.get("role") or "")
            if role not in ("system", "developer", "user"):
                continue
            if role == "user" and seen_user:
                break
            if role == "user":
                seen_user = True
            content = m.get("content")
            if isinstance(content, str):
                parts.append(f"{role}:{content[:512]}")
            elif isinstance(content, list):
                for item in content[:4]:
                    if isinstance(item, dict) and isinstance(item.get("text"), str):
                        parts.append(f"{role}:{item['text'][:256]}")
                        break
        if len(parts) > 1:
            return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()[:32]
    return hashlib.sha256(f"key:{key_ctx.get('key_id') or acct}".encode("utf-8")).hexdigest()[:32]


class GatewayState:
    """Shared app state with Redis-backed cached config & Pub/Sub invalidation."""

    def __init__(self, settings: Settings, db: Database, redis: RedisStore) -> None:
        self.settings = settings
        self.db = db
        self.redis = redis
        self.http_client = httpx.AsyncClient(
            timeout=httpx.Timeout(
                connect=settings.upstream_connect_timeout_s,
                read=settings.upstream_read_timeout_s,
                write=30.0,
                pool=10.0,
            ),
            limits=httpx.Limits(max_connections=256, max_keepalive_connections=64),
        )
        self._local_cache: dict[str, tuple[float, Any]] = {}

    async def close(self) -> None:
        await self.http_client.aclose()

    def clear_local_cache(self) -> None:
        self._local_cache.clear()

    async def get_runtime_settings(self) -> dict[str, Any]:
        now = time.monotonic()
        cached = self._local_cache.get("settings")
        if cached and (now - cached[0]) < 5.0:
            return cached[1]
        rval = await self.redis.get_json("runtime_settings")
        if rval is None:
            rval = await self.db.get_runtime_settings()
            await self.redis.set_json("runtime_settings", rval, ttl_s=30)
        self._local_cache["settings"] = (now, rval)
        return rval

    async def get_profiles(self) -> list[dict[str, Any]]:
        now = time.monotonic()
        cached = self._local_cache.get("profiles")
        if cached and (now - cached[0]) < 5.0:
            return cached[1]
        rval = await self.redis.get_json("profiles")
        if rval is None:
            rval = await self.db.list_profiles()
            await self.redis.set_json("profiles", rval, ttl_s=30)
        self._local_cache["profiles"] = (now, rval)
        return rval

    async def get_workers(self) -> list[dict[str, Any]]:
        now = time.monotonic()
        cached = self._local_cache.get("workers")
        if cached and (now - cached[0]) < 5.0:
            return cached[1]
        rval = await self.redis.get_json("workers")
        if rval is None:
            rval = await self.db.list_workers()
            await self.redis.set_json("workers", rval, ttl_s=30)
        self._local_cache["workers"] = (now, rval)
        return rval

    async def invalidate_all_caches(self, scope: str = "all") -> None:
        self.clear_local_cache()
        await self.redis.delete_cache("runtime_settings", "profiles", "workers")
        await self.redis.publish_invalidation(scope)

    async def select_worker_and_acquire(
        self,
        *,
        req_id: str,
        profile: dict[str, Any],
        key_id: str,
        est_ctx: int,
        runtime_settings: dict[str, Any],
        sticky_key: str = "",
        exclude_workers: set[str] | None = None,
    ) -> tuple[dict[str, Any] | None, str]:
        excluded = exclude_workers or set()
        enabled_workers = [w for w in await self.get_workers() if w.get("enabled")]
        workers = [w for w in enabled_workers if str(w["worker_id"]) not in excluded]
        if not workers:
            return None, "no_enabled_workers"

        conc = runtime_settings.get("concurrency_limits") or {}
        global_max = int(conc.get("max_concurrent_requests", 10))
        key_max = int(conc.get("per_key_concurrency", 4))
        profile_max = int(profile.get("max_concurrent", 10))
        global_ctx_max = int(conc.get("max_active_ctx_tokens", 0))

        # Collect health, circuit-breaker state, Redis load, and live worker telemetry
        candidates: list[dict[str, Any]] = []
        for w in workers:
            wid = str(w["worker_id"])
            tel = await self.redis.get_worker_telemetry(wid)
            circuit_open = await self.redis.is_worker_circuit_open(wid)
            healthy = (not circuit_open) and (True if tel is None else bool(tel.get("healthy", True)))
            cur_w, cur_c = await self.redis.get_worker_load(wid)
            w_max = max(1, int(w.get("max_concurrent", 10)))
            w_ctx_raw = int(w.get("max_active_ctx") or 0)
            # Worker-specific active context cap takes precedence over global default (0 = unlimited)
            w_ctx_max = w_ctx_raw if w_ctx_raw > 0 else global_ctx_max
            ctx_ratio = (cur_c / w_ctx_max) if w_ctx_max > 0 else 0.0
            load_ratio = max(cur_w / w_max, ctx_ratio)
            pending = int((tel or {}).get("pending_requests") or 0)
            pending_pen = min(0.5, max(0, pending) * 0.08)
            exp_res = int((tel or {}).get("experts_resident") or 0)
            exp_tot = int((tel or {}).get("experts_total") or 0)
            evict_pen = (0.25 * (1.0 - exp_res / exp_tot)) if (exp_tot > 0 and 0 <= exp_res < exp_tot) else 0.0
            eff_load = load_ratio + pending_pen + evict_pen
            hrw = _rendezvous_rank(sticky_key, wid, int(w.get("weight", 100))) if sticky_key else -(int(w.get("weight", 100)) * 1e-4)
            candidates.append(
                {
                    "worker": w,
                    "wid": wid,
                    "healthy": healthy,
                    "w_max": int(w.get("max_concurrent", global_max if global_max > 0 else 10)),
                    "w_ctx_max": w_ctx_max,
                    "load_ratio": load_ratio,
                    "pending": pending,
                    "eff_load": eff_load,
                    "hrw": hrw,
                }
            )

        multi_worker = len(enabled_workers) > 1
        home_wid: str | None = None
        if multi_worker and sticky_key:
            healthy_cands = [c for c in candidates if c["healthy"]]
            if healthy_cands:
                home_wid = min(healthy_cands, key=lambda c: c["hrw"])["wid"]

        def _sort_key(c: dict[str, Any]) -> tuple[int, float, float]:
            if not c["healthy"]:
                return (2, c["eff_load"], c["hrw"])
            if home_wid and c["wid"] == home_wid and c["load_ratio"] < _STICKY_OVERLOAD_RATIO and c["pending"] <= _STICKY_OVERLOAD_PENDING:
                return (0, c["eff_load"], c["hrw"])
            return (1, c["eff_load"], c["hrw"])

        candidates.sort(key=_sort_key)

        last_reason = "server_busy"
        for c in candidates:
            w = c["worker"]
            wid = c["wid"]
            ok, reason, cur_w, cur_c = await self.redis.acquire_slot(
                req_id=req_id,
                worker_id=wid,
                profile_id=str(profile["profile_id"]),
                key_id=key_id,
                est_ctx=est_ctx,
                worker_max=c["w_max"],
                ctx_max=c["w_ctx_max"],
                profile_max=profile_max,
                key_max=key_max,
                global_max=global_max,
            )
            if ok:
                if excluded:
                    routing_mode = "failover"
                elif not multi_worker:
                    routing_mode = "single"
                elif home_wid and wid == home_wid and c["healthy"] and c["load_ratio"] < _STICKY_OVERLOAD_RATIO and c["pending"] <= _STICKY_OVERLOAD_PENDING:
                    routing_mode = "sticky"
                else:
                    routing_mode = "spillover"
                w_out = dict(w)
                w_out["_slot_concurrency"] = cur_w
                w_out["_slot_active_ctx"] = cur_c
                w_out["_routing_mode"] = routing_mode
                return w_out, "ok"
            last_reason = reason
            if reason in ("per_key_concurrency", "global_concurrency"):
                break
        return None, last_reason


def _openai_error(
    status_code: int,
    code: str,
    message: str,
    err_type: str = "invalid_request_error",
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"error": {"message": message, "type": err_type, "code": code}},
        headers=headers,
    )


def _slot_rejection_response(slot_reason: str) -> tuple[int, str, str, dict[str, str]]:
    """Map slot rejection reason to HTTP status, error type, message, and headers.

    Per-key concurrency limits return 429 with a short Retry-After header.
    Shared worker/gateway capacity saturation returns 503 Service Unavailable so
    clients treat it as transient server load rather than account quota exhaustion.
    """
    msg = f"Gateway capacity busy ({slot_reason}). Please retry shortly."
    headers = {"Retry-After": "3"}
    if slot_reason == "per_key_concurrency":
        return 429, "rate_limit_error", msg, headers
    return 503, "server_error", msg, headers


async def authenticate_api_key(request: Request, state: GatewayState) -> dict[str, Any]:
    raw = extract_bearer_token(request)
    if not raw:
        raise HTTPException(
            status_code=401,
            detail={"error": {"message": "Missing API key. Pass Authorization: Bearer <key>.", "type": "authentication_error", "code": "missing_api_key"}},
        )
    ctx = await state.db.lookup_key_context(raw)
    if ctx is None:
        raise HTTPException(
            status_code=401,
            detail={"error": {"message": "Invalid API key.", "type": "authentication_error", "code": "invalid_api_key"}},
        )
    if ctx["key_status"] != "active":
        raise HTTPException(
            status_code=403,
            detail={"error": {"message": f"API key is {ctx['key_status']}.", "type": "permission_error", "code": "key_disabled"}},
        )
    if ctx["account_status"] != "active":
        raise HTTPException(
            status_code=403,
            detail={"error": {"message": f"Account is {ctx['account_status']}.", "type": "permission_error", "code": "account_disabled"}},
        )
    if ctx["device_status"] != "active":
        raise HTTPException(
            status_code=403,
            detail={"error": {"message": f"Device is {ctx['device_status']}.", "type": "permission_error", "code": "device_disabled"}},
        )
    return ctx


def _extract_usage_from_obj(obj: dict[str, Any]) -> tuple[int, int, int] | None:
    u = obj.get("usage")
    if not isinstance(u, dict):
        return None
    pt = int(u.get("prompt_tokens") or 0)
    ct = int(u.get("completion_tokens") or 0)
    details = u.get("prompt_tokens_details")
    cached = int(details.get("cached_tokens") or 0) if isinstance(details, dict) else 0
    if pt == 0 and ct == 0:
        return None
    return pt, cached, ct


def _req_client_meta(request: Request, trust_proxy_headers: bool = True) -> tuple[str, str]:
    ip = extract_client_ip(request, trust_proxy_headers=trust_proxy_headers)
    ua = (request.headers.get("user-agent") or "")[:120]
    return ip, ua


def _body_shape_meta(raw_body: dict[str, Any]) -> dict[str, int]:
    msgs = raw_body.get("messages")
    msg_count = len(msgs) if isinstance(msgs, list) else 0
    img_count = 0
    if isinstance(msgs, list):
        for m in msgs:
            if isinstance(m, dict) and isinstance(m.get("content"), list):
                for item in m["content"]:
                    if isinstance(item, dict) and item.get("type") in ("image_url", "input_image", "image"):
                        img_count += 1
    tools = raw_body.get("tools")
    tool_count = len(tools) if isinstance(tools, list) else 0
    return {"message_count": msg_count, "image_count": img_count, "tool_count": tool_count}


async def handle_chat_completions(request: Request, state: GatewayState):
    req_id = getattr(request.state, "req_id", None) or generate_id("req", 10)
    request.state.req_id = req_id
    t_start = time.monotonic()
    client_ip, user_agent = _req_client_meta(request, trust_proxy_headers=state.settings.trust_proxy_headers)

    try:
        key_ctx = await authenticate_api_key(request, state)
    except HTTPException as exc:
        err_obj = (exc.detail or {}).get("error", {}) if isinstance(exc.detail, dict) else {}
        log_event(
            "chat.rejected",
            request_id=req_id,
            node_id=state.settings.gateway_node_id,
            client_ip=client_ip,
            user_agent=user_agent,
            http_status=exc.status_code,
            status="rejected",
            error_code=err_obj.get("code", "auth_failed"),
            error_message=err_obj.get("message", ""),
            latency_ms=int((time.monotonic() - t_start) * 1000),
        )
        return JSONResponse(status_code=exc.status_code, content=exc.detail)

    try:
        raw_body = await request.json()
        if not isinstance(raw_body, dict):
            log_event(
                "chat.rejected",
                request_id=req_id,
                node_id=state.settings.gateway_node_id,
                account_id=key_ctx["account_id"],
                key_prefix=key_ctx["key_prefix"],
                client_ip=client_ip,
                http_status=400,
                status="rejected",
                error_code="invalid_body",
                error_message="Request body must be a JSON object.",
            )
            return _openai_error(400, "invalid_body", "Request body must be a JSON object.")
    except Exception:
        log_event(
            "chat.rejected",
            request_id=req_id,
            node_id=state.settings.gateway_node_id,
            account_id=key_ctx["account_id"],
            key_prefix=key_ctx["key_prefix"],
            client_ip=client_ip,
            http_status=400,
            status="rejected",
            error_code="invalid_json",
            error_message="Request body is not valid JSON.",
        )
        return _openai_error(400, "invalid_json", "Request body is not valid JSON.")

    runtime_settings = await state.get_runtime_settings()
    profiles = await state.get_profiles()
    enabled_profiles = {p["profile_id"]: p for p in profiles if p.get("enabled")}
    if not enabled_profiles:
        log_event(
            "chat.rejected",
            request_id=req_id,
            node_id=state.settings.gateway_node_id,
            account_id=key_ctx["account_id"],
            key_prefix=key_ctx["key_prefix"],
            http_status=503,
            status="error",
            error_code="no_profiles",
            error_message="No enabled inference profiles configured.",
        )
        return _openai_error(503, "no_profiles", "No enabled inference profiles configured.", "server_error")

    requested_model = str(raw_body.get("model") or "").strip()
    default_pid = str(runtime_settings.get("default_profile_id") or "qwen4-assistant")
    profile = enabled_profiles.get(requested_model)
    if profile is None:
        # Fallback alias matching (including legacy profile aliases -> default profile)
        if not requested_model or requested_model in (
            "default",
            "qwen4",
            "qwen4-35b-a3b",
            "eke-hive",
            "qwen4-summary",
            "qwen4-dev",
        ):
            profile = enabled_profiles.get(default_pid) or next(iter(enabled_profiles.values()))
        else:
            msg = f"Unknown or disabled model/profile '{requested_model}'. Available: {', '.join(sorted(enabled_profiles))}"
            await state.db.log_rejected_request(
                request_id=req_id,
                node_id=state.settings.gateway_node_id,
                account_id=key_ctx["account_id"],
                device_id_hash=key_ctx["device_id_hash"],
                key_id=key_ctx["key_id"],
                profile_id="",
                requested_model=requested_model,
                status="error",
                http_status=404,
                error_code="model_not_found",
                error_message=msg,
            )
            log_event(
                "chat.rejected",
                request_id=req_id,
                node_id=state.settings.gateway_node_id,
                account_id=key_ctx["account_id"],
                key_prefix=key_ctx["key_prefix"],
                requested_model=requested_model,
                http_status=404,
                status="rejected",
                error_code="model_not_found",
                error_message=msg,
            )
            return _openai_error(404, "model_not_found", msg)

    override = key_ctx.get("override_json") or {}
    # Optional per-account allowed_profiles restriction
    allowed_profiles = override.get("allowed_profiles")
    if isinstance(allowed_profiles, list) and allowed_profiles and profile["profile_id"] not in allowed_profiles:
        msg = f"Profile '{profile['profile_id']}' is not enabled for this identity."
        await state.db.log_rejected_request(
            request_id=req_id,
            node_id=state.settings.gateway_node_id,
            account_id=key_ctx["account_id"],
            device_id_hash=key_ctx["device_id_hash"],
            key_id=key_ctx["key_id"],
            profile_id=profile["profile_id"],
            requested_model=requested_model,
            status="error",
            http_status=403,
            error_code="profile_not_allowed",
            error_message=msg,
        )
        log_event(
            "chat.rejected",
            request_id=req_id,
            node_id=state.settings.gateway_node_id,
            account_id=key_ctx["account_id"],
            key_prefix=key_ctx["key_prefix"],
            profile_id=profile["profile_id"],
            requested_model=requested_model,
            http_status=403,
            status="rejected",
            error_code="profile_not_allowed",
            error_message=msg,
        )
        return _openai_error(403, "profile_not_allowed", msg, "permission_error")

    # Optional per-account RPM limit
    rpm_limit = int(override.get("rpm_limit") or 0)
    if rpm_limit > 0:
        rl_ok, _ = await state.redis.check_rate_limit(f"acct:{key_ctx['account_id']}", rpm_limit, 60)
        if not rl_ok:
            await state.db.log_rejected_request(
                request_id=req_id,
                node_id=state.settings.gateway_node_id,
                account_id=key_ctx["account_id"],
                device_id_hash=key_ctx["device_id_hash"],
                key_id=key_ctx["key_id"],
                profile_id=profile["profile_id"],
                requested_model=requested_model,
                status="rate_limited",
                http_status=429,
                error_code="rate_limit_exceeded",
                error_message="Per-identity RPM limit exceeded.",
            )
            log_event(
                "chat.rejected",
                request_id=req_id,
                node_id=state.settings.gateway_node_id,
                account_id=key_ctx["account_id"],
                key_prefix=key_ctx["key_prefix"],
                profile_id=profile["profile_id"],
                requested_model=requested_model,
                http_status=429,
                status="rate_limited",
                error_code="rate_limit_exceeded",
                error_message="Per-identity RPM limit exceeded.",
            )
            return _openai_error(429, "rate_limit_exceeded", "Per-identity RPM limit exceeded.", "rate_limit_error")

    available_credits = max(0, key_ctx["quota_credits"] - key_ctx["used_credits"] - key_ctx["reserved_credits"])
    eff, err = apply_request_policy(
        raw_body=raw_body,
        profile=profile,
        runtime_settings=runtime_settings,
        account_override=override,
        available_credits=available_credits,
        quota_credits=key_ctx["quota_credits"],
    )
    if err is not None:
        http_code, err_code, err_msg = err
        log_status = "quota_exceeded" if http_code == 402 else ("context_exceeded" if err_code == "context_length_exceeded" else "error")
        await state.db.log_rejected_request(
            request_id=req_id,
            node_id=state.settings.gateway_node_id,
            account_id=key_ctx["account_id"],
            device_id_hash=key_ctx["device_id_hash"],
            key_id=key_ctx["key_id"],
            profile_id=profile["profile_id"],
            requested_model=requested_model,
            status=log_status,
            http_status=http_code,
            error_code=err_code,
            error_message=err_msg,
        )
        log_event(
            "chat.rejected",
            request_id=req_id,
            node_id=state.settings.gateway_node_id,
            account_id=key_ctx["account_id"],
            key_prefix=key_ctx["key_prefix"],
            profile_id=profile["profile_id"],
            requested_model=requested_model,
            http_status=http_code,
            status=log_status,
            error_code=err_code,
            error_message=err_msg,
        )
        return _openai_error(http_code, err_code, err_msg)

    assert eff is not None

    # 1) Atomic Redis concurrency dual-limit slot acquisition (with Zero-PII sticky routing)
    sticky_key = extract_sticky_key(request, raw_body, key_ctx)
    worker, slot_reason = await state.select_worker_and_acquire(
        req_id=req_id,
        profile=profile,
        key_id=key_ctx["key_id"],
        est_ctx=eff.estimated_input_tokens,
        runtime_settings=runtime_settings,
        sticky_key=sticky_key,
    )
    if worker is None:
        http_status, err_type, msg, resp_headers = _slot_rejection_response(slot_reason)
        await state.db.log_rejected_request(
            request_id=req_id,
            node_id=state.settings.gateway_node_id,
            account_id=key_ctx["account_id"],
            device_id_hash=key_ctx["device_id_hash"],
            key_id=key_ctx["key_id"],
            profile_id=profile["profile_id"],
            requested_model=requested_model,
            status="rate_limited",
            http_status=http_status,
            error_code=slot_reason,
            error_message=msg,
        )
        log_event(
            "chat.rejected",
            request_id=req_id,
            node_id=state.settings.gateway_node_id,
            account_id=key_ctx["account_id"],
            key_prefix=key_ctx["key_prefix"],
            profile_id=profile["profile_id"],
            requested_model=requested_model,
            http_status=http_status,
            status="rate_limited",
            error_code=slot_reason,
            error_message=msg,
        )
        return _openai_error(http_status, slot_reason, msg, err_type, headers=resp_headers)

    worker_id = str(worker["worker_id"])
    slot_concurrency = int(worker.get("_slot_concurrency", 0))
    slot_active_ctx = int(worker.get("_slot_active_ctx", 0))
    routing_mode = str(worker.get("_routing_mode", "single"))

    # 2) Atomic PostgreSQL credit reservation (with TTL-tracked orphan recovery row)
    reserved_ok, remaining_after = await state.db.reserve_credits(
        request_id=req_id,
        account_id=key_ctx["account_id"],
        amount=eff.estimated_reserve_credits,
        key_id=key_ctx["key_id"],
        device_id_hash=key_ctx["device_id_hash"],
        node_id=state.settings.gateway_node_id,
        ttl_s=state.settings.reservation_ttl_s,
    )
    if not reserved_ok:
        await state.redis.release_slot(req_id=req_id, worker_id=worker_id, profile_id=eff.profile_id, key_id=key_ctx["key_id"])
        msg = "Insufficient credits for concurrent request reservation."
        await state.db.log_rejected_request(
            request_id=req_id,
            node_id=state.settings.gateway_node_id,
            account_id=key_ctx["account_id"],
            device_id_hash=key_ctx["device_id_hash"],
            key_id=key_ctx["key_id"],
            profile_id=eff.profile_id,
            requested_model=requested_model,
            status="quota_exceeded",
            http_status=402,
            error_code="quota_exceeded",
            error_message=msg,
        )
        log_event(
            "chat.rejected",
            request_id=req_id,
            node_id=state.settings.gateway_node_id,
            account_id=key_ctx["account_id"],
            key_prefix=key_ctx["key_prefix"],
            profile_id=eff.profile_id,
            requested_model=requested_model,
            http_status=402,
            status="quota_exceeded",
            error_code="quota_exceeded",
            error_message=msg,
        )
        return _openai_error(402, "quota_exceeded", msg)

    shape = _body_shape_meta(raw_body)
    log_event(
        "chat.recv",
        request_id=req_id,
        node_id=state.settings.gateway_node_id,
        worker_id=worker_id,
        client_ip=client_ip,
        user_agent=user_agent,
        account_id=key_ctx["account_id"],
        key_prefix=key_ctx["key_prefix"],
        device_hint=key_ctx.get("device_hint"),
        profile_id=eff.profile_id,
        requested_model=requested_model,
        stream=bool(eff.transformed_body.get("stream")),
        est_input_tokens=eff.estimated_input_tokens,
        credits_reserved=eff.estimated_reserve_credits,
        thinking_requested=eff.thinking_requested,
        thinking_applied=eff.thinking_applied,
        thinking_clamped=eff.thinking_clamped,
        max_tokens_requested=raw_body.get("max_completion_tokens", raw_body.get("max_tokens")),
        max_tokens_applied=eff.effective_max_tokens,
        max_tokens_clamped=eff.max_tokens_clamped,
        max_thinking_tokens=eff.effective_max_thinking_tokens,
        priority=eff.priority,
        hanja_filter=eff.hanja_filter,
        **shape,
    )

    rates = runtime_settings.get("credit_rates") or {"uncached_input": 1.0, "cached_input": 0.0, "output": 1.0}
    upstream_url = str(worker["upstream_url"]).rstrip("/") + "/v1/chat/completions"
    upstream_headers = {
        "Content-Type": "application/json",
        "Accept": "text/event-stream" if eff.transformed_body.get("stream") else "application/json",
        "X-Hive-Client": f"gateway:{eff.profile_id}",
        "X-Request-Id": req_id,
    }
    resp_headers = {
        "X-Gateway-Request-Id": req_id,
        "X-Gateway-Worker": worker_id,
        "X-Gateway-Routing": routing_mode,
        "X-Gateway-Profile": eff.profile_id,
        "X-Gateway-Thinking-Applied": eff.thinking_applied,
        "X-Gateway-Max-Tokens-Applied": str(eff.effective_max_tokens),
        "X-Gateway-Credits-Remaining": str(remaining_after),
    }
    if eff.thinking_clamped:
        resp_headers["X-Gateway-Thinking-Clamped"] = "true"
    if eff.max_tokens_clamped:
        resp_headers["X-Gateway-Max-Tokens-Clamped"] = "true"

    is_stream = bool(eff.transformed_body.get("stream"))

    if not is_stream:
        return await _handle_non_stream(
            state=state,
            req_id=req_id,
            worker_id=worker_id,
            upstream_url=upstream_url,
            upstream_headers=upstream_headers,
            resp_headers=resp_headers,
            eff=eff,
            key_ctx=key_ctx,
            requested_model=requested_model,
            rates=rates,
            t_start=t_start,
            concurrency_at_start=slot_concurrency,
            active_ctx_at_start=slot_active_ctx,
            profile=profile,
            runtime_settings=runtime_settings,
            sticky_key=sticky_key,
        )

    return await _handle_stream(
        request=request,
        state=state,
        req_id=req_id,
        worker_id=worker_id,
        upstream_url=upstream_url,
        upstream_headers=upstream_headers,
        resp_headers=resp_headers,
        eff=eff,
        key_ctx=key_ctx,
        requested_model=requested_model,
        rates=rates,
        t_start=t_start,
        concurrency_at_start=slot_concurrency,
        active_ctx_at_start=slot_active_ctx,
        profile=profile,
        runtime_settings=runtime_settings,
        sticky_key=sticky_key,
    )


async def _failover_worker(
    *,
    state: GatewayState,
    req_id: str,
    failed_worker_id: str,
    eff: EffectivePolicy,
    key_ctx: dict[str, Any],
    profile: dict[str, Any] | None,
    runtime_settings: dict[str, Any] | None,
    sticky_key: str,
    exclude_workers: set[str],
    reason: str,
    can_retry: bool,
) -> tuple[dict[str, Any] | None, bool]:
    """Open circuit breaker on failed worker, release its slot, and try acquiring another worker."""
    exclude_workers.add(failed_worker_id)
    with anyio.CancelScope(shield=True):
        await state.redis.mark_worker_unhealthy(failed_worker_id, reason=reason, ttl_s=_CIRCUIT_BREAKER_TTL_S)
        try:
            await asyncio.wait_for(
                state.redis.release_slot(
                    req_id=req_id,
                    worker_id=failed_worker_id,
                    profile_id=eff.profile_id,
                    key_id=key_ctx["key_id"],
                ),
                timeout=5.0,
            )
        except Exception:
            logger.exception("Failed to release Redis slot during failover for %s", req_id)
    if not can_retry or profile is None or runtime_settings is None:
        return None, True
    next_worker, _ = await state.select_worker_and_acquire(
        req_id=req_id,
        profile=profile,
        key_id=key_ctx["key_id"],
        est_ctx=eff.estimated_input_tokens,
        runtime_settings=runtime_settings,
        sticky_key=sticky_key,
        exclude_workers=exclude_workers,
    )
    if next_worker is None:
        return None, True
    log_event(
        "chat.failover",
        request_id=req_id,
        node_id=state.settings.gateway_node_id,
        from_worker=failed_worker_id,
        to_worker=str(next_worker["worker_id"]),
        reason=reason,
    )
    return next_worker, False


async def _handle_non_stream(
    *,
    state: GatewayState,
    req_id: str,
    worker_id: str,
    upstream_url: str,
    upstream_headers: dict[str, str],
    resp_headers: dict[str, str],
    eff: EffectivePolicy,
    key_ctx: dict[str, Any],
    requested_model: str,
    rates: dict[str, Any],
    t_start: float,
    concurrency_at_start: int = 0,
    active_ctx_at_start: int = 0,
    profile: dict[str, Any] | None = None,
    runtime_settings: dict[str, Any] | None = None,
    sticky_key: str = "",
) -> JSONResponse:
    prompt_tok = 0
    cached_tok = 0
    comp_tok = 0
    status_label = "ok"
    http_status = 200
    payload_out: Any = None
    slot_released = False
    exclude_workers: set[str] = set()
    failovers_left = _MAX_FAILOVER_ATTEMPTS
    try:
        while True:
            try:
                up = await state.http_client.post(upstream_url, json=eff.transformed_body, headers=upstream_headers)
            except _FAILOVER_EXCEPTIONS as exc:
                next_w, slot_released = await _failover_worker(
                    state=state,
                    req_id=req_id,
                    failed_worker_id=worker_id,
                    eff=eff,
                    key_ctx=key_ctx,
                    profile=profile,
                    runtime_settings=runtime_settings,
                    sticky_key=sticky_key,
                    exclude_workers=exclude_workers,
                    reason=type(exc).__name__,
                    can_retry=failovers_left > 0,
                )
                if next_w is not None:
                    failovers_left -= 1
                    worker_id = str(next_w["worker_id"])
                    upstream_url = str(next_w["upstream_url"]).rstrip("/") + "/v1/chat/completions"
                    concurrency_at_start = int(next_w.get("_slot_concurrency", 0))
                    active_ctx_at_start = int(next_w.get("_slot_active_ctx", 0))
                    resp_headers["X-Gateway-Worker"] = worker_id
                    resp_headers["X-Gateway-Routing"] = "failover"
                    continue
                raise
            if up.status_code in _FAILOVER_HTTP_STATUSES and failovers_left > 0:
                next_w, slot_released = await _failover_worker(
                    state=state,
                    req_id=req_id,
                    failed_worker_id=worker_id,
                    eff=eff,
                    key_ctx=key_ctx,
                    profile=profile,
                    runtime_settings=runtime_settings,
                    sticky_key=sticky_key,
                    exclude_workers=exclude_workers,
                    reason=f"upstream_http_{up.status_code}",
                    can_retry=True,
                )
                if next_w is not None:
                    failovers_left -= 1
                    worker_id = str(next_w["worker_id"])
                    upstream_url = str(next_w["upstream_url"]).rstrip("/") + "/v1/chat/completions"
                    concurrency_at_start = int(next_w.get("_slot_concurrency", 0))
                    active_ctx_at_start = int(next_w.get("_slot_active_ctx", 0))
                    resp_headers["X-Gateway-Worker"] = worker_id
                    resp_headers["X-Gateway-Routing"] = "failover"
                    continue
            break
        http_status = up.status_code
        latency_ms = int((time.monotonic() - t_start) * 1000)
        try:
            payload_out = up.json()
        except Exception:
            payload_out = {"error": {"message": up.text[:500], "type": "upstream_error"}}
        error_code = ""
        error_msg = ""
        if http_status >= 400:
            status_label = "error"
            charged = 0
            error_code = f"upstream_http_{http_status}"
            if isinstance(payload_out, dict) and isinstance(payload_out.get("error"), dict):
                error_msg = str(payload_out["error"].get("message") or "")[:240]
            else:
                error_msg = str(payload_out)[:240]
        else:
            parsed = _extract_usage_from_obj(payload_out) if isinstance(payload_out, dict) else None
            if parsed:
                prompt_tok, cached_tok, comp_tok = parsed
            else:
                prompt_tok = eff.estimated_input_tokens
            charged = compute_credits(prompt_tok, cached_tok, comp_tok, rates)
        remaining = await state.db.settle_credits_and_log(
            request_id=req_id,
            node_id=state.settings.gateway_node_id,
            worker_id=worker_id,
            account_id=key_ctx["account_id"],
            device_id_hash=key_ctx["device_id_hash"],
            key_id=key_ctx["key_id"],
            profile_id=eff.profile_id,
            requested_model=requested_model,
            prompt_tokens=prompt_tok,
            cached_tokens=cached_tok,
            completion_tokens=comp_tok,
            credits_reserved=eff.estimated_reserve_credits,
            credits_charged=charged,
            thinking_requested=eff.thinking_requested,
            thinking_applied=eff.thinking_applied,
            max_tokens_applied=eff.effective_max_tokens,
            status=status_label,
            http_status=http_status,
            ttft_ms=0,
            latency_ms=latency_ms,
            error_code=error_code,
            error_message=error_msg,
            concurrency_at_start=concurrency_at_start,
            active_ctx_at_start=active_ctx_at_start,
        )
        log_event(
            "chat.done",
            request_id=req_id,
            node_id=state.settings.gateway_node_id,
            worker_id=worker_id,
            account_id=key_ctx["account_id"],
            key_prefix=key_ctx["key_prefix"],
            profile_id=eff.profile_id,
            requested_model=requested_model,
            stream=False,
            prompt_tokens=prompt_tok,
            cached_tokens=cached_tok,
            completion_tokens=comp_tok,
            credits_reserved=eff.estimated_reserve_credits,
            credits_charged=charged,
            credits_remaining=remaining,
            status=status_label,
            http_status=http_status,
            ttft_ms=0,
            latency_ms=latency_ms,
            error_code=error_code or None,
            error_message=error_msg or None,
        )
        resp_headers["X-Gateway-Credits-Remaining"] = str(remaining)
        return JSONResponse(status_code=http_status, content=payload_out, headers=resp_headers)
    except asyncio.CancelledError:
        latency_ms = int((time.monotonic() - t_start) * 1000)
        with anyio.CancelScope(shield=True):
            try:
                await asyncio.wait_for(
                    state.db.settle_credits_and_log(
                        request_id=req_id,
                        node_id=state.settings.gateway_node_id,
                        worker_id=worker_id,
                        account_id=key_ctx["account_id"],
                        device_id_hash=key_ctx["device_id_hash"],
                        key_id=key_ctx["key_id"],
                        profile_id=eff.profile_id,
                        requested_model=requested_model,
                        prompt_tokens=0,
                        cached_tokens=0,
                        completion_tokens=0,
                        credits_reserved=eff.estimated_reserve_credits,
                        credits_charged=0,
                        thinking_requested=eff.thinking_requested,
                        thinking_applied=eff.thinking_applied,
                        max_tokens_applied=eff.effective_max_tokens,
                        status="cancelled",
                        http_status=499,
                        ttft_ms=0,
                        latency_ms=latency_ms,
                        error_code="client_cancelled",
                        error_message="Client disconnected before non-stream completion.",
                        concurrency_at_start=concurrency_at_start,
                        active_ctx_at_start=active_ctx_at_start,
                    ),
                    timeout=10.0,
                )
            except Exception:
                logger.exception("Failed to settle cancelled non-stream request %s", req_id)
            log_event(
                "chat.done",
                request_id=req_id,
                node_id=state.settings.gateway_node_id,
                worker_id=worker_id,
                account_id=key_ctx["account_id"],
                key_prefix=key_ctx["key_prefix"],
                profile_id=eff.profile_id,
                requested_model=requested_model,
                stream=False,
                status="cancelled",
                http_status=499,
                latency_ms=latency_ms,
                error_code="client_cancelled",
            )
        raise
    except Exception as exc:
        latency_ms = int((time.monotonic() - t_start) * 1000)
        err_msg = f"{type(exc).__name__}: {exc}"[:240]
        with anyio.CancelScope(shield=True):
            try:
                await asyncio.wait_for(
                    state.db.settle_credits_and_log(
                        request_id=req_id,
                        node_id=state.settings.gateway_node_id,
                        worker_id=worker_id,
                        account_id=key_ctx["account_id"],
                        device_id_hash=key_ctx["device_id_hash"],
                        key_id=key_ctx["key_id"],
                        profile_id=eff.profile_id,
                        requested_model=requested_model,
                        prompt_tokens=0,
                        cached_tokens=0,
                        completion_tokens=0,
                        credits_reserved=eff.estimated_reserve_credits,
                        credits_charged=0,
                        thinking_requested=eff.thinking_requested,
                        thinking_applied=eff.thinking_applied,
                        max_tokens_applied=eff.effective_max_tokens,
                        status="error",
                        http_status=502,
                        ttft_ms=0,
                        latency_ms=latency_ms,
                        error_code="upstream_unreachable",
                        error_message=err_msg,
                        concurrency_at_start=concurrency_at_start,
                        active_ctx_at_start=active_ctx_at_start,
                    ),
                    timeout=10.0,
                )
            except Exception:
                logger.exception("Failed to settle failed non-stream request %s", req_id)
            log_event(
                "chat.done",
                request_id=req_id,
                node_id=state.settings.gateway_node_id,
                worker_id=worker_id,
                account_id=key_ctx["account_id"],
                key_prefix=key_ctx["key_prefix"],
                profile_id=eff.profile_id,
                requested_model=requested_model,
                stream=False,
                status="error",
                http_status=502,
                latency_ms=latency_ms,
                error_code="upstream_unreachable",
                error_message=err_msg,
            )
        return _openai_error(502, "upstream_unreachable", f"Upstream Eke Hive worker unreachable: {type(exc).__name__}", "server_error")
    finally:
        if not slot_released:
            with anyio.CancelScope(shield=True):
                try:
                    await asyncio.wait_for(
                        state.redis.release_slot(
                            req_id=req_id,
                            worker_id=worker_id,
                            profile_id=eff.profile_id,
                            key_id=key_ctx["key_id"],
                        ),
                        timeout=5.0,
                    )
                except Exception:
                    logger.exception("Failed to release Redis slot for non-stream request %s", req_id)


async def _handle_stream(
    *,
    request: Request,
    state: GatewayState,
    req_id: str,
    worker_id: str,
    upstream_url: str,
    upstream_headers: dict[str, str],
    resp_headers: dict[str, str],
    eff: EffectivePolicy,
    key_ctx: dict[str, Any],
    requested_model: str,
    rates: dict[str, Any],
    t_start: float,
    concurrency_at_start: int = 0,
    active_ctx_at_start: int = 0,
    profile: dict[str, Any] | None = None,
    runtime_settings: dict[str, Any] | None = None,
    sticky_key: str = "",
):
    slot_released = False
    exclude_workers: set[str] = set()
    failovers_left = _MAX_FAILOVER_ATTEMPTS
    stream_ctx = None
    up = None
    while True:
        stream_ctx = state.http_client.stream("POST", upstream_url, json=eff.transformed_body, headers=upstream_headers)
        try:
            up = await stream_ctx.__aenter__()
        except asyncio.CancelledError:
            latency_ms = int((time.monotonic() - t_start) * 1000)
            with anyio.CancelScope(shield=True):
                try:
                    await asyncio.wait_for(
                        state.db.settle_credits_and_log(
                            request_id=req_id,
                            node_id=state.settings.gateway_node_id,
                            worker_id=worker_id,
                            account_id=key_ctx["account_id"],
                            device_id_hash=key_ctx["device_id_hash"],
                            key_id=key_ctx["key_id"],
                            profile_id=eff.profile_id,
                            requested_model=requested_model,
                            prompt_tokens=0,
                            cached_tokens=0,
                            completion_tokens=0,
                            credits_reserved=eff.estimated_reserve_credits,
                            credits_charged=0,
                            thinking_requested=eff.thinking_requested,
                            thinking_applied=eff.thinking_applied,
                            max_tokens_applied=eff.effective_max_tokens,
                            status="cancelled",
                            http_status=499,
                            ttft_ms=0,
                            latency_ms=latency_ms,
                            error_code="client_cancelled",
                            error_message="Client disconnected while connecting to upstream worker.",
                            concurrency_at_start=concurrency_at_start,
                            active_ctx_at_start=active_ctx_at_start,
                        ),
                        timeout=10.0,
                    )
                except Exception:
                    logger.exception("Failed to settle cancelled stream connect for %s", req_id)
                if not slot_released:
                    try:
                        await asyncio.wait_for(
                            state.redis.release_slot(req_id=req_id, worker_id=worker_id, profile_id=eff.profile_id, key_id=key_ctx["key_id"]),
                            timeout=5.0,
                        )
                    except Exception:
                        logger.exception("Failed to release Redis slot on cancelled stream connect for %s", req_id)
                log_event(
                    "chat.done",
                    request_id=req_id,
                    node_id=state.settings.gateway_node_id,
                    worker_id=worker_id,
                    account_id=key_ctx["account_id"],
                    key_prefix=key_ctx["key_prefix"],
                    profile_id=eff.profile_id,
                    requested_model=requested_model,
                    stream=True,
                    status="cancelled",
                    http_status=499,
                    latency_ms=latency_ms,
                    error_code="client_cancelled",
                )
            raise
        except Exception as exc:
            if isinstance(exc, _FAILOVER_EXCEPTIONS):
                next_w, slot_released = await _failover_worker(
                    state=state,
                    req_id=req_id,
                    failed_worker_id=worker_id,
                    eff=eff,
                    key_ctx=key_ctx,
                    profile=profile,
                    runtime_settings=runtime_settings,
                    sticky_key=sticky_key,
                    exclude_workers=exclude_workers,
                    reason=type(exc).__name__,
                    can_retry=failovers_left > 0,
                )
                if next_w is not None:
                    failovers_left -= 1
                    worker_id = str(next_w["worker_id"])
                    upstream_url = str(next_w["upstream_url"]).rstrip("/") + "/v1/chat/completions"
                    concurrency_at_start = int(next_w.get("_slot_concurrency", 0))
                    active_ctx_at_start = int(next_w.get("_slot_active_ctx", 0))
                    resp_headers["X-Gateway-Worker"] = worker_id
                    resp_headers["X-Gateway-Routing"] = "failover"
                    continue
            err_msg = f"{type(exc).__name__}: {exc}"[:240]
            latency_ms = int((time.monotonic() - t_start) * 1000)
            with anyio.CancelScope(shield=True):
                try:
                    await asyncio.wait_for(
                        state.db.settle_credits_and_log(
                            request_id=req_id,
                            node_id=state.settings.gateway_node_id,
                            worker_id=worker_id,
                            account_id=key_ctx["account_id"],
                            device_id_hash=key_ctx["device_id_hash"],
                            key_id=key_ctx["key_id"],
                            profile_id=eff.profile_id,
                            requested_model=requested_model,
                            prompt_tokens=0,
                            cached_tokens=0,
                            completion_tokens=0,
                            credits_reserved=eff.estimated_reserve_credits,
                            credits_charged=0,
                            thinking_requested=eff.thinking_requested,
                            thinking_applied=eff.thinking_applied,
                            max_tokens_applied=eff.effective_max_tokens,
                            status="error",
                            http_status=502,
                            ttft_ms=0,
                            latency_ms=latency_ms,
                            error_code="upstream_unreachable",
                            error_message=err_msg,
                            concurrency_at_start=concurrency_at_start,
                            active_ctx_at_start=active_ctx_at_start,
                        ),
                        timeout=10.0,
                    )
                except Exception:
                    logger.exception("Failed to settle unreachable stream request %s", req_id)
                if not slot_released:
                    try:
                        await asyncio.wait_for(
                            state.redis.release_slot(req_id=req_id, worker_id=worker_id, profile_id=eff.profile_id, key_id=key_ctx["key_id"]),
                            timeout=5.0,
                        )
                    except Exception:
                        logger.exception("Failed to release Redis slot on unreachable stream request %s", req_id)
                log_event(
                    "chat.done",
                    request_id=req_id,
                    node_id=state.settings.gateway_node_id,
                    worker_id=worker_id,
                    account_id=key_ctx["account_id"],
                    key_prefix=key_ctx["key_prefix"],
                    profile_id=eff.profile_id,
                    requested_model=requested_model,
                    stream=True,
                    status="error",
                    http_status=502,
                    latency_ms=latency_ms,
                    error_code="upstream_unreachable",
                    error_message=err_msg,
                )
            return _openai_error(502, "upstream_unreachable", f"Upstream Eke Hive worker unreachable: {type(exc).__name__}", "server_error")

        if up.status_code in _FAILOVER_HTTP_STATUSES and failovers_left > 0:
            err_bytes = b""
            with anyio.CancelScope(shield=True):
                try:
                    err_bytes = await asyncio.wait_for(up.aread(), timeout=5.0)
                except Exception:
                    err_bytes = b""
                try:
                    await asyncio.wait_for(stream_ctx.__aexit__(None, None, None), timeout=5.0)
                except Exception:
                    pass
            next_w, slot_released = await _failover_worker(
                state=state,
                req_id=req_id,
                failed_worker_id=worker_id,
                eff=eff,
                key_ctx=key_ctx,
                profile=profile,
                runtime_settings=runtime_settings,
                sticky_key=sticky_key,
                exclude_workers=exclude_workers,
                reason=f"upstream_http_{up.status_code}",
                can_retry=True,
            )
            if next_w is not None:
                failovers_left -= 1
                worker_id = str(next_w["worker_id"])
                upstream_url = str(next_w["upstream_url"]).rstrip("/") + "/v1/chat/completions"
                concurrency_at_start = int(next_w.get("_slot_concurrency", 0))
                active_ctx_at_start = int(next_w.get("_slot_active_ctx", 0))
                resp_headers["X-Gateway-Worker"] = worker_id
                resp_headers["X-Gateway-Routing"] = "failover"
                continue
            # No alternate worker available: settle and return the upstream error directly
            latency_ms = int((time.monotonic() - t_start) * 1000)
            try:
                body = json.loads(err_bytes)
            except Exception:
                body = {"error": {"message": err_bytes.decode("utf-8", "replace")[:500], "type": "upstream_error"}}
            err_msg = (
                str(body["error"].get("message") or "")[:240]
                if isinstance(body, dict) and isinstance(body.get("error"), dict)
                else err_bytes.decode("utf-8", "replace")[:240]
            )
            err_code = f"upstream_http_{up.status_code}"
            with anyio.CancelScope(shield=True):
                try:
                    await asyncio.wait_for(
                        state.db.settle_credits_and_log(
                            request_id=req_id,
                            node_id=state.settings.gateway_node_id,
                            worker_id=worker_id,
                            account_id=key_ctx["account_id"],
                            device_id_hash=key_ctx["device_id_hash"],
                            key_id=key_ctx["key_id"],
                            profile_id=eff.profile_id,
                            requested_model=requested_model,
                            prompt_tokens=0,
                            cached_tokens=0,
                            completion_tokens=0,
                            credits_reserved=eff.estimated_reserve_credits,
                            credits_charged=0,
                            thinking_requested=eff.thinking_requested,
                            thinking_applied=eff.thinking_applied,
                            max_tokens_applied=eff.effective_max_tokens,
                            status="error",
                            http_status=up.status_code,
                            ttft_ms=0,
                            latency_ms=latency_ms,
                            error_code=err_code,
                            error_message=err_msg,
                            concurrency_at_start=concurrency_at_start,
                            active_ctx_at_start=active_ctx_at_start,
                        ),
                        timeout=10.0,
                    )
                except Exception:
                    logger.exception("Failed to settle upstream HTTP %s stream error for %s", up.status_code, req_id)
                log_event(
                    "chat.done",
                    request_id=req_id,
                    node_id=state.settings.gateway_node_id,
                    worker_id=worker_id,
                    account_id=key_ctx["account_id"],
                    key_prefix=key_ctx["key_prefix"],
                    profile_id=eff.profile_id,
                    requested_model=requested_model,
                    stream=True,
                    status="error",
                    http_status=up.status_code,
                    latency_ms=latency_ms,
                    error_code=err_code,
                    error_message=err_msg,
                )
            return JSONResponse(status_code=up.status_code, content=body, headers=resp_headers)
        break

    if up.status_code >= 400:
        err_bytes = b""
        with anyio.CancelScope(shield=True):
            try:
                err_bytes = await asyncio.wait_for(up.aread(), timeout=10.0)
            except Exception:
                err_bytes = b""
            try:
                await asyncio.wait_for(stream_ctx.__aexit__(None, None, None), timeout=5.0)
            except Exception:
                pass
            latency_ms = int((time.monotonic() - t_start) * 1000)
            try:
                body = json.loads(err_bytes)
            except Exception:
                body = {"error": {"message": err_bytes.decode("utf-8", "replace")[:500], "type": "upstream_error"}}
            err_msg = (
                str(body["error"].get("message") or "")[:240]
                if isinstance(body, dict) and isinstance(body.get("error"), dict)
                else err_bytes.decode("utf-8", "replace")[:240]
            )
            err_code = f"upstream_http_{up.status_code}"
            try:
                await asyncio.wait_for(
                    state.db.settle_credits_and_log(
                        request_id=req_id,
                        node_id=state.settings.gateway_node_id,
                        worker_id=worker_id,
                        account_id=key_ctx["account_id"],
                        device_id_hash=key_ctx["device_id_hash"],
                        key_id=key_ctx["key_id"],
                        profile_id=eff.profile_id,
                        requested_model=requested_model,
                        prompt_tokens=0,
                        cached_tokens=0,
                        completion_tokens=0,
                        credits_reserved=eff.estimated_reserve_credits,
                        credits_charged=0,
                        thinking_requested=eff.thinking_requested,
                        thinking_applied=eff.thinking_applied,
                        max_tokens_applied=eff.effective_max_tokens,
                        status="error",
                        http_status=up.status_code,
                        ttft_ms=0,
                        latency_ms=latency_ms,
                        error_code=err_code,
                        error_message=err_msg,
                        concurrency_at_start=concurrency_at_start,
                        active_ctx_at_start=active_ctx_at_start,
                    ),
                    timeout=10.0,
                )
            except Exception:
                logger.exception("Failed to settle upstream HTTP %s stream error for %s", up.status_code, req_id)
            try:
                await asyncio.wait_for(
                    state.redis.release_slot(req_id=req_id, worker_id=worker_id, profile_id=eff.profile_id, key_id=key_ctx["key_id"]),
                    timeout=5.0,
                )
            except Exception:
                logger.exception("Failed to release Redis slot on upstream HTTP %s for %s", up.status_code, req_id)
            log_event(
                "chat.done",
                request_id=req_id,
                node_id=state.settings.gateway_node_id,
                worker_id=worker_id,
                account_id=key_ctx["account_id"],
                key_prefix=key_ctx["key_prefix"],
                profile_id=eff.profile_id,
                requested_model=requested_model,
                stream=True,
                status="error",
                http_status=up.status_code,
                latency_ms=latency_ms,
                error_code=err_code,
                error_message=err_msg,
            )
        return JSONResponse(status_code=up.status_code, content=body, headers=resp_headers)

    async def sse_generator():
        prompt_tok = 0
        cached_tok = 0
        comp_tok = 0
        usage_seen = False
        done_seen = False
        delta_chunks = 0
        first_delta_tool_only = False
        ttft_ms = 0
        status_label = "ok"
        stream_err_code = ""
        stream_err_msg = ""
        buf = ""
        utf8_dec = codecs.getincrementaldecoder("utf-8")(errors="replace")

        try:
            async for chunk in up.aiter_bytes():
                if await request.is_disconnected():
                    if not done_seen and not usage_seen:
                        status_label = "cancelled"
                        stream_err_code = "client_disconnected"
                    break
                # Inspect SSE lines for first generated token (TTFT) and usage without altering chunk bytes
                buf += utf8_dec.decode(chunk, final=False)
                if len(buf) > _MAX_SSE_LINE_BUF and "\n" not in buf:
                    buf = ""
                while "\n" in buf:
                    line, buf = buf.split("\n", 1)
                    s = line.strip()
                    if not s.startswith("data:"):
                        continue
                    data_part = s[5:].strip()
                    if not data_part:
                        continue
                    if data_part == "[DONE]":
                        done_seen = True
                        continue
                    try:
                        evt = json.loads(data_part)
                    except ValueError:
                        continue
                    if isinstance(evt, dict):
                        parsed = _extract_usage_from_obj(evt)
                        if parsed:
                            prompt_tok, cached_tok, comp_tok = parsed
                            usage_seen = True
                        choices = evt.get("choices")
                        if isinstance(choices, list) and choices:
                            delta = choices[0].get("delta")
                            if isinstance(delta, dict):
                                has_text = bool(delta.get("content") or delta.get("reasoning_content"))
                                has_tool = bool(delta.get("tool_calls"))
                                if has_text or has_tool:
                                    if ttft_ms == 0:
                                        ttft_ms = max(1, int((time.monotonic() - t_start) * 1000))
                                        first_delta_tool_only = has_tool and not has_text
                                    delta_chunks += 1

                yield chunk
        except (asyncio.CancelledError, GeneratorExit):
            # Clients such as OkHttp often close the HTTP/2 stream immediately on receiving
            # "data: [DONE]", which triggers Starlette's cancel scope before upstream EOF.
            # Treat as ok if [DONE] or final usage was already observed.
            if not done_seen and not usage_seen:
                status_label = "cancelled"
                stream_err_code = "client_cancelled"
            raise
        except Exception as exc:
            status_label = "error"
            stream_err_code = "stream_exception"
            stream_err_msg = f"{type(exc).__name__}: {exc}"[:240]
            logger.exception("Stream error for request %s", req_id)
        finally:
            # Shield cleanup & credit settlement from Starlette/AnyIO cancel scope so
            # early client disconnects never leak reserved_credits or drop usage_ledger rows.
            with anyio.CancelScope(shield=True):
                try:
                    await asyncio.wait_for(stream_ctx.__aexit__(None, None, None), timeout=5.0)
                except Exception as exc:
                    logger.warning("Failed to close upstream stream for %s: %s", req_id, exc)

                latency_ms = int((time.monotonic() - t_start) * 1000)
                if not usage_seen:
                    if status_label in ("cancelled", "ok"):
                        prompt_tok = eff.estimated_input_tokens
                        comp_tok = delta_chunks
                        cached_tok = 0
                # Upstreams often buffer an entire tool-call block and emit it as a single SSE delta
                # right before [DONE], making the observed delta timestamp reflect full completion
                # rather than true first-token latency. Mark TTFT as unobserved (0) in that case.
                buffered_single_chunk = (
                    status_label == "ok"
                    and delta_chunks == 1
                    and (first_delta_tool_only or comp_tok >= 8)
                )
                if buffered_single_chunk:
                    ttft_ms = 0
                elif ttft_ms == 0 and status_label == "ok" and comp_tok == 0:
                    ttft_ms = latency_ms

                charged = 0 if status_label == "error" else compute_credits(prompt_tok, cached_tok, comp_tok, rates)
                remaining_after_settle: int | None = None
                settle_err = ""
                try:
                    remaining_after_settle = await asyncio.wait_for(
                        state.db.settle_credits_and_log(
                            request_id=req_id,
                            node_id=state.settings.gateway_node_id,
                            worker_id=worker_id,
                            account_id=key_ctx["account_id"],
                            device_id_hash=key_ctx["device_id_hash"],
                            key_id=key_ctx["key_id"],
                            profile_id=eff.profile_id,
                            requested_model=requested_model,
                            prompt_tokens=prompt_tok,
                            cached_tokens=cached_tok,
                            completion_tokens=comp_tok,
                            credits_reserved=eff.estimated_reserve_credits,
                            credits_charged=charged,
                            thinking_requested=eff.thinking_requested,
                            thinking_applied=eff.thinking_applied,
                            max_tokens_applied=eff.effective_max_tokens,
                            status=status_label,
                            http_status=200 if status_label != "error" else 502,
                            ttft_ms=ttft_ms,
                            latency_ms=latency_ms,
                            error_code=stream_err_code,
                            error_message=stream_err_msg,
                            concurrency_at_start=concurrency_at_start,
                            active_ctx_at_start=active_ctx_at_start,
                        ),
                        timeout=10.0,
                    )
                except Exception as exc:
                    settle_err = f"settle_failed:{type(exc).__name__}:{exc}"[:240]
                    logger.exception(
                        "Failed to settle stream request %s (account=%s, reserved=%s)",
                        req_id,
                        key_ctx["account_id"],
                        eff.estimated_reserve_credits,
                    )
                finally:
                    try:
                        await asyncio.wait_for(
                            state.redis.release_slot(
                                req_id=req_id,
                                worker_id=worker_id,
                                profile_id=eff.profile_id,
                                key_id=key_ctx["key_id"],
                            ),
                            timeout=5.0,
                        )
                    except Exception:
                        logger.exception("Failed to release Redis slot for stream request %s", req_id)

                log_event(
                    "chat.done",
                    request_id=req_id,
                    node_id=state.settings.gateway_node_id,
                    worker_id=worker_id,
                    account_id=key_ctx["account_id"],
                    key_prefix=key_ctx["key_prefix"],
                    profile_id=eff.profile_id,
                    requested_model=requested_model,
                    stream=True,
                    prompt_tokens=prompt_tok,
                    cached_tokens=cached_tok,
                    completion_tokens=comp_tok,
                    credits_reserved=eff.estimated_reserve_credits,
                    credits_charged=charged,
                    credits_remaining=remaining_after_settle,
                    usage_seen=usage_seen,
                    done_seen=done_seen,
                    delta_chunks=delta_chunks,
                    status="error" if settle_err else status_label,
                    http_status=200 if (status_label != "error" and not settle_err) else 502,
                    ttft_ms=ttft_ms,
                    latency_ms=latency_ms,
                    error_code=stream_err_code or ("settle_failed" if settle_err else None),
                    error_message=stream_err_msg or settle_err or None,
                )

    return StreamingResponse(
        sse_generator(),
        status_code=200,
        media_type=up.headers.get("content-type", "text/event-stream"),
        headers={**resp_headers, "Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
