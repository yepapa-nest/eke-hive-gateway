from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app.audit_log import log_event
from app.policy import allowed_thinking_levels, min_thinking_level, normalize_thinking_level
from app.proxy import GatewayState, authenticate_api_key, handle_chat_completions
from app.security import extract_client_ip, verify_google_id_token, verify_issue_hmac

router = APIRouter(prefix="/v1", tags=["v1"])


class KeyIssueRequest(BaseModel):
    device_id: str = Field(..., min_length=4, max_length=256)
    platform: str = Field(default="unknown", max_length=32)
    app_version: str = Field(default="", max_length=32)
    pubkey_fingerprint: str = Field(default="", max_length=64)
    google_id_token: str | None = Field(default=None)
    label: str = Field(default="", max_length=64)


def _client_ip(request: Request, trust_proxy_headers: bool = True) -> str:
    return extract_client_ip(request, trust_proxy_headers=trust_proxy_headers)


@router.get("/models")
async def list_models(request: Request):
    state: GatewayState = request.app.state.gw
    # Optional auth check if Bearer is provided; allow OpenAI clients to inspect models with valid key
    try:
        await authenticate_api_key(request, state)
    except HTTPException as exc:
        return JSONResponse(status_code=exc.status_code, content=exc.detail)

    profiles = await state.get_profiles()
    runtime_settings = await state.get_runtime_settings()
    global_max_lv = normalize_thinking_level(runtime_settings.get("max_thinking_level")) or "high"
    now = int(time.time())
    data = []
    for p in profiles:
        if not p.get("enabled"):
            continue
        eff_max_lv = min_thinking_level(global_max_lv, p.get("max_thinking_level"))
        eff_def_lv = min_thinking_level(p.get("default_thinking_level"), eff_max_lv)
        data.append(
            {
                "id": p["profile_id"],
                "object": "model",
                "created": now,
                "owned_by": "eke-hive-gateway",
                "metadata": {
                    "display_name": p["display_name"],
                    "max_context_length": p["max_context_length"],
                    "max_tokens": p["max_tokens"],
                    "default_thinking_level": eff_def_lv,
                    "max_thinking_level": eff_max_lv,
                    "reasoning_efforts": allowed_thinking_levels(eff_max_lv),
                },
            }
        )
    return {"object": "list", "data": data}


@router.post("/chat/completions")
async def chat_completions(request: Request):
    state: GatewayState = request.app.state.gw
    return await handle_chat_completions(request, state)


@router.post("/keys/issue")
async def issue_key(request: Request):
    """Issue or re-issue an anonymous client API key bound to device_id (+ optional Google sub hash)."""
    state: GatewayState = request.app.state.gw
    settings = state.settings
    runtime_settings = await state.get_runtime_settings()
    ip = _client_ip(request, trust_proxy_headers=settings.trust_proxy_headers)

    if not runtime_settings.get("key_issue_enabled", True):
        log_event("keys.issue", request_id=getattr(request.state, "req_id", None), client_ip=ip, status="rejected", http_status=503, error_code="issuance_disabled")
        return JSONResponse(
            status_code=503,
            content={"error": {"message": "Key issuance is temporarily paused by administrator.", "type": "server_error", "code": "issuance_disabled"}},
        )

    # IP Rate Limit via Redis
    rl_ok, _ = await state.redis.check_rate_limit(f"issue_ip:{ip}", settings.key_issue_rate_limit_per_min, 60)
    if not rl_ok:
        log_event("keys.issue", request_id=getattr(request.state, "req_id", None), client_ip=ip, status="rate_limited", http_status=429, error_code="issue_rate_limited")
        return JSONResponse(
            status_code=429,
            content={"error": {"message": "Too many key issuance requests from this IP.", "type": "rate_limit_error", "code": "issue_rate_limited"}},
        )

    body_bytes = await request.body()

    # HMAC-SHA256 verification (1st-stage client authentication)
    if settings.key_issue_require_hmac:
        ts = request.headers.get("x-issue-timestamp")
        sig = request.headers.get("x-issue-signature")
        if not verify_issue_hmac(settings.key_issue_hmac_secret, ts, body_bytes, sig):
            log_event("keys.issue", request_id=getattr(request.state, "req_id", None), client_ip=ip, status="rejected", http_status=401, error_code="invalid_issue_signature")
            return JSONResponse(
                status_code=401,
                content={"error": {"message": "Invalid or expired issuance HMAC signature.", "type": "authentication_error", "code": "invalid_issue_signature"}},
            )

    try:
        payload = KeyIssueRequest.model_validate_json(body_bytes)
    except Exception as exc:
        log_event("keys.issue", request_id=getattr(request.state, "req_id", None), client_ip=ip, status="rejected", http_status=400, error_code="invalid_payload", error_message=str(exc)[:200])
        return JSONResponse(
            status_code=400,
            content={"error": {"message": f"Invalid request payload: {exc}", "type": "invalid_request_error"}},
        )

    google_sub: str | None = None
    if payload.google_id_token:
        try:
            google_sub = await verify_google_id_token(
                payload.google_id_token,
                settings.google_client_id_list,
                http_client=state.http_client,
            )
        except HTTPException as exc:
            log_event("keys.issue", request_id=getattr(request.state, "req_id", None), client_ip=ip, status="rejected", http_status=exc.status_code, error_code="google_token_invalid")
            return JSONResponse(status_code=exc.status_code, content=exc.detail)
    elif runtime_settings.get("require_google_id", False):
        log_event("keys.issue", request_id=getattr(request.state, "req_id", None), client_ip=ip, status="rejected", http_status=400, error_code="google_id_required")
        return JSONResponse(
            status_code=400,
            content={"error": {"message": "google_id_token is required by current gateway policy.", "type": "invalid_request_error", "code": "google_id_required"}},
        )

    try:
        issued = await state.db.issue_key_for_client(
            raw_device_id=payload.device_id,
            platform=payload.platform,
            app_version=payload.app_version,
            pubkey_fingerprint=payload.pubkey_fingerprint,
            google_sub=google_sub,
            label=payload.label,
            runtime_settings=runtime_settings,
        )
    except PermissionError as exc:
        log_event("keys.issue", request_id=getattr(request.state, "req_id", None), client_ip=ip, platform=payload.platform, status="rejected", http_status=403, error_code=str(exc))
        return JSONResponse(
            status_code=403,
            content={"error": {"message": f"Issuance rejected: {exc}", "type": "permission_error", "code": str(exc)}},
        )
    except ValueError as exc:
        log_event("keys.issue", request_id=getattr(request.state, "req_id", None), client_ip=ip, platform=payload.platform, status="rate_limited", http_status=429, error_code=str(exc))
        return JSONResponse(
            status_code=429,
            content={"error": {"message": f"Issuance limit reached: {exc}", "type": "rate_limit_error", "code": str(exc)}},
        )

    log_event(
        "keys.issue",
        request_id=getattr(request.state, "req_id", None),
        client_ip=ip,
        account_id=issued.get("account_id"),
        key_prefix=issued.get("key_prefix"),
        device_hint=issued.get("device_hint"),
        platform=payload.platform,
        app_version=payload.app_version,
        quota_credits=issued.get("quota_credits"),
        status="ok",
        http_status=200,
    )

    max_think_lv = normalize_thinking_level(runtime_settings.get("max_thinking_level")) or "high"
    return {
        **issued,
        "base_url": f"{settings.gateway_public_url.rstrip('/')}/v1",
        "limits": {
            "max_context_length": runtime_settings.get("max_context_length", 262_144),
            "max_thinking_level": max_think_lv,
            "reasoning_efforts": allowed_thinking_levels(max_think_lv),
            "credit_rates": runtime_settings.get("credit_rates"),
        },
    }


@router.get("/me")
async def get_me(request: Request):
    state: GatewayState = request.app.state.gw
    try:
        key_ctx = await authenticate_api_key(request, state)
    except HTTPException as exc:
        return JSONResponse(status_code=exc.status_code, content=exc.detail)

    runtime_settings = await state.get_runtime_settings()
    tickets = await state.db.list_account_tickets(key_ctx["account_id"])
    remaining = max(0, key_ctx["quota_credits"] - key_ctx["used_credits"] - key_ctx["reserved_credits"])
    acct_max_lv = min_thinking_level(
        runtime_settings.get("max_thinking_level", "high"),
        (key_ctx.get("override_json") or {}).get("max_thinking_level"),
    )
    return {
        "account_id": key_ctx["account_id"],
        "auth_provider": key_ctx["auth_provider"],
        "device_hint": key_ctx["device_hint"],
        "key_prefix": key_ctx["key_prefix"],
        "plan_tier": key_ctx["plan_tier"],
        "status": key_ctx["account_status"],
        "credits": {
            "quota": key_ctx["quota_credits"],
            "used": key_ctx["used_credits"],
            "reserved": key_ctx["reserved_credits"],
            "remaining": remaining,
            "rates": runtime_settings.get("credit_rates"),
        },
        "limits": {
            "max_context_length": min(
                int(runtime_settings.get("max_context_length", 262_144)),
                int((key_ctx.get("override_json") or {}).get("max_context_length") or 999_999_999),
            ),
            "max_thinking_level": acct_max_lv,
            "reasoning_efforts": allowed_thinking_levels(acct_max_lv),
        },
        "tickets": [t for t in tickets if t["status"] == "available"],
        "reset_at": key_ctx["reset_at"],
    }


@router.post("/tickets/{ticket_id}/redeem")
async def redeem_ticket(ticket_id: str, request: Request):
    state: GatewayState = request.app.state.gw
    try:
        key_ctx = await authenticate_api_key(request, state)
    except HTTPException as exc:
        return JSONResponse(status_code=exc.status_code, content=exc.detail)

    res = await state.db.redeem_ticket(key_ctx["account_id"], ticket_id)
    if res is None:
        log_event("ticket.redeem", request_id=getattr(request.state, "req_id", None), account_id=key_ctx["account_id"], ticket_id=ticket_id, status="rejected", http_status=404, error_code="ticket_unavailable")
        return JSONResponse(
            status_code=404,
            content={"error": {"message": "Ticket not found, expired, or already redeemed.", "type": "invalid_request_error", "code": "ticket_unavailable"}},
        )
    log_event("ticket.redeem", request_id=getattr(request.state, "req_id", None), account_id=key_ctx["account_id"], ticket_id=ticket_id, mode=res.get("mode"), credit_amount=res.get("credit_amount"), status="ok", http_status=200)
    return {"ok": True, **res}


@router.delete("/me")
async def delete_me(request: Request):
    state: GatewayState = request.app.state.gw
    try:
        key_ctx = await authenticate_api_key(request, state)
    except HTTPException as exc:
        return JSONResponse(status_code=exc.status_code, content=exc.detail)

    ok = await state.db.delete_account_permanently(key_ctx["account_id"])
    log_event("account.delete", request_id=getattr(request.state, "req_id", None), account_id=key_ctx["account_id"], status="ok" if ok else "error", http_status=200)
    return {"ok": ok, "account_id": key_ctx["account_id"], "status": "deleted"}
