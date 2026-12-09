from __future__ import annotations

import hmac
import secrets
import time
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app.attestation import (
    AttestationError,
    b64url_decode,
    b64url_encode,
    query_apple_devicecheck_bit0,
    update_apple_devicecheck_bits,
    verify_android_key_attestation,
    verify_ios_app_attest,
)
from app.audit_log import log_event
from app.policy import allowed_thinking_levels, min_thinking_level, normalize_thinking_level
from app.proxy import GatewayState, authenticate_api_key, handle_chat_completions
from app.security import extract_client_ip, generate_id, verify_google_id_token, verify_issue_hmac

router = APIRouter(prefix="/v1", tags=["v1"])


class KeyChallengeRequest(BaseModel):
    platform: Literal["android", "ios"]
    device_id: str = Field(..., min_length=4, max_length=256)


class AttestationAndroidPayload(BaseModel):
    cert_chain: list[str] = Field(..., min_length=2, max_length=12)
    key_alias_sig: str = Field(..., min_length=16, max_length=4096)


class AttestationIosPayload(BaseModel):
    key_id: str = Field(..., min_length=16, max_length=256)
    attestation_object: str = Field(..., min_length=32, max_length=65536)
    device_check_token: str | None = Field(default=None, max_length=16384)


class AttestationPayload(BaseModel):
    type: Literal["android_key_attestation", "ios_app_attest"]
    challenge_id: str = Field(..., min_length=8, max_length=128)
    nonce: str = Field(..., min_length=16, max_length=128)
    android: AttestationAndroidPayload | None = Field(default=None)
    ios: AttestationIosPayload | None = Field(default=None)


class KeyIssueRequest(BaseModel):
    device_id: str = Field(..., min_length=4, max_length=256)
    platform: str = Field(default="unknown", max_length=32)
    app_version: str = Field(default="", max_length=32)
    pubkey_fingerprint: str = Field(default="", max_length=64)
    google_id_token: str | None = Field(default=None)
    label: str = Field(default="", max_length=64)
    attestation: AttestationPayload | None = Field(default=None)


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


@router.post("/keys/challenge")
async def create_key_challenge(body: KeyChallengeRequest, request: Request):
    """Issue a one-time 32-byte CSPRNG challenge nonce for hardware-attested key issuance."""
    state: GatewayState = request.app.state.gw
    settings = state.settings
    runtime_settings = await state.get_runtime_settings()
    ip = _client_ip(request, trust_proxy_headers=settings.trust_proxy_headers)

    if not runtime_settings.get("key_issue_enabled", True):
        log_event("keys.challenge", request_id=getattr(request.state, "req_id", None), client_ip=ip, platform=body.platform, status="rejected", http_status=503, error_code="issuance_disabled")
        return JSONResponse(
            status_code=503,
            content={"error": {"message": "Key issuance is temporarily paused by administrator.", "type": "server_error", "code": "issuance_disabled"}},
        )

    rl_ok, _ = await state.redis.check_rate_limit(f"challenge_ip:{ip}", settings.key_issue_rate_limit_per_min, 60)
    if not rl_ok:
        log_event("keys.challenge", request_id=getattr(request.state, "req_id", None), client_ip=ip, platform=body.platform, status="rate_limited", http_status=429, error_code="challenge_rate_limited")
        return JSONResponse(
            status_code=429,
            content={"error": {"message": "Too many challenge requests from this IP.", "type": "rate_limit_error", "code": "challenge_rate_limited"}},
        )

    ttl_s = max(30, int(settings.attestation_challenge_ttl_s))
    challenge_id = generate_id("chg", 12)
    nonce = b64url_encode(secrets.token_bytes(32))
    await state.redis.create_attestation_challenge(
        challenge_id,
        {"platform": body.platform, "device_id": body.device_id, "nonce": nonce},
        ttl_s=ttl_s,
    )
    log_event("keys.challenge", request_id=getattr(request.state, "req_id", None), client_ip=ip, platform=body.platform, status="ok", http_status=200)
    return {"challenge_id": challenge_id, "nonce": nonce, "expires_in": ttl_s}


@router.post("/keys/issue")
async def issue_key(request: Request):
    """Issue or re-issue an anonymous client API key via hardware attestation or HMAC-SHA256."""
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

    try:
        payload = KeyIssueRequest.model_validate_json(body_bytes)
    except Exception as exc:
        # Preserve 401 when unauthenticated garbage is sent while HMAC is required without attestation
        if settings.key_issue_require_hmac:
            ts = request.headers.get("x-issue-timestamp")
            sig = request.headers.get("x-issue-signature")
            if not verify_issue_hmac(settings.key_issue_hmac_secret, ts, body_bytes, sig):
                log_event("keys.issue", request_id=getattr(request.state, "req_id", None), client_ip=ip, status="rejected", http_status=401, error_code="invalid_issue_signature")
                return JSONResponse(
                    status_code=401,
                    content={"error": {"message": "Invalid or expired issuance HMAC signature.", "type": "authentication_error", "code": "invalid_issue_signature"}},
                )
        log_event("keys.issue", request_id=getattr(request.state, "req_id", None), client_ip=ip, status="rejected", http_status=400, error_code="invalid_payload", error_message=str(exc)[:200])
        return JSONResponse(
            status_code=400,
            content={"error": {"message": f"Invalid request payload: {exc}", "type": "invalid_request_error"}},
        )

    attestation_verified = False
    integrity_level = "unverified"
    force_zero_grant = False
    ios_devicecheck_token: str | None = None
    effective_pubkey_fp = payload.pubkey_fingerprint

    if payload.attestation is not None:
        att = payload.attestation
        att_mode = str(runtime_settings.get("attestation_mode", "strict")).strip().lower()
        if att_mode not in ("strict", "warn", "off"):
            att_mode = "strict"

        # Atomically consume one-time challenge (GETDEL) to prevent replay
        stored_chg = await state.redis.consume_attestation_challenge(att.challenge_id)
        if stored_chg is None:
            log_event("keys.issue", request_id=getattr(request.state, "req_id", None), client_ip=ip, platform=payload.platform, status="rejected", http_status=401, error_code="attestation_challenge_invalid")
            return JSONResponse(
                status_code=401,
                content={"error": {"message": "Attestation challenge is missing, expired, or already used.", "type": "authentication_error", "code": "attestation_challenge_invalid"}},
            )

        if (
            not hmac.compare_digest(str(stored_chg.get("nonce", "")), att.nonce)
            or str(stored_chg.get("platform", "")) != payload.platform
            or not hmac.compare_digest(str(stored_chg.get("device_id", "")), payload.device_id)
        ):
            log_event("keys.issue", request_id=getattr(request.state, "req_id", None), client_ip=ip, platform=payload.platform, status="rejected", http_status=401, error_code="attestation_challenge_mismatch")
            return JSONResponse(
                status_code=401,
                content={"error": {"message": "Attestation challenge does not match nonce, platform, or device_id.", "type": "authentication_error", "code": "attestation_challenge_mismatch"}},
            )

        if (att.type == "android_key_attestation" and payload.platform != "android") or (
            att.type == "ios_app_attest" and payload.platform != "ios"
        ):
            log_event("keys.issue", request_id=getattr(request.state, "req_id", None), client_ip=ip, platform=payload.platform, status="rejected", http_status=400, error_code="attestation_type_mismatch")
            return JSONResponse(
                status_code=400,
                content={"error": {"message": "Attestation type does not match platform.", "type": "invalid_request_error", "code": "attestation_type_mismatch"}},
            )

        if att_mode == "off":
            integrity_level = "attestation_off"
        else:
            try:
                raw_nonce = b64url_decode(att.nonce)
                if att.type == "android_key_attestation":
                    if att.android is None:
                        raise AttestationError("missing_android_attestation", "Missing android attestation payload.")
                    att_res = verify_android_key_attestation(
                        cert_chain_b64=att.android.cert_chain,
                        key_alias_sig_b64=att.android.key_alias_sig,
                        nonce_bytes=raw_nonce,
                        allowed_packages=settings.android_allowed_package_set,
                        allowed_cert_sha256=settings.android_allowed_cert_sha256_set,
                        allow_unlocked_bootloader=settings.attestation_allow_unlocked_bootloader,
                        trusted_roots=getattr(state, "android_attestation_roots", None),
                    )
                else:
                    if att.ios is None:
                        raise AttestationError("missing_ios_attestation", "Missing ios attestation payload.")
                    att_res = verify_ios_app_attest(
                        key_id_b64=att.ios.key_id,
                        attestation_object_b64=att.ios.attestation_object,
                        nonce_bytes=raw_nonce,
                        allowed_app_ids=settings.ios_allowed_app_id_set,
                        allow_dev_attest=settings.ios_allow_dev_attest,
                        trusted_roots=getattr(state, "ios_attestation_roots", None),
                    )
                    if att.ios.device_check_token and settings.apple_devicecheck_configured:
                        ios_devicecheck_token = att.ios.device_check_token
                        bit0_claimed = await query_apple_devicecheck_bit0(
                            device_token=ios_devicecheck_token,
                            key_path=settings.apple_devicecheck_key_path,
                            team_id=settings.apple_team_id,
                            key_id=settings.apple_key_id,
                            use_sandbox=settings.apple_devicecheck_use_sandbox,
                            http_client=state.http_client,
                        )
                        if bit0_claimed:
                            force_zero_grant = True

                attestation_verified = True
                integrity_level = att_res.integrity_level
                if not effective_pubkey_fp and att_res.key_fingerprint:
                    effective_pubkey_fp = att_res.key_fingerprint[:64]
            except AttestationError as exc:
                if att_mode == "strict":
                    log_event(
                        "keys.issue",
                        request_id=getattr(request.state, "req_id", None),
                        client_ip=ip,
                        platform=payload.platform,
                        status="rejected",
                        http_status=403,
                        error_code=exc.code,
                        error_message=exc.message[:200],
                    )
                    return JSONResponse(
                        status_code=403,
                        content={"error": {"message": exc.message, "type": "permission_error", "code": exc.code}},
                    )
                # warn mode: log failure but allow issuance
                integrity_level = "attestation_warn"
                log_event(
                    "keys.attestation_warn",
                    request_id=getattr(request.state, "req_id", None),
                    client_ip=ip,
                    platform=payload.platform,
                    status="warn",
                    http_status=200,
                    error_code=exc.code,
                    error_message=exc.message[:200],
                )
    else:
        # Legacy HMAC-SHA256 verification path (100% backward compatible when attestation is omitted)
        if settings.key_issue_require_hmac:
            ts = request.headers.get("x-issue-timestamp")
            sig = request.headers.get("x-issue-signature")
            if not verify_issue_hmac(settings.key_issue_hmac_secret, ts, body_bytes, sig):
                log_event("keys.issue", request_id=getattr(request.state, "req_id", None), client_ip=ip, status="rejected", http_status=401, error_code="invalid_issue_signature")
                return JSONResponse(
                    status_code=401,
                    content={"error": {"message": "Invalid or expired issuance HMAC signature.", "type": "authentication_error", "code": "invalid_issue_signature"}},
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

    # Daily per-IP cap on brand-new account creation (does not limit re-issuance for existing accounts)
    if settings.key_issue_daily_new_accounts_per_ip > 0:
        has_existing = await state.db.has_existing_active_account(payload.device_id, google_sub)
        if not has_existing:
            day_key = time.strftime("%Y%m%d", time.gmtime())
            daily_ok, _ = await state.redis.check_rate_limit(
                f"issue_new_ip:{ip}:{day_key}",
                settings.key_issue_daily_new_accounts_per_ip,
                86400,
            )
            if not daily_ok:
                log_event("keys.issue", request_id=getattr(request.state, "req_id", None), client_ip=ip, platform=payload.platform, status="rate_limited", http_status=429, error_code="daily_new_account_limit_exceeded")
                return JSONResponse(
                    status_code=429,
                    content={"error": {"message": "Daily new account issuance limit reached for this IP.", "type": "rate_limit_error", "code": "daily_new_account_limit_exceeded"}},
                )

    try:
        issued = await state.db.issue_key_for_client(
            raw_device_id=payload.device_id,
            platform=payload.platform,
            app_version=payload.app_version,
            pubkey_fingerprint=effective_pubkey_fp,
            google_sub=google_sub,
            label=payload.label,
            runtime_settings=runtime_settings,
            integrity_level=integrity_level,
            force_zero_grant=force_zero_grant,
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

    # Mark iOS DeviceCheck bit0=True after granting initial free credits
    if (
        ios_devicecheck_token
        and attestation_verified
        and issued.get("is_new_account")
        and int(issued.get("quota_credits") or 0) > 0
        and settings.apple_devicecheck_configured
    ):
        await update_apple_devicecheck_bits(
            device_token=ios_devicecheck_token,
            key_path=settings.apple_devicecheck_key_path,
            team_id=settings.apple_team_id,
            key_id=settings.apple_key_id,
            bit0=True,
            bit1=False,
            use_sandbox=settings.apple_devicecheck_use_sandbox,
            http_client=state.http_client,
        )

    profiles = await state.get_profiles()
    enabled_pids = [p["profile_id"] for p in profiles if p.get("enabled")]
    cfg_default = str(runtime_settings.get("default_profile_id") or "qwen4-assistant")
    default_model = cfg_default if cfg_default in enabled_pids else (enabled_pids[0] if enabled_pids else cfg_default)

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
        attestation_verified=attestation_verified,
        integrity_level=integrity_level,
        status="ok",
        http_status=200,
    )

    max_think_lv = normalize_thinking_level(runtime_settings.get("max_thinking_level")) or "high"
    return {
        **issued,
        "default_model": default_model,
        "attestation_verified": attestation_verified,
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
