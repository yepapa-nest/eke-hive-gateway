from __future__ import annotations

import asyncio
import hashlib
import hmac
import secrets
import time
from typing import Any, Mapping

import httpx
import jwt
from fastapi import HTTPException, Request

from app.config import Settings

_JWKS_CACHE: dict[str, Any] = {"keys": [], "fetched_at": 0.0}
_JWKS_LOCK = asyncio.Lock()
_GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs"


def hash_identity(pepper: str, namespace: str, raw: str) -> str:
    """One-way salted SHA-256 hash so no raw device ID or Google sub is stored."""
    payload = f"{pepper}:{namespace}:{raw.strip()}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def generate_api_key() -> tuple[str, str, str]:
    """Return (raw_key, key_hash, key_prefix)."""
    token = secrets.token_urlsafe(32)
    raw = f"ehg_live_{token}"
    return raw, hash_api_key(raw), raw[:16]


def generate_id(prefix: str, nbytes: int = 12) -> str:
    return f"{prefix}_{secrets.token_hex(nbytes)}"


def sign_issue_request(secret: str, timestamp: str, body_bytes: bytes) -> str:
    msg = timestamp.encode("utf-8") + b"." + body_bytes
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def verify_issue_hmac(secret: str, timestamp: str | None, body_bytes: bytes, signature: str | None, max_skew_s: int = 300) -> bool:
    if not secret or not timestamp or not signature:
        return False
    try:
        ts_int = int(timestamp)
    except ValueError:
        return False
    if abs(int(time.time()) - ts_int) > max_skew_s:
        return False
    expected = sign_issue_request(secret, timestamp, body_bytes)
    return hmac.compare_digest(expected, signature.strip().lower())


def extract_client_ip_from_headers(
    headers: Mapping[str, str],
    peer_ip: str | None,
    trust_proxy_headers: bool = True,
) -> str:
    """Resolve client IP without trusting client-spoofed leftmost X-Forwarded-For values.

    When behind a trusted reverse proxy (e.g. nginx with `proxy_set_header X-Real-IP $remote_addr`
    and `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for`), `X-Real-IP` and the
    rightmost entry of `X-Forwarded-For` are appended by the proxy and cannot be spoofed by clients.
    """
    if trust_proxy_headers:
        cf_ip = (headers.get("cf-connecting-ip") or "").strip()
        if cf_ip:
            return cf_ip
        real_ip = (headers.get("x-real-ip") or "").strip()
        if real_ip:
            return real_ip
        xff = (headers.get("x-forwarded-for") or "").strip()
        if xff:
            parts = [p.strip() for p in xff.split(",") if p.strip()]
            if parts:
                return parts[-1]
    return peer_ip or "unknown"


def extract_client_ip(request: Request, trust_proxy_headers: bool = True) -> str:
    peer = request.client.host if request.client else None
    return extract_client_ip_from_headers(request.headers, peer, trust_proxy_headers=trust_proxy_headers)


async def _fetch_google_jwks(http_client: httpx.AsyncClient | None = None, force: bool = False) -> list[dict[str, Any]]:
    now = time.time()
    if not force and _JWKS_CACHE["keys"] and (now - _JWKS_CACHE["fetched_at"]) <= 3600:
        return _JWKS_CACHE["keys"]
    async with _JWKS_LOCK:
        now = time.time()
        if not force and _JWKS_CACHE["keys"] and (now - _JWKS_CACHE["fetched_at"]) <= 3600:
            return _JWKS_CACHE["keys"]
        if http_client is not None:
            resp = await http_client.get(_GOOGLE_JWKS_URL, timeout=8.0)
            resp.raise_for_status()
            data = resp.json()
        else:
            async with httpx.AsyncClient(timeout=8.0) as client:
                resp = await client.get(_GOOGLE_JWKS_URL)
                resp.raise_for_status()
                data = resp.json()
        _JWKS_CACHE["keys"] = data.get("keys", [])
        _JWKS_CACHE["fetched_at"] = time.time()
        return _JWKS_CACHE["keys"]


async def verify_google_id_token(
    id_token: str,
    allowed_client_ids: list[str],
    http_client: httpx.AsyncClient | None = None,
) -> str:
    """Verify Google ID token signature & claims, returning ONLY the opaque `sub` (no email/PII)."""
    keys = await _fetch_google_jwks(http_client=http_client, force=False)

    try:
        header = jwt.get_unverified_header(id_token)
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=401,
            detail={"error": {"message": f"invalid google_id_token header: {exc}", "type": "invalid_request_error"}},
        ) from exc

    kid = header.get("kid")
    jwk_dict = next((k for k in keys if k.get("kid") == kid), None)
    if jwk_dict is None:
        keys = await _fetch_google_jwks(http_client=http_client, force=True)
        jwk_dict = next((k for k in keys if k.get("kid") == kid), None)
        if jwk_dict is None:
            raise HTTPException(
                status_code=401,
                detail={"error": {"message": "unknown Google signing key", "type": "invalid_request_error"}},
            )

    public_key = jwt.algorithms.RSAAlgorithm.from_jwk(jwk_dict)
    options = {"verify_aud": bool(allowed_client_ids)}
    try:
        claims = jwt.decode(
            id_token,
            key=public_key,
            algorithms=["RS256"],
            audience=allowed_client_ids if allowed_client_ids else None,
            options=options,
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=401,
            detail={"error": {"message": f"google_id_token verification failed: {exc}", "type": "invalid_request_error"}},
        ) from exc

    iss = claims.get("iss")
    if iss not in ("accounts.google.com", "https://accounts.google.com"):
        raise HTTPException(
            status_code=401,
            detail={"error": {"message": "invalid Google token issuer", "type": "invalid_request_error"}},
        )

    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub.strip():
        raise HTTPException(
            status_code=401,
            detail={"error": {"message": "missing sub claim in google_id_token", "type": "invalid_request_error"}},
        )
    return sub.strip()


def extract_bearer_token(request: Request) -> str | None:
    auth = request.headers.get("authorization") or ""
    if auth.lower().startswith("bearer "):
        tok = auth[7:].strip()
        if tok:
            return tok
    api_key = request.headers.get("x-api-key") or ""
    return api_key.strip() or None


def verify_admin_request(request: Request, settings: Settings) -> str:
    """Verify admin identity via reverse-proxy email header (e.g. oauth2-proxy) or internal token."""
    internal_hdr = request.headers.get("x-admin-token") or ""
    if settings.admin_internal_token and internal_hdr and hmac.compare_digest(internal_hdr, settings.admin_internal_token):
        allowed = sorted(settings.admin_allowed_email_set)
        return allowed[0] if allowed else "internal-token"

    if settings.admin_trust_proxy_email and settings.admin_allowed_email_set:
        email = (
            request.headers.get("x-forwarded-email")
            or request.headers.get("x-auth-request-email")
            or ""
        ).strip().lower()
        if email and email in settings.admin_allowed_email_set:
            return email

    raise HTTPException(
        status_code=403,
        detail={"error": {"message": "admin authorization required", "type": "permission_error"}},
    )
