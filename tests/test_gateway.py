from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import subprocess
import time
import uuid
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from httpx import ASGITransport

from app.config import Settings
from app.main import AuditLogMiddleware, create_app
from app.policy import apply_request_policy, compute_credits, estimate_prompt_tokens
from app.proxy import GatewayState, _rendezvous_rank, _slot_rejection_response, extract_sticky_key
from app.redis_store import RedisStore
from app.schema import DEFAULT_RUNTIME_SETTINGS
from app.security import (
    extract_client_ip_from_headers,
    hash_identity,
    sign_issue_request,
    verify_issue_hmac,
)

RUN_INTEGRATION = os.getenv("EHG_RUN_INTEGRATION_TESTS") == "1"
TEST_ADMIN_EMAIL = "admin@example.com"
TEST_PEPPER = "test-pepper-0123456789abcdef0123456789abcdef"
TEST_HMAC_SECRET = "test-hmac-0123456789abcdef0123456789abcdef"


def _make_integration_settings(tmp_path) -> Settings:
    """Build isolated Settings for integration tests using explicit env vars or local .env DB/Redis."""
    base = Settings()
    return Settings(
        _env_file=None,
        database_url=os.getenv("DATABASE_URL", base.database_url),
        redis_url=os.getenv("REDIS_URL", base.redis_url),
        gateway_node_id="test-node-1",
        gateway_public_url="https://gateway.example.com",
        default_upstream_url="http://127.0.0.1:8001",
        default_worker_id="worker-test-1",
        default_worker_name="Test Worker",
        identity_pepper=TEST_PEPPER,
        key_issue_hmac_secret=TEST_HMAC_SECRET,
        key_issue_require_hmac=True,
        admin_allowed_email=TEST_ADMIN_EMAIL,
        admin_trust_proxy_email=True,
        admin_internal_token="test-admin-token-0123456789abcdef",
        log_dir=str(tmp_path / "logs"),
    )


def test_policy_clamping_and_credit_math():
    profile = {
        "profile_id": "qwen4-assistant",
        "upstream_model": "qwen4-35b-a3b",
        "max_context_length": 262_144,
        "max_tokens": 32_768,
        "max_thinking_tokens": 16_384,
        "default_thinking_level": "high",
        "max_thinking_level": "high",
        "priority": 0,
        "hanja_filter": True,
        "max_concurrent": 10,
    }
    rs = {
        "max_context_length": 262_144,
        "max_thinking_level": "high",
        "credit_rates": {"uncached_input": 1.0, "cached_input": 0.0, "output": 1.0},
        "concurrency_limits": {"min_reserve_output_tokens": 128},
    }

    # 1) xhigh request -> clamped to high; max_tokens 99999 -> clamped to 32768; client priority stripped
    body = {
        "model": "qwen4-assistant",
        "messages": [{"role": "user", "content": "Hello"}],
        "reasoning_effort": "xhigh",
        "max_tokens": 99999,
        "priority": -99,
    }
    eff, err = apply_request_policy(body, profile, rs, {}, available_credits=30_000_000, quota_credits=30_000_000)
    assert err is None
    assert eff is not None
    assert eff.thinking_requested == "xhigh"
    assert eff.thinking_applied == "high"
    assert eff.thinking_clamped is True
    assert eff.effective_max_tokens == 32_768
    assert eff.max_tokens_clamped is True
    assert eff.effective_max_thinking_tokens == 16_384
    assert eff.transformed_body["reasoning_effort"] == "high"
    assert eff.transformed_body["priority"] == 0
    assert "hanja_filter" not in eff.transformed_body

    # 1b) none / off / low / medium canonicalization
    eff_none, err_none = apply_request_policy(
        {"model": "qwen4-assistant", "messages": [{"role": "user", "content": "Hi"}], "reasoning_effort": "off"},
        profile,
        rs,
        {},
        available_credits=30_000_000,
        quota_credits=30_000_000,
    )
    assert err_none is None and eff_none is not None
    assert eff_none.thinking_applied == "none"
    assert eff_none.transformed_body["reasoning_effort"] == "none"
    assert eff_none.transformed_body["chat_template_kwargs"]["enable_thinking"] is False
    assert eff_none.effective_max_thinking_tokens == 0

    eff_low, err_low = apply_request_policy(
        {"model": "qwen4-assistant", "messages": [{"role": "user", "content": "Hi"}], "reasoning_effort": "low"},
        profile,
        rs,
        {},
        available_credits=30_000_000,
        quota_credits=30_000_000,
    )
    assert err_low is None and eff_low is not None
    assert eff_low.thinking_applied == "low"
    assert eff_low.transformed_body["reasoning_effort"] == "low"
    assert eff_low.transformed_body["chat_template_kwargs"]["enable_thinking"] is True

    # Profile with hanja_filter=False explicitly passes hanja_filter=False
    dev_profile = {**profile, "profile_id": "qwen4-dev", "hanja_filter": False}
    eff_dev, err_dev = apply_request_policy(body, dev_profile, rs, {}, available_credits=30_000_000, quota_credits=30_000_000)
    assert err_dev is None and eff_dev is not None
    assert eff_dev.transformed_body.get("hanja_filter") is False

    # 1c) Mode-separated sampling defaults: disabled leaves fields untouched; enabled fills omitted fields without overriding explicit client params
    assert "temperature" not in eff_none.transformed_body
    assert "presence_penalty" not in eff_none.transformed_body
    rs_msd_off = {**rs, "mode_sampling_defaults": {"enabled": False}}
    eff_msd_dis, err_msd_dis = apply_request_policy(
        {"model": "qwen4-assistant", "messages": [{"role": "user", "content": "Hi"}], "reasoning_effort": "none"},
        profile, rs_msd_off, {}, available_credits=30_000_000, quota_credits=30_000_000,
    )
    assert err_msd_dis is None and eff_msd_dis is not None
    assert "temperature" not in eff_msd_dis.transformed_body
    rs_msd = {
        **rs,
        "mode_sampling_defaults": {
            "enabled": True,
            "thinking": {"temperature": 1.0, "top_p": 0.95, "top_k": 20, "presence_penalty": 0.0},
            "non_thinking": {"temperature": 0.7, "top_p": 0.80, "top_k": 20, "presence_penalty": 1.5},
        },
    }
    eff_msd_off, err_msd_off = apply_request_policy(
        {"model": "qwen4-assistant", "messages": [{"role": "user", "content": "Hi"}], "reasoning_effort": "none"},
        profile, rs_msd, {}, available_credits=30_000_000, quota_credits=30_000_000,
    )
    assert err_msd_off is None and eff_msd_off is not None
    assert eff_msd_off.transformed_body["temperature"] == 0.7
    assert eff_msd_off.transformed_body["top_p"] == 0.80
    assert eff_msd_off.transformed_body["top_k"] == 20
    assert eff_msd_off.transformed_body["presence_penalty"] == 1.5

    eff_msd_on, err_msd_on = apply_request_policy(
        {"model": "qwen4-assistant", "messages": [{"role": "user", "content": "Hi"}], "reasoning_effort": "high", "temperature": 0.0},
        profile, rs_msd, {}, available_credits=30_000_000, quota_credits=30_000_000,
    )
    assert err_msd_on is None and eff_msd_on is not None
    assert eff_msd_on.transformed_body["temperature"] == 0.0  # explicit client param preserved
    assert eff_msd_on.transformed_body["top_p"] == 0.95
    assert eff_msd_on.transformed_body["top_k"] == 20
    assert eff_msd_on.transformed_body["presence_penalty"] == 0.0

    # 2) quota=0 -> 402
    eff2, err2 = apply_request_policy(body, profile, rs, {}, available_credits=0, quota_credits=0)
    assert eff2 is None
    assert err2 is not None and err2[0] == 402

    # 3) context > 256K -> 400 context_length_exceeded
    huge_body = {"model": "qwen4-assistant", "messages": [{"role": "user", "content": "A" * 1_000_000}]}
    eff3, err3 = apply_request_policy(huge_body, profile, rs, {}, available_credits=30_000_000, quota_credits=30_000_000)
    assert eff3 is None
    assert err3 is not None and err3[0] == 400 and err3[1] == "context_length_exceeded"

    # 3b) ASCII/JSON tool schema should not over-estimate by +50% (mixed with non-ASCII CJK text)
    tools_sample = [
        {
            "type": "function",
            "function": {
                "name": f"tool_{i}",
                "description": "Execute browser click or read DOM element by selector",
                "parameters": {"type": "object", "properties": {"selector": {"type": "string"}}, "required": ["selector"]},
            },
        }
        for i in range(25)
    ]
    cjk_greeting = "\uc548\ub155\ud558\uc138\uc694"
    est_tools = estimate_prompt_tokens({"messages": [{"role": "user", "content": cjk_greeting}], "tools": tools_sample})
    assert 1300 <= est_tools <= 2100

    # 3c) Resolution-aware image token estimation (PNG / JPEG / WebP headers vs remote fallback)
    import base64
    import struct

    def _fake_png(w: int, h: int) -> str:
        hdr = b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + struct.pack(">II", w, h) + b"\x08\x02\x00\x00\x00"
        return "data:image/png;base64," + base64.b64encode(hdr).decode("ascii")

    def _fake_jpeg(w: int, h: int) -> str:
        # SOI + APP0 dummy + SOF0 with (h, w)
        hdr = b"\xff\xd8\xff\xe0\x00\x04\x00\x00\xff\xc0\x00\x0b\x08" + struct.pack(">HH", h, w) + b"\x01\x01\x11\x00"
        return "data:image/jpeg;base64," + base64.b64encode(hdr).decode("ascii")

    def _fake_webp_vp8x(w: int, h: int) -> str:
        hdr = b"RIFF\x20\x00\x00\x00WEBPVP8X\x0a\x00\x00\x00\x00\x00\x00\x00" + (w - 1).to_bytes(3, "little") + (h - 1).to_bytes(3, "little")
        return "data:image/webp;base64," + base64.b64encode(hdr).decode("ascii")

    sample_prompt = "Please describe every visual element in this attached image clearly."
    base_txt = estimate_prompt_tokens({"messages": [{"role": "user", "content": sample_prompt}]})
    est_png_640 = estimate_prompt_tokens({"messages": [{"role": "user", "content": [{"type": "text", "text": sample_prompt}, {"type": "image_url", "image_url": {"url": _fake_png(640, 640)}}]}]})
    assert (est_png_640 - base_txt) == 402  # (640/32)^2 + 2

    est_jpg_1080 = estimate_prompt_tokens({"messages": [{"role": "user", "content": [{"type": "text", "text": sample_prompt}, {"type": "image_url", "image_url": {"url": _fake_jpeg(1080, 2400)}}]}]})
    assert (est_jpg_1080 - base_txt) == 2552  # 34*75 + 2

    est_webp_4k = estimate_prompt_tokens({"messages": [{"role": "user", "content": [{"type": "text", "text": sample_prompt}, {"type": "image_url", "image_url": {"url": _fake_webp_vp8x(4000, 3000)}}]}]})
    assert (est_webp_4k - base_txt) == 7933  # clamped to max_px=8,192,000

    est_remote = estimate_prompt_tokens({"messages": [{"role": "user", "content": [{"type": "text", "text": sample_prompt}, {"type": "image_url", "image_url": {"url": "https://example.com/a.jpg"}}]}]})
    assert (est_remote - base_txt) == 1024  # fallback 1024

    # 4) Credit math: cached tokens excluded (0.0x)
    charged = compute_credits(prompt_tokens=10_000, cached_tokens=8_000, completion_tokens=500, rates=rs["credit_rates"])
    assert charged == 2_500


def test_hmac_signing_and_hashing():
    secret = TEST_HMAC_SECRET
    ts = str(int(time.time()))
    body = b'{"device_id":"dev-1234"}'
    sig = sign_issue_request(secret, ts, body)
    assert verify_issue_hmac(secret, ts, body, sig) is True
    assert verify_issue_hmac(secret, ts, body + b"x", sig) is False
    assert verify_issue_hmac(secret, str(int(time.time()) - 999), body, sig) is False
    assert verify_issue_hmac("", ts, body, sig) is False

    h1 = hash_identity(TEST_PEPPER, "device", "dev-1234")
    assert "dev-1234" not in h1 and len(h1) == 64


def test_security_validation_and_client_ip_spoofing():
    # Missing secrets fail startup validation unless allow_insecure_defaults=True
    weak = Settings(_env_file=None)
    with pytest.raises(RuntimeError):
        weak.validate_security()

    # Placeholder secrets also fail
    placeholder = Settings(
        _env_file=None,
        identity_pepper="CHANGE_ME_1234567890",
        key_issue_hmac_secret="REPLACE_OK_1234567890",
        admin_allowed_email=TEST_ADMIN_EMAIL,
    )
    with pytest.raises(RuntimeError):
        placeholder.validate_security()

    # Strong secrets + admin email pass
    strong = Settings(
        _env_file=None,
        identity_pepper=TEST_PEPPER,
        key_issue_hmac_secret=TEST_HMAC_SECRET,
        admin_allowed_email="admin@example.com, ops@example.com",
    )
    strong.validate_security()
    assert strong.admin_allowed_email_set == {"admin@example.com", "ops@example.com"}

    # Client IP extraction must ignore client-spoofed leftmost X-Forwarded-For
    ip_xff = extract_client_ip_from_headers(
        {"x-forwarded-for": "1.2.3.4, 203.0.113.9"},
        peer_ip="127.0.0.1",
        trust_proxy_headers=True,
    )
    assert ip_xff == "203.0.113.9"

    ip_real = extract_client_ip_from_headers(
        {"x-forwarded-for": "1.2.3.4, 203.0.113.9", "x-real-ip": "198.51.100.7"},
        peer_ip="127.0.0.1",
        trust_proxy_headers=True,
    )
    assert ip_real == "198.51.100.7"

    ip_untrusted = extract_client_ip_from_headers(
        {"x-forwarded-for": "1.2.3.4", "x-real-ip": "198.51.100.7"},
        peer_ip="198.51.100.99",
        trust_proxy_headers=False,
    )
    assert ip_untrusted == "198.51.100.99"


@pytest.mark.asyncio
async def test_body_size_limit_middleware():
    mini = FastAPI()

    @mini.post("/echo")
    async def echo():
        return {"ok": True}

    mini.add_middleware(AuditLogMiddleware, node_id="test", max_body_bytes=64, trust_proxy_headers=False)
    async with httpx.AsyncClient(transport=ASGITransport(app=mini), base_url="http://testserver") as client:
        r_ok = await client.post("/echo", content=b"x" * 32)
        assert r_ok.status_code == 200
        r_big = await client.post("/echo", content=b"x" * 128)
        assert r_big.status_code == 413
        assert r_big.json()["error"]["code"] == "payload_too_large"


@pytest.mark.skipif(not RUN_INTEGRATION, reason="Set EHG_RUN_INTEGRATION_TESTS=1 to run Redis/PostgreSQL tests")
@pytest.mark.asyncio
async def test_redis_dual_concurrency_lua():
    base = Settings()
    redis_url = os.getenv("REDIS_URL", base.redis_url)
    rds = RedisStore(redis_url, slot_ttl_s=30)
    await rds.connect()
    wid = f"test-w-{uuid.uuid4().hex[:8]}"
    kid = f"test-k-{uuid.uuid4().hex[:8]}"
    try:
        ok1, _, w1, c1 = await rds.acquire_slot(
            req_id="r1", worker_id=wid, profile_id="p1", key_id=kid,
            est_ctx=150_000, worker_max=4, ctx_max=200_000, profile_max=4, key_max=2, global_max=10,
        )
        assert ok1 is True and w1 == 1 and c1 == 150_000

        ok2, r2, _, _ = await rds.acquire_slot(
            req_id="r2", worker_id=wid, profile_id="p1", key_id=kid,
            est_ctx=80_000, worker_max=4, ctx_max=200_000, profile_max=4, key_max=2, global_max=10,
        )
        assert ok2 is False and r2 == "active_context_budget"

        ok3, _, w3, c3 = await rds.acquire_slot(
            req_id="r3", worker_id=wid, profile_id="p1", key_id=kid,
            est_ctx=40_000, worker_max=4, ctx_max=200_000, profile_max=4, key_max=2, global_max=10,
        )
        assert ok3 is True and w3 == 2 and c3 == 190_000

        ok4, r4, _, _ = await rds.acquire_slot(
            req_id="r4", worker_id=wid, profile_id="p1", key_id=kid,
            est_ctx=100, worker_max=4, ctx_max=200_000, profile_max=4, key_max=2, global_max=10,
        )
        assert ok4 is False and r4 == "per_key_concurrency"
    finally:
        await rds.release_slot(req_id="r1", worker_id=wid, profile_id="p1", key_id=kid)
        await rds.release_slot(req_id="r3", worker_id=wid, profile_id="p1", key_id=kid)
        await rds.close()


@pytest.mark.skipif(not RUN_INTEGRATION, reason="Set EHG_RUN_INTEGRATION_TESTS=1 to run Redis/PostgreSQL tests")
@pytest.mark.asyncio
async def test_end_to_end_gateway_flow(tmp_path):
    cfg = _make_integration_settings(tmp_path)
    app = create_app(cfg)
    captured_upstream_bodies: list[dict] = []

    async def mock_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/health"):
            return httpx.Response(200, json={"ok": True, "state": "ready", "daemon": {"sessions": 1, "resident": 10240, "slots": 10240}})
        body = json.loads(req.content.decode("utf-8"))
        captured_upstream_bodies.append(body)
        if body.get("stream"):
            sse = (
                'data: {"id":"cmpl-1","choices":[{"index":0,"delta":{"content":"Hi"}}]}\n\n'
                'data: {"id":"cmpl-1","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],'
                '"usage":{"prompt_tokens":1000,"completion_tokens":200,"prompt_tokens_details":{"cached_tokens":700}}}\n\n'
                "data: [DONE]\n\n"
            )
            return httpx.Response(200, text=sse, headers={"content-type": "text/event-stream"})
        return httpx.Response(
            200,
            json={
                "id": "cmpl-2",
                "object": "chat.completion",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 5000, "completion_tokens": 300, "prompt_tokens_details": {"cached_tokens": 4000}},
            },
        )

    admin_hdrs = {"X-Forwarded-Email": TEST_ADMIN_EMAIL}
    dev_id = f"pytest-dev-{uuid.uuid4().hex[:12]}"
    created_account_id = None

    async with app.router.lifespan_context(app):
        await app.state.gw.http_client.aclose()
        app.state.gw.http_client = httpx.AsyncClient(transport=httpx.MockTransport(mock_handler))

        transport = ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # 1) Admin guard check (email & internal token)
            r_noauth = await client.get("/admin/api/me")
            assert r_noauth.status_code == 403
            r_wrong = await client.get("/admin/api/me", headers={"X-Forwarded-Email": "other@example.com"})
            assert r_wrong.status_code == 403
            r_ok = await client.get("/admin/api/me", headers=admin_hdrs)
            assert r_ok.status_code == 200 and r_ok.json()["email"] == TEST_ADMIN_EMAIL

            # 1b) Admin input validation rejects invalid worker URL & account status
            r_bad_w = await client.put(
                "/admin/api/workers/bad-w",
                headers=admin_hdrs,
                json={"name": "Bad", "upstream_url": "ftp://invalid"},
            )
            assert r_bad_w.status_code == 400

            # 1c) Admin SPA URL routes
            for spa_path in ("/admin", "/admin/overview", "/admin/policy", "/admin/identities", "/admin/workers", "/admin/ledger", "/admin/identities/acc_dummy"):
                r_spa = await client.get(spa_path, headers=admin_hdrs)
                assert r_spa.status_code == 200 and "text/html" in r_spa.headers.get("content-type", "")
            r_404 = await client.get("/admin/nonexistent-tab", headers=admin_hdrs)
            assert r_404.status_code == 404

            orig_policy = (await client.get("/admin/api/policy", headers=admin_hdrs)).json()["runtime_settings"]

            try:
                # 2) Set default_quota_credits = 0 (blocked by default)
                await client.put("/admin/api/policy", headers=admin_hdrs, json={"default_quota_credits": 0})

                issue_payload = json.dumps({"device_id": dev_id, "platform": "android", "app_version": "1.0.0"}).encode()
                ts = str(int(time.time()))
                sig = sign_issue_request(cfg.key_issue_hmac_secret, ts, issue_payload)
                r_issue = await client.post(
                    "/v1/keys/issue",
                    content=issue_payload,
                    headers={"Content-Type": "application/json", "X-Issue-Timestamp": ts, "X-Issue-Signature": sig},
                )
                assert r_issue.status_code == 200
                issued = r_issue.json()
                api_key = issued["api_key"]
                created_account_id = issued["account_id"]
                assert issued["quota_credits"] == 0

                # 3) Inference with quota=0 -> 402
                r_402 = await client.post(
                    "/v1/chat/completions",
                    headers={"Authorization": f"Bearer {api_key}"},
                    json={"model": "qwen4-assistant", "messages": [{"role": "user", "content": "test"}]},
                )
                assert r_402.status_code == 402

                # 4) Admin grants 30,000,000 credits to this anonymous account
                r_patch = await client.patch(
                    f"/admin/api/identities/{created_account_id}",
                    headers=admin_hdrs,
                    json={"quota_credits": 30_000_000},
                )
                assert r_patch.status_code == 200

                # Invalid status rejected
                r_bad_st = await client.patch(
                    f"/admin/api/identities/{created_account_id}",
                    headers=admin_hdrs,
                    json={"status": "not_a_status"},
                )
                assert r_bad_st.status_code == 400

                # 5) Non-stream request with xhigh -> clamped to high; cached=4000 excluded -> charged 1300
                r_chat = await client.post(
                    "/v1/chat/completions",
                    headers={"Authorization": f"Bearer {api_key}"},
                    json={
                        "model": "qwen4-assistant",
                        "messages": [{"role": "user", "content": "hello"}],
                        "reasoning_effort": "xhigh",
                        "max_tokens": 50000,
                    },
                )
                assert r_chat.status_code == 200
                assert r_chat.headers.get("X-Gateway-Thinking-Applied") == "high"
                assert r_chat.headers.get("X-Gateway-Thinking-Clamped") == "true"
                assert captured_upstream_bodies[-1]["reasoning_effort"] == "high"
                assert captured_upstream_bodies[-1]["max_tokens"] == 32_768
                assert captured_upstream_bodies[-1]["max_thinking_tokens"] == 16_384

                me1 = (await client.get("/v1/me", headers={"Authorization": f"Bearer {api_key}"})).json()
                assert me1["credits"]["used"] == 1300
                assert me1["credits"]["remaining"] == 30_000_000 - 1300

                # 6) Stream request -> charged (1000-700)+200 = 500 -> total used = 1800
                r_stream = await client.post(
                    "/v1/chat/completions",
                    headers={"Authorization": f"Bearer {api_key}"},
                    json={"model": "qwen4-assistant", "messages": [{"role": "user", "content": "stream"}], "stream": True},
                )
                assert r_stream.status_code == 200
                assert "data: [DONE]" in r_stream.text
                me2 = (await client.get("/v1/me", headers={"Authorization": f"Bearer {api_key}"})).json()
                assert me2["credits"]["used"] == 1800

                # 7) Grant reset ticket & redeem atomically (used -> 0, second redeem -> 404)
                tkt = (await client.post(
                    f"/admin/api/identities/{created_account_id}/tickets",
                    headers=admin_hdrs,
                    json={"credit_amount": 0},
                )).json()["ticket"]
                r_red1 = await client.post(f"/v1/tickets/{tkt['ticket_id']}/redeem", headers={"Authorization": f"Bearer {api_key}"})
                assert r_red1.status_code == 200 and r_red1.json()["used_credits"] == 0
                r_red2 = await client.post(f"/v1/tickets/{tkt['ticket_id']}/redeem", headers={"Authorization": f"Bearer {api_key}"})
                assert r_red2.status_code == 404

                # 8) Verify zero-PII: raw device_id never appears in DB identity detail
                detail = (await client.get(f"/admin/api/identities/{created_account_id}", headers=admin_hdrs)).json()
                assert dev_id not in json.dumps(detail)
                found = (await client.get(f"/admin/api/identities?q={dev_id}", headers=admin_hdrs)).json()
                assert found["total"] == 1 and found["items"][0]["account_id"] == created_account_id

                # 8b) Verify /v1/models advertises reasoning_efforts (none/low/high) and overview analytics
                m_resp = await client.get("/v1/models", headers={"Authorization": f"Bearer {api_key}"})
                assert m_resp.status_code == 200
                m_items = m_resp.json()["data"]
                q4 = next(x for x in m_items if x["id"] == "qwen4-assistant")
                assert q4["metadata"]["reasoning_efforts"] == ["none", "low", "high"]

                ov_resp = await client.get("/admin/api/overview?hours=24", headers=admin_hdrs)
                assert ov_resp.status_code == 200
                ov = ov_resp.json()
                assert ov["summary"]["peak_concurrency"] >= 1
                assert isinstance(ov["by_concurrency"], list) and len(ov["by_concurrency"]) >= 1
                assert isinstance(ov["by_context"], list) and len(ov["by_context"]) >= 1
                assert isinstance(ov["by_thinking"], list) and len(ov["by_thinking"]) >= 1
                assert isinstance(ov["error_breakdown"], list)
                assert ov["timeseries"] and "avg_decode_tps" in ov["timeseries"][0]
                async with app.state.gw.db.pool.acquire() as conn:
                    conc_logged = await conn.fetchval(
                        "SELECT MAX(concurrency_at_start) FROM usage_ledger WHERE account_id = $1",
                        created_account_id,
                    )
                    assert int(conc_logged or 0) >= 1

                # 9) Verify structured JSONL logs and Zero-PII
                req_log = (tmp_path / "logs" / "requests.jsonl").read_text(encoding="utf-8")
                err_log = (tmp_path / "logs" / "errors.jsonl").read_text(encoding="utf-8")
                assert '"event":"chat.recv"' in req_log
                assert '"event":"chat.done"' in req_log
                assert '"event":"keys.issue"' in req_log
                assert '"event":"admin.action"' in req_log
                assert '"error_code":"quota_exceeded"' in err_log
                assert dev_id not in req_log
                assert api_key not in req_log
                assert "hello" not in req_log
            finally:
                await client.put("/admin/api/policy", headers=admin_hdrs, json={"default_quota_credits": orig_policy["default_quota_credits"]})
                if created_account_id:
                    async with app.state.gw.db.pool.acquire() as conn:
                        await conn.execute("DELETE FROM usage_ledger WHERE account_id = $1", created_account_id)
                        await conn.execute("DELETE FROM accounts WHERE account_id = $1", created_account_id)
                async with app.state.gw.db.pool.acquire() as conn:
                    await conn.execute("DELETE FROM workers WHERE worker_id = $1", cfg.default_worker_id)


@pytest.mark.skipif(not RUN_INTEGRATION, reason="Set EHG_RUN_INTEGRATION_TESTS=1 to run Redis/PostgreSQL tests")
@pytest.mark.asyncio
async def test_stream_early_disconnect_still_settles_credits(tmp_path):
    """Simulate a client closing the stream right after receiving data: [DONE]."""
    cfg = _make_integration_settings(tmp_path)
    app = create_app(cfg)

    class SlowEofStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield (
                b'data: {"id":"cmpl-early","choices":[{"index":0,"delta":{"content":"Hi"}}]}\n\n'
                b'data: {"id":"cmpl-early","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],'
                b'"usage":{"prompt_tokens":2000,"completion_tokens":100,"prompt_tokens_details":{"cached_tokens":1500}}}\n\n'
                b"data: [DONE]\n\n"
            )
            await asyncio.sleep(0.2)

    async def mock_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/health"):
            return httpx.Response(200, json={"ok": True, "state": "ready"})
        return httpx.Response(200, stream=SlowEofStream(), headers={"content-type": "text/event-stream"})

    created_account_id = None
    async with app.router.lifespan_context(app):
        await app.state.gw.http_client.aclose()
        app.state.gw.http_client = httpx.AsyncClient(transport=httpx.MockTransport(mock_handler))

        manual = await app.state.gw.db.create_manual_account_and_key(
            quota_credits=1_000_000, note="disconnect-test", label="disconnect-test"
        )
        created_account_id = manual["account_id"]
        api_key = manual["api_key"]

        try:
            body_bytes = json.dumps(
                {"model": "qwen4-assistant", "messages": [{"role": "user", "content": "hi"}], "stream": True}
            ).encode()
            disconnected = asyncio.Event()
            body_sent = False

            async def receive():
                nonlocal body_sent
                if not body_sent:
                    body_sent = True
                    return {"type": "http.request", "body": body_bytes, "more_body": False}
                await disconnected.wait()
                return {"type": "http.disconnect"}

            async def send(msg):
                if msg.get("type") == "http.response.body" and b"data: [DONE]" in (msg.get("body") or b""):
                    disconnected.set()

            scope = {
                "type": "http",
                "asgi": {"version": "3.0", "spec_version": "2.3"},
                "http_version": "1.1",
                "method": "POST",
                "scheme": "http",
                "path": "/v1/chat/completions",
                "raw_path": b"/v1/chat/completions",
                "query_string": b"",
                "headers": [
                    (b"authorization", f"Bearer {api_key}".encode()),
                    (b"content-type", b"application/json"),
                ],
                "client": ("127.0.0.1", 12345),
                "server": ("127.0.0.1", 8098),
            }
            await app(scope, receive, send)

            detail = await app.state.gw.db.get_identity_detail(created_account_id)
            assert detail is not None
            assert detail["account"]["used_credits"] == 600
            assert detail["account"]["reserved_credits"] == 0
            ledger = await app.state.gw.db.list_ledger(account_id=created_account_id, limit=5)
            assert ledger["total"] == 1
            assert ledger["items"][0]["status"] == "ok"
            assert ledger["items"][0]["credits_charged"] == 600
        finally:
            if created_account_id:
                async with app.state.gw.db.pool.acquire() as conn:
                    await conn.execute("DELETE FROM usage_ledger WHERE account_id = $1", created_account_id)
                    await conn.execute("DELETE FROM accounts WHERE account_id = $1", created_account_id)
            async with app.state.gw.db.pool.acquire() as conn:
                await conn.execute("DELETE FROM workers WHERE worker_id = $1", cfg.default_worker_id)


@pytest.mark.skipif(not RUN_INTEGRATION, reason="Set EHG_RUN_INTEGRATION_TESTS=1 to run Redis/PostgreSQL tests")
@pytest.mark.asyncio
async def test_idempotent_settlement_and_orphan_reservation_reaper(tmp_path):
    """Verify double-settlement cannot double-charge and expired orphan reservations are reaped."""
    cfg = _make_integration_settings(tmp_path)
    app = create_app(cfg)
    created_account_id = None

    async with app.router.lifespan_context(app):
        db = app.state.gw.db
        manual = await db.create_manual_account_and_key(quota_credits=100_000, note="idem-test", label="idem-test")
        created_account_id = manual["account_id"]
        key_id = manual["key_id"]

        try:
            # 1) Idempotent settlement: calling settle twice with same request_id charges only once
            req1 = f"req_idem_{uuid.uuid4().hex[:10]}"
            ok, rem = await db.reserve_credits(
                request_id=req1,
                account_id=created_account_id,
                amount=10_000,
                key_id=key_id,
                device_id_hash=None,
                node_id="test-node",
                ttl_s=600,
            )
            assert ok is True and rem == 90_000

            for _ in range(2):
                await db.settle_credits_and_log(
                    request_id=req1,
                    node_id="test-node",
                    worker_id="w1",
                    account_id=created_account_id,
                    device_id_hash=None,
                    key_id=key_id,
                    profile_id="qwen4-assistant",
                    requested_model="qwen4-assistant",
                    prompt_tokens=1000,
                    cached_tokens=0,
                    completion_tokens=200,
                    credits_reserved=10_000,
                    credits_charged=1200,
                    thinking_requested="high",
                    thinking_applied="high",
                    max_tokens_applied=32768,
                    status="ok",
                    http_status=200,
                    ttft_ms=10,
                    latency_ms=20,
                )
            d1 = await db.get_identity_detail(created_account_id)
            assert d1 is not None
            assert d1["account"]["used_credits"] == 1200
            assert d1["account"]["reserved_credits"] == 0

            # 2) Orphaned reservation reaper: simulate expired reservation left after crash
            req2 = f"req_orphan_{uuid.uuid4().hex[:10]}"
            ok2, _ = await db.reserve_credits(
                request_id=req2,
                account_id=created_account_id,
                amount=25_000,
                key_id=key_id,
                device_id_hash=None,
                node_id="test-node",
                ttl_s=60,
            )
            assert ok2 is True
            async with db.pool.acquire() as conn:
                await conn.execute(
                    "UPDATE credit_reservations SET expires_at = NOW() - INTERVAL '5 seconds' WHERE request_id = $1",
                    req2,
                )

            reaped = await db.reap_expired_reservations(limit=50)
            assert any(r["request_id"] == req2 and r["amount"] == 25_000 for r in reaped)

            d2 = await db.get_identity_detail(created_account_id)
            assert d2 is not None
            assert d2["account"]["reserved_credits"] == 0
            assert d2["account"]["used_credits"] == 1200
        finally:
            if created_account_id:
                async with db.pool.acquire() as conn:
                    await conn.execute("DELETE FROM usage_ledger WHERE account_id = $1", created_account_id)
                    await conn.execute("DELETE FROM accounts WHERE account_id = $1", created_account_id)
            async with db.pool.acquire() as conn:
                await conn.execute("DELETE FROM workers WHERE worker_id = $1", cfg.default_worker_id)


@pytest.mark.skipif(not RUN_INTEGRATION, reason="Set EHG_RUN_INTEGRATION_TESTS=1 to run Redis/PostgreSQL tests")
@pytest.mark.asyncio
async def test_stream_ttft_ignores_initial_role_only_chunk(tmp_path):
    """TTFT must be measured at the first generated token delta, not at an initial role-only or keepalive SSE chunk."""
    cfg = _make_integration_settings(tmp_path)
    app = create_app(cfg)
    created_account_id = None

    class _DelayedRoleStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b": keepalive\n\n"
            yield b'data: {"id":"cmpl-ttft","choices":[{"index":0,"delta":{"role":"assistant","content":""}}]}\n\n'
            await asyncio.sleep(0.12)
            yield b'data: {"id":"cmpl-ttft","choices":[{"index":0,"delta":{"reasoning_content":"Step"}}]}\n\n'
            await asyncio.sleep(0.05)
            yield b'data: {"id":"cmpl-ttft","choices":[{"index":0,"delta":{"content":"Done"}}]}\n\n'
            yield (
                b'data: {"id":"cmpl-ttft","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],'
                b'"usage":{"prompt_tokens":2000,"completion_tokens":20,"prompt_tokens_details":{"cached_tokens":500}}}\n\n'
            )
            yield b"data: [DONE]\n\n"

    async def mock_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/health"):
            return httpx.Response(200, json={"ok": True, "state": "ready", "daemon": {"sessions": 1, "resident": 10240, "slots": 10240}})
        return httpx.Response(200, stream=_DelayedRoleStream(), headers={"content-type": "text/event-stream"})

    async with app.router.lifespan_context(app):
        await app.state.gw.http_client.aclose()
        app.state.gw.http_client = httpx.AsyncClient(transport=httpx.MockTransport(mock_handler))

        manual = await app.state.gw.db.create_manual_account_and_key(quota_credits=100_000, note="ttft-test", label="ttft-test")
        created_account_id = manual["account_id"]
        api_key = manual["api_key"]

        try:
            async with httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
                r = await client.post(
                    "/v1/chat/completions",
                    headers={"Authorization": f"Bearer {api_key}"},
                    json={"model": "qwen4-assistant", "messages": [{"role": "user", "content": "Hello"}], "stream": True},
                )
                assert r.status_code == 200
                assert "data: [DONE]" in r.text

            async with app.state.gw.db.pool.acquire() as conn:
                row = await conn.fetchrow(
                    "SELECT ttft_ms, latency_ms, status FROM usage_ledger WHERE account_id = $1 ORDER BY created_at DESC LIMIT 1",
                    created_account_id,
                )
            assert row is not None
            assert row["status"] == "ok"
            assert row["ttft_ms"] >= 100
            assert row["latency_ms"] >= row["ttft_ms"]
        finally:
            if created_account_id:
                async with app.state.gw.db.pool.acquire() as conn:
                    await conn.execute("DELETE FROM usage_ledger WHERE account_id = $1", created_account_id)
                    await conn.execute("DELETE FROM accounts WHERE account_id = $1", created_account_id)
            async with app.state.gw.db.pool.acquire() as conn:
                await conn.execute("DELETE FROM workers WHERE worker_id = $1", cfg.default_worker_id)


@pytest.mark.skipif(not RUN_INTEGRATION, reason="Set EHG_RUN_INTEGRATION_TESTS=1 to run Redis/PostgreSQL tests")
@pytest.mark.asyncio
async def test_buffered_single_tool_call_chunk_does_not_skew_decode_tps(tmp_path):
    """A single buffered tool_calls SSE delta must record ttft_ms=0 and must not inflate decode_tps."""
    cfg = _make_integration_settings(tmp_path)
    app = create_app(cfg)
    created_account_id = None

    class _BufferedToolStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b'data: {"id":"cmpl-tool","choices":[{"index":0,"delta":{"role":"assistant"}}]}\n\n'
            await asyncio.sleep(0.12)
            yield (
                b'data: {"id":"cmpl-tool","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1",'
                b'"type":"function","function":{"name":"search","arguments":"{\\"q\\":\\"test\\"}"}}]}}]}\n\n'
            )
            yield (
                b'data: {"id":"cmpl-tool","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}],'
                b'"usage":{"prompt_tokens":4000,"completion_tokens":320,"prompt_tokens_details":{"cached_tokens":3500}}}\n\n'
            )
            yield b"data: [DONE]\n\n"

    async def mock_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/health"):
            return httpx.Response(200, json={"ok": True, "state": "ready", "daemon": {"sessions": 1, "resident": 10240, "slots": 10240}})
        return httpx.Response(200, stream=_BufferedToolStream(), headers={"content-type": "text/event-stream"})

    async with app.router.lifespan_context(app):
        await app.state.gw.http_client.aclose()
        app.state.gw.http_client = httpx.AsyncClient(transport=httpx.MockTransport(mock_handler))

        manual = await app.state.gw.db.create_manual_account_and_key(quota_credits=100_000, note="tool-ttft-test", label="tool-ttft-test")
        created_account_id = manual["account_id"]
        api_key = manual["api_key"]

        try:
            async with httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
                r = await client.post(
                    "/v1/chat/completions",
                    headers={"Authorization": f"Bearer {api_key}"},
                    json={"model": "qwen4-assistant", "messages": [{"role": "user", "content": "Search"}], "stream": True},
                )
                assert r.status_code == 200
                assert "data: [DONE]" in r.text

            async with app.state.gw.db.pool.acquire() as conn:
                row = await conn.fetchrow(
                    "SELECT ttft_ms, latency_ms, completion_tokens, status FROM usage_ledger WHERE account_id = $1 ORDER BY created_at DESC LIMIT 1",
                    created_account_id,
                )
            assert row is not None
            assert row["status"] == "ok"
            assert row["completion_tokens"] == 320
            assert row["ttft_ms"] == 0
            assert row["latency_ms"] >= 100

            # Also verify legacy buffered rows in usage_ledger (ttft_ms ~= latency_ms - 1ms) do not spike overview decode_tps
            await app.state.gw.db.settle_credits_and_log(
                request_id=f"req_legacy_buf_{created_account_id[-6:]}",
                node_id="test-node",
                worker_id=cfg.default_worker_id,
                account_id=created_account_id,
                device_id_hash=None,
                key_id=manual["key_id"],
                profile_id="qwen4-assistant",
                requested_model="qwen4-assistant",
                prompt_tokens=20000,
                cached_tokens=19500,
                completion_tokens=1000,
                credits_reserved=1500,
                credits_charged=1500,
                thinking_requested="high",
                thinking_applied="high",
                max_tokens_applied=32768,
                status="ok",
                http_status=200,
                ttft_ms=2999,
                latency_ms=3000,
            )
            ov = await app.state.gw.db.get_overview_stats(hours=1)
            assert ov["summary"]["p95_decode_tps"] <= 2500.0
            assert ov["summary"]["avg_decode_tps"] <= 2500.0
        finally:
            if created_account_id:
                async with app.state.gw.db.pool.acquire() as conn:
                    await conn.execute("DELETE FROM usage_ledger WHERE account_id = $1", created_account_id)
                    await conn.execute("DELETE FROM accounts WHERE account_id = $1", created_account_id)
            async with app.state.gw.db.pool.acquire() as conn:
                await conn.execute("DELETE FROM workers WHERE worker_id = $1", cfg.default_worker_id)


def test_sticky_key_multi_turn_consistency_and_hrw():
    class _DummyReq:
        def __init__(self, headers=None):
            self.headers = headers or {}

    key_ctx = {"account_id": "acct_demo_1", "key_id": "key_demo_1"}
    turn1 = {"messages": [{"role": "system", "content": "You are helpful."}, {"role": "user", "content": "Explain CUDA VMM."}]}
    turn2 = {
        "messages": [
            {"role": "system", "content": "You are helpful."},
            {"role": "user", "content": "Explain CUDA VMM."},
            {"role": "assistant", "content": "CUDA VMM separates VA from physical memory."},
            {"role": "user", "content": "Give an example."},
        ]
    }
    other = {"messages": [{"role": "system", "content": "You are helpful."}, {"role": "user", "content": "Write a poem."}]}

    k1 = extract_sticky_key(_DummyReq(), turn1, key_ctx)
    k2 = extract_sticky_key(_DummyReq(), turn2, key_ctx)
    k_other = extract_sticky_key(_DummyReq(), other, key_ctx)
    k_hdr = extract_sticky_key(_DummyReq({"x-session-id": "conv-abc"}), turn1, key_ctx)
    assert k1 == k2
    assert k1 != k_other
    assert k_hdr != k1

    # Weighted HRW must be deterministic and give higher weight lower average score
    r1 = _rendezvous_rank(k1, "worker-a", 100)
    r2 = _rendezvous_rank(k1, "worker-a", 100)
    assert r1 == r2
    assert _rendezvous_rank(k1, "worker-a", 200) < r1


@pytest.mark.skipif(not RUN_INTEGRATION, reason="Set EHG_RUN_INTEGRATION_TESTS=1 to run DB+Redis integration tests")
@pytest.mark.asyncio
async def test_multi_worker_sticky_routing_and_transparent_failover(tmp_path):
    cfg = _make_integration_settings(tmp_path)
    cfg.default_worker_id = f"worker-sticky-a-{uuid.uuid4().hex[:6]}"
    w_a = cfg.default_worker_id
    w_b = f"worker-sticky-b-{uuid.uuid4().hex[:6]}"
    app = create_app(cfg)

    created_account_id = None
    prev_settings = None
    prev_enabled_ids: list[str] = []
    fail_hosts: set[str] = set()
    hit_hosts: list[str] = []

    def mock_handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if request.url.path.endswith("/health"):
            return httpx.Response(200, json={"ok": True, "state": "ready", "daemon": {"pending_requests": 0, "resident": 10240, "slots": 10240}})
        hit_hosts.append(host)
        if host in fail_hosts:
            raise httpx.ConnectError("simulated worker down", request=request)
        body = json.loads(request.content.decode("utf-8"))
        if body.get("stream"):
            sse = (
                'data: {"id":"cmpl-fo","choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":null}]}\n\n'
                'data: {"id":"cmpl-fo","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],'
                '"usage":{"prompt_tokens":20,"completion_tokens":2,"prompt_tokens_details":{"cached_tokens":0}}}\n\n'
                "data: [DONE]\n\n"
            )
            return httpx.Response(200, headers={"Content-Type": "text/event-stream"}, content=sse.encode("utf-8"))
        return httpx.Response(
            200,
            json={
                "id": "cmpl-ns",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 20, "completion_tokens": 2, "prompt_tokens_details": {"cached_tokens": 0}},
            },
        )

    async with app.router.lifespan_context(app):
        await app.state.gw.http_client.aclose()
        app.state.gw.http_client = httpx.AsyncClient(transport=httpx.MockTransport(mock_handler))

        prev_settings = await app.state.gw.db.get_runtime_settings()
        existing_workers = await app.state.gw.db.list_workers()
        prev_enabled_ids = [w["worker_id"] for w in existing_workers if w.get("enabled") and w["worker_id"] not in (w_a, w_b)]

        manual = await app.state.gw.db.create_manual_account_and_key(quota_credits=100_000, note="sticky-fo-test", label="sticky-fo-test")
        created_account_id = manual["account_id"]
        api_key = manual["api_key"]

        try:
            # Isolate test to our two workers and test global_max=0 (auto-sum per-worker capacity)
            for eid in prev_enabled_ids:
                await app.state.gw.db.upsert_worker(eid, {"enabled": False})
            await app.state.gw.db.upsert_worker(
                w_a,
                {"name": "Alpha", "upstream_url": "http://worker-alpha.local:8434", "max_concurrent": 8, "max_active_ctx": 400_000, "weight": 100, "enabled": True},
            )
            await app.state.gw.db.upsert_worker(
                w_b,
                {"name": "Beta", "upstream_url": "http://worker-beta.local:8434", "max_concurrent": 8, "max_active_ctx": 400_000, "weight": 100, "enabled": True},
            )
            conc = dict(prev_settings.get("concurrency_limits") or {})
            conc["max_concurrent_requests"] = 0
            await app.state.gw.db.update_runtime_settings({"concurrency_limits": conc})
            await app.state.gw.invalidate_all_caches()
            await app.state.gw.redis.clear_worker_circuit(w_a)
            await app.state.gw.redis.clear_worker_circuit(w_b)
            await app.state.gw.redis.set_worker_telemetry(w_a, {"healthy": True, "pending_requests": 0, "experts_resident": 10240, "experts_total": 10240})
            await app.state.gw.redis.set_worker_telemetry(w_b, {"healthy": True, "pending_requests": 0, "experts_resident": 10240, "experts_total": 10240})

            conv_turn1 = [{"role": "system", "content": "Be brief."}, {"role": "user", "content": "Hello sticky test"}]
            conv_turn2 = conv_turn1 + [{"role": "assistant", "content": "Hi"}, {"role": "user", "content": "Second turn"}]

            async with httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
                # 1) Multi-turn sticky routing lands on the exact same home worker
                r1 = await client.post(
                    "/v1/chat/completions",
                    headers={"Authorization": f"Bearer {api_key}"},
                    json={"model": "qwen4-assistant", "messages": conv_turn1, "stream": False},
                )
                assert r1.status_code == 200
                home_worker = r1.headers["x-gateway-worker"]
                assert home_worker in (w_a, w_b)
                assert r1.headers.get("x-gateway-routing") == "sticky"

                r2 = await client.post(
                    "/v1/chat/completions",
                    headers={"Authorization": f"Bearer {api_key}"},
                    json={"model": "qwen4-assistant", "messages": conv_turn2, "stream": False},
                )
                assert r2.status_code == 200
                assert r2.headers["x-gateway-worker"] == home_worker
                assert r2.headers.get("x-gateway-routing") == "sticky"

                # 2) Home worker dies -> streaming request transparently fails over to the surviving worker + opens circuit breaker
                home_host = "worker-alpha.local" if home_worker == w_a else "worker-beta.local"
                other_worker = w_b if home_worker == w_a else w_a
                fail_hosts.add(home_host)

                r3 = await client.post(
                    "/v1/chat/completions",
                    headers={"Authorization": f"Bearer {api_key}"},
                    json={"model": "qwen4-assistant", "messages": conv_turn2, "stream": True},
                )
                assert r3.status_code == 200
                assert "data: [DONE]" in r3.text
                assert r3.headers["x-gateway-worker"] == other_worker
                assert r3.headers.get("x-gateway-routing") == "failover"
                assert await app.state.gw.redis.is_worker_circuit_open(home_worker)

                # 3) Subsequent request immediately avoids the circuit-broken worker without hitting it
                hits_before = len(hit_hosts)
                r4 = await client.post(
                    "/v1/chat/completions",
                    headers={"Authorization": f"Bearer {api_key}"},
                    json={"model": "qwen4-assistant", "messages": conv_turn2, "stream": False},
                )
                assert r4.status_code == 200
                assert r4.headers["x-gateway-worker"] == other_worker
                assert hit_hosts[hits_before:] == [("worker-beta.local" if other_worker == w_b else "worker-alpha.local")]
        finally:
            await app.state.gw.redis.clear_worker_circuit(w_a)
            await app.state.gw.redis.clear_worker_circuit(w_b)
            if prev_settings is not None:
                await app.state.gw.db.update_runtime_settings({"concurrency_limits": prev_settings["concurrency_limits"]})
            for eid in prev_enabled_ids:
                await app.state.gw.db.upsert_worker(eid, {"enabled": True})
            async with app.state.gw.db.pool.acquire() as conn:
                if created_account_id:
                    await conn.execute("DELETE FROM usage_ledger WHERE account_id = $1", created_account_id)
                    await conn.execute("DELETE FROM accounts WHERE account_id = $1", created_account_id)
                await conn.execute("DELETE FROM workers WHERE worker_id = ANY($1::text[])", [w_a, w_b])
            await app.state.gw.invalidate_all_caches()


def test_slot_rejection_http_status_and_retry_after():
    code, err_type, msg, headers = _slot_rejection_response("per_key_concurrency")
    assert code == 429
    assert err_type == "rate_limit_error"
    assert "per_key_concurrency" in msg
    assert headers.get("Retry-After") == "3"

    for reason in (
        "active_context_budget",
        "worker_concurrency",
        "global_concurrency",
        "profile_concurrency",
        "no_enabled_workers",
    ):
        code, err_type, msg, headers = _slot_rejection_response(reason)
        assert code == 503, f"expected 503 for {reason}, got {code}"
        assert err_type == "server_error"
        assert reason in msg
        assert headers.get("Retry-After") == "3"


@pytest.mark.asyncio
async def test_unlimited_active_ctx_default_and_worker_selection():
    assert DEFAULT_RUNTIME_SETTINGS["concurrency_limits"]["max_active_ctx_tokens"] == 0

    captured: dict = {}

    class _FakeRedis:
        async def get_worker_telemetry(self, wid):
            return {"healthy": True, "pending_requests": 0, "experts_resident": 10240, "experts_total": 10240}

        async def is_worker_circuit_open(self, wid):
            return False

        async def get_worker_load(self, wid):
            return 2, 500_000

        async def acquire_slot(self, **kwargs):
            captured.update(kwargs)
            return True, "ok", 3, 660_000

    class _FakeState(GatewayState):
        def __init__(self):
            self.redis = _FakeRedis()  # type: ignore[assignment]

        async def get_workers(self):
            return [
                {
                    "worker_id": "w1",
                    "name": "W1",
                    "upstream_url": "http://127.0.0.1:8001",
                    "max_concurrent": 10,
                    "max_active_ctx": 0,
                    "weight": 100,
                    "enabled": True,
                }
            ]

    st = _FakeState()
    worker, reason = await st.select_worker_and_acquire(
        req_id="req_test_unlimited",
        profile={"profile_id": "qwen4-assistant", "max_concurrent": 10},
        key_id="k1",
        est_ctx=160_000,
        runtime_settings=DEFAULT_RUNTIME_SETTINGS,
    )
    assert worker is not None
    assert reason == "ok"
    assert captured["ctx_max"] == 0


@pytest.mark.skipif(not RUN_INTEGRATION, reason="Set EHG_RUN_INTEGRATION_TESTS=1 to run DB/Redis integration tests")
@pytest.mark.asyncio
async def test_redis_acquire_slot_unlimited_ctx(tmp_path):
    settings = _make_integration_settings(tmp_path)
    store = RedisStore(settings.redis_url, slot_ttl_s=60)
    await store.connect()
    wid = f"test-unlim-{uuid.uuid4().hex[:8]}"
    prof = f"prof-{uuid.uuid4().hex[:8]}"
    key = f"key-{uuid.uuid4().hex[:8]}"
    r1 = f"req-{uuid.uuid4().hex[:8]}"
    r2 = f"req-{uuid.uuid4().hex[:8]}"
    try:
        ok1, reason1, _, ctx1 = await store.acquire_slot(
            req_id=r1, worker_id=wid, profile_id=prof, key_id=key,
            est_ctx=200_000, worker_max=10, ctx_max=0, profile_max=10, key_max=4, global_max=10,
        )
        assert ok1 and reason1 == "ok" and ctx1 == 200_000
        ok2, reason2, _, ctx2 = await store.acquire_slot(
            req_id=r2, worker_id=wid, profile_id=prof, key_id=key,
            est_ctx=200_000, worker_max=10, ctx_max=0, profile_max=10, key_max=4, global_max=10,
        )
        assert ok2 and reason2 == "ok" and ctx2 == 400_000
    finally:
        await store.release_slot(req_id=r1, worker_id=wid, profile_id=prof, key_id=key)
        await store.release_slot(req_id=r2, worker_id=wid, profile_id=prof, key_id=key)
        await store.close()


def test_admin_static_i18n_and_dom_integrity():
    """Verify admin HTML/JS/i18n cross-references have zero missing keys or DOM IDs."""
    static_dir = Path(__file__).resolve().parent.parent / "app" / "static"
    html = (static_dir / "admin.html").read_text(encoding="utf-8")
    js = (static_dir / "admin.js").read_text(encoding="utf-8")
    i18n = (static_dir / "admin_i18n.js").read_text(encoding="utf-8")

    en_match = re.search(r"en:\s*\{(.*?)\n    \},\s*\n\s*ko:", i18n, re.S)
    ko_match = re.search(r"ko:\s*\{(.*?)\n    \},?\s*\n\s*\};", i18n, re.S)
    assert en_match and ko_match, "failed to locate en/ko blocks in admin_i18n.js"

    en_keys = set(re.findall(r"^\s*([a-zA-Z0-9_]+):", en_match.group(1), re.M))
    ko_keys = set(re.findall(r"^\s*([a-zA-Z0-9_]+):", ko_match.group(1), re.M))
    assert en_keys == ko_keys, f"EN/KO key mismatch: only_en={en_keys - ko_keys}, only_ko={ko_keys - en_keys}"

    html_i18n_keys = set(re.findall(r'data-i18n(?:-[a-z]+)?="([^"]+)"', html))
    js_i18n_keys = set(re.findall(r'\bt\(\s*"([^"]+)"', js))
    missing_keys = (html_i18n_keys | js_i18n_keys) - en_keys
    assert not missing_keys, f"Missing i18n keys: {sorted(missing_keys)}"

    html_ids = set(re.findall(r'\bid="([^"]+)"', html))
    dynamic_ids = set(re.findall(r'\bid="([^"]+)"', js))
    js_refs = set(re.findall(r'\$\(\s*"([^"]+)"\s*\)', js))
    missing_ids = js_refs - (html_ids | dynamic_ids)
    assert not missing_ids, f"Missing DOM element IDs referenced by admin.js: {sorted(missing_ids)}"


def test_admin_js_runtime_renders_all_views():
    """Run admin_i18n.js + admin.js in Node across all routes and unbounded/bounded ctx modes."""
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node binary not available")

    static_dir = Path(__file__).resolve().parent.parent / "app" / "static"
    for fname in ("admin_i18n.js", "admin.js"):
        chk = subprocess.run([node_bin, "--check", str(static_dir / fname)], capture_output=True, text=True)
        assert chk.returncode == 0, f"syntax error in {fname}: {chk.stderr}"

    harness = r"""
const fs = require("fs");
const vm = require("vm");
const staticDir = process.argv[1];
const i18nSrc = fs.readFileSync(staticDir + "/admin_i18n.js", "utf8");
const adminSrc = fs.readFileSync(staticDir + "/admin.js", "utf8");

function makeOverview(maxCtx, empty = false) {
  return {
    summary: empty ? {
      total_requests: 0, ok_requests: 0, success_rate_pct: 0, quota_rejected: 0, rate_limited: 0, error_requests: 0,
      credits_charged: 0, cache_hit_pct: 0, cached_tokens: 0, prompt_tokens: 0, completion_tokens: 0, uncached_input_tokens: 0,
      avg_ttft_ms: 0, p50_ttft_ms: 0, p95_ttft_ms: 0, avg_latency_ms: 0, p95_latency_ms: 0,
      avg_decode_tps: 0, p50_decode_tps: 0, p95_decode_tps: 0, avg_e2e_tps: 0, avg_prefill_tps: 0,
      avg_prompt_tokens: 0, p50_prompt_tokens: 0, p95_prompt_tokens: 0, avg_uncached_input_tokens: 0,
      avg_completion_tokens: 0, p50_completion_tokens: 0, p95_completion_tokens: 0, max_completion_tokens: 0, peak_concurrency: 0,
    } : {
      total_requests: 120, ok_requests: 118, success_rate_pct: 98.3, quota_rejected: 0, rate_limited: 1, error_requests: 1,
      credits_charged: 50000, cache_hit_pct: 84.5, cached_tokens: 1000000, prompt_tokens: 1200000,
      completion_tokens: 15000, uncached_input_tokens: 200000, avg_ttft_ms: 420, p50_ttft_ms: 210, p95_ttft_ms: 1800,
      avg_latency_ms: 950, p95_latency_ms: 3500, avg_decode_tps: 310.4, p50_decode_tps: 320.1, p95_decode_tps: 440.2,
      avg_e2e_tps: 85.2, avg_prefill_tps: 16200, avg_prompt_tokens: 10000, p50_prompt_tokens: 8000, p95_prompt_tokens: 45000,
      avg_uncached_input_tokens: 1600, avg_completion_tokens: 125, p50_completion_tokens: 90, p95_completion_tokens: 350,
      max_completion_tokens: 1200, peak_concurrency: 3,
    },
    inventory: { active_accounts: 5, total_accounts: 8, active_devices: 6, active_keys: 6 },
    runtime_settings: { credit_rates: { uncached_input: 1, cached_input: 0, output: 1 } },
    live: {
      db_ok: true, redis_ok: true, global_inflight: empty ? 0 : 1, max_concurrent_requests: 8,
      total_active_ctx_tokens: empty ? 0 : 142500, max_active_ctx_tokens: maxCtx,
      workers: empty ? [] : [{
        worker_id: "worker-1", name: "Worker 1", enabled: true, max_concurrent: 8, max_active_ctx: maxCtx,
        active_requests: 1, active_ctx_tokens: 142500, weight: 100, upstream_url: "http://127.0.0.1:8001",
        telemetry: { healthy: true, vram_used_mib: 45883, vram_total_mib: 97340, experts_resident: 10240, experts_total: 10240, pending_requests: 0 }
      }],
      nodes: [{ node_id: "node-1", role: "all", public_url: "https://gateway.example.com" }],
    },
    timeseries: empty ? [] : [
      { bucket: "2026-12-11T10:00:00Z", requests: 10, prompt_tokens: 50000, cached_tokens: 40000, completion_tokens: 1200, avg_decode_tps: 320.5, avg_ttft_ms: 250, p95_ttft_ms: 900 },
      { bucket: "2026-12-11T11:00:00Z", requests: 15, prompt_tokens: 75000, cached_tokens: 60000, completion_tokens: 1800, avg_decode_tps: 305.2, avg_ttft_ms: 300, p95_ttft_ms: 1100 },
    ],
    by_concurrency: empty ? [] : [
      { bucket: "c=1", requests: 80, share_pct: 66.7, avg_decode_tps: 350.0, avg_ttft_ms: 210, p95_ttft_ms: 900, avg_latency_ms: 600, p95_latency_ms: 1800, avg_active_ctx: 20000 },
      { bucket: "c=2..3", requests: 40, share_pct: 33.3, avg_decode_tps: 280.0, avg_ttft_ms: 420, p95_ttft_ms: 1900, avg_latency_ms: 1100, p95_latency_ms: 3200, avg_active_ctx: 90000 },
    ],
    by_context: empty ? [] : [
      { bucket: "0-8K", requests: 50, share_pct: 41.7, cache_hit_pct: 70.0, avg_decode_tps: 360.0, avg_ttft_ms: 180, p95_ttft_ms: 500, avg_latency_ms: 520 },
      { bucket: "32K-128K", requests: 70, share_pct: 58.3, cache_hit_pct: 91.2, avg_decode_tps: 290.0, avg_ttft_ms: 510, p95_ttft_ms: 2100, avg_latency_ms: 1200 },
    ],
    by_thinking: empty ? [] : [
      { mode: "none", requests: 60, share_pct: 50.0, avg_prompt_tokens: 9000, avg_completion_tokens: 90, avg_decode_tps: 360.0, avg_latency_ms: 480, credits: 20000, credit_share_pct: 40.0 },
      { mode: "high", requests: 60, share_pct: 50.0, avg_prompt_tokens: 11000, avg_completion_tokens: 160, avg_decode_tps: 310.0, avg_latency_ms: 1300, credits: 30000, credit_share_pct: 60.0 },
    ],
    error_breakdown: empty ? [] : [
      { status: "upstream_error", http_status: 503, error_code: "worker_concurrency", count: 1, share_pct: 0.83, last_seen: "2026-12-11T10:30:00Z", sample_message: "Gateway capacity busy" },
    ],
    by_profile: empty ? [] : [
      { profile_id: "default", requests: 120, prompt_tokens: 1200000, cache_hit_pct: 84.5, completion_tokens: 15000, avg_prompt_tokens: 10000, avg_completion_tokens: 125, avg_decode_tps: 310.4, avg_ttft_ms: 420, p95_ttft_ms: 1800, credits: 50000 },
    ],
  };
}

const samplePolicy = {
  runtime_settings: {
    default_quota_credits: 30000000,
    max_context_length: 262144,
    max_thinking_level: "high",
    attestation_mode: "strict",
    credit_rates: { uncached_input: 1, cached_input: 0, output: 1 },
    concurrency_limits: { max_concurrent_requests: 10, max_active_ctx_tokens: 0, per_key_concurrency: 4, min_reserve_output_tokens: 128 },
    mode_sampling_defaults: {
      enabled: true,
      thinking_on: { temperature: 1.0, top_p: 0.95, top_k: 20, presence_penalty: 0.0 },
      thinking_off: { temperature: 0.7, top_p: 0.8, top_k: 20, presence_penalty: 1.5 },
    },
  },
  profiles: [{
    profile_id: "default", display_name: "Default", upstream_model: "local-model",
    default_thinking: "low", max_thinking_level: "high", default_max_tokens: 8192,
    max_tokens_cap: 32768, max_thinking_tokens: 16384, max_concurrent: 10, enabled: true,
  }],
};

const sampleIdentities = {
  total: 1,
  items: [{
    account_id: "acc_test1", auth_provider: "attestation", provider_sub_hint: "abcd1234",
    device_count: 1, platforms: "android", active_key_count: 1,
    used_credits: 1000, quota_credits: 30000000, reqs_24h: 12, status: "active",
    last_used_at: "2026-12-11T10:30:00Z", note: "test",
  }],
};

const sampleDetail = {
  account: {
    account_id: "acc_test1", auth_provider: "attestation", provider_sub_hint: "abcd1234",
    created_at: "2026-12-10T00:00:00Z", quota_credits: 30000000, used_credits: 1000,
    reserved_credits: 0, status: "active", note: "test", override_json: {},
  },
  devices: [{ device_id_hash: "h1", device_hint: "dev1", platform: "android", app_version: "1.0.0", status: "active" }],
  keys: [{ key_id: "k1", key_prefix: "ehg_live_test", label: "default", status: "active", created_at: "2026-12-10T00:00:00Z", last_used_at: "2026-12-11T10:30:00Z" }],
  tickets: [],
  recent_ledger: [],
};

const sampleLedger = {
  total: 1,
  items: [{
    request_id: "req_1", created_at: "2026-12-11T10:30:00Z", account_id: "acc_test1", device_hint: "dev1",
    profile_id: "default", requested_model: "default", worker_id: "worker-1", max_tokens_applied: 8192,
    thinking_requested: "high", thinking_applied: "high", prompt_tokens: 1000, cached_tokens: 500,
    completion_tokens: 50, credits_charged: 550, ttft_ms: 120, latency_ms: 420, status: "ok", http_status: 200,
  }],
};

async function runCase({ pathname, maxCtx, empty, lang }) {
  const elems = new Map();
  const unhandled = [];
  function getEl(id) {
    if (!elems.has(id)) {
      elems.set(id, {
        id, textContent: "", innerHTML: "", className: "", value: "", checked: false,
        style: {}, dataset: {},
        classList: { add(){}, remove(){}, toggle(){}, contains(){ return false; } },
        addEventListener(){},
        querySelector(){ return getEl(id + "__q"); },
        querySelectorAll(){ return []; },
        setAttribute(){},
      });
    }
    return elems.get(id);
  }

  const origListener = process.listeners("unhandledRejection");
  const onRejection = (err) => unhandled.push(err);
  process.on("unhandledRejection", onRejection);
  try {
    const sbox = {
      window: {
        location: { pathname, search: "", hash: "" },
        history: { replaceState(){}, pushState(){} },
        addEventListener(){},
      },
      document: {
        documentElement: { lang },
        getElementById: getEl,
        querySelector: () => getEl("qs"),
        querySelectorAll: () => [],
        addEventListener(){},
      },
      localStorage: { getItem: () => lang, setItem(){} },
      navigator: { language: lang === "ko" ? "ko" : "en-US" },
      fetch: async (url) => ({
        ok: true, status: 200,
        json: async () => {
          if (url.includes("/admin/api/overview")) return makeOverview(maxCtx, empty);
          if (url.includes("/admin/api/me")) return { email: "admin@example.com", node_id: "node-1", role: "all" };
          if (url.includes("/admin/api/policy")) return samplePolicy;
          if (url.includes("/admin/api/identities/acc_test1")) return sampleDetail;
          if (url.includes("/admin/api/identities")) return sampleIdentities;
          if (url.includes("/admin/api/ledger")) return sampleLedger;
          return {};
        },
      }),
      setInterval: () => 1, clearInterval: () => {}, setTimeout: () => 1,
      URLSearchParams, encodeURIComponent, console,
      Number, Math, Object, Array, String, Date, JSON, Promise, RegExp, Map, Set, Error,
    };
    vm.runInNewContext(i18nSrc, sbox);
    vm.runInNewContext(adminSrc, sbox);
    for (let i = 0; i < 6; i++) await new Promise((r) => setImmediate(r));

    if (unhandled.length > 0) {
      throw new Error(`Unhandled rejection on ${pathname} (maxCtx=${maxCtx}, lang=${lang}): ${unhandled[0]}`);
    }
    const radarHtml = getEl("health-radar").innerHTML;
    if (!radarHtml || radarHtml.includes("Loading operational telemetry")) {
      throw new Error(`Health radar did not render on ${pathname} (maxCtx=${maxCtx}, lang=${lang})`);
    }
    if (maxCtx === 0 && !radarHtml.includes("\u221e")) {
      throw new Error(`Unbounded ctx indicator missing on ${pathname} (lang=${lang}): ${radarHtml}`);
    }
    if (maxCtx > 0 && !radarHtml.includes("%")) {
      throw new Error(`Bounded ctx pct missing on ${pathname} (lang=${lang}): ${radarHtml}`);
    }
  } finally {
    process.removeListener("unhandledRejection", onRejection);
  }
}

(async () => {
  const cases = [
    { pathname: "/admin/overview", maxCtx: 0, empty: false, lang: "ko" },
    { pathname: "/admin/overview", maxCtx: 0, empty: false, lang: "en" },
    { pathname: "/admin/overview", maxCtx: 280000, empty: false, lang: "ko" },
    { pathname: "/admin/overview", maxCtx: 0, empty: true, lang: "en" },
    { pathname: "/admin/policy", maxCtx: 0, empty: false, lang: "ko" },
    { pathname: "/admin/workers", maxCtx: 0, empty: false, lang: "en" },
    { pathname: "/admin/identities", maxCtx: 0, empty: false, lang: "ko" },
    { pathname: "/admin/identities/acc_test1", maxCtx: 0, empty: false, lang: "ko" },
    { pathname: "/admin/audit", maxCtx: 0, empty: false, lang: "en" },
  ];
  for (const c of cases) {
    await runCase(c);
  }
  console.log("ALL_ADMIN_VIEWS_OK", cases.length);
})();
"""
    res = subprocess.run([node_bin, "-e", harness, str(static_dir)], capture_output=True, text=True)
    assert res.returncode == 0, f"admin.js runtime test failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
    assert "ALL_ADMIN_VIEWS_OK 9" in res.stdout
