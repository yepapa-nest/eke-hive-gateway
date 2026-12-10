from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import time
import traceback
from typing import Any

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.audit_log import configure_audit_logging, log_event
from app.config import Settings, get_settings
from app.db import Database
from app.proxy import GatewayState
from app.redis_store import INVALIDATE_CHANNEL, RedisStore
from app.routes_admin import router as admin_router
from app.routes_v1 import router as v1_router
from app.security import extract_client_ip_from_headers, generate_id

logger = logging.getLogger("eke_hive_gateway.main")


class _BodyTooLargeError(Exception):
    pass


class AuditLogMiddleware:
    """Pure ASGI middleware that enforces request body size limits, assigns a request_id,
    and logs all /v1 traffic, admin mutations, errors (>=400), and unhandled exceptions
    without interfering with StreamingResponse cancellation semantics."""

    def __init__(
        self,
        app: ASGIApp,
        node_id: str,
        max_body_bytes: int = 26_214_400,
        trust_proxy_headers: bool = True,
    ) -> None:
        self.app = app
        self.node_id = node_id
        self.max_body_bytes = max(0, int(max_body_bytes))
        self.trust_proxy_headers = trust_proxy_headers

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        t0 = time.monotonic()
        method = str(scope.get("method") or "GET")
        path = str(scope.get("path") or "/")
        str_headers = {k.decode("latin-1", "replace").lower(): v.decode("latin-1", "replace") for k, v in (scope.get("headers") or [])}
        client = scope.get("client")
        peer_ip = client[0] if client else None
        client_ip = extract_client_ip_from_headers(str_headers, peer_ip, trust_proxy_headers=self.trust_proxy_headers)
        user_agent = (str_headers.get("user-agent") or "")[:120]

        req_id = generate_id("req", 10)
        state = scope.setdefault("state", {})
        state["req_id"] = req_id

        # Fast-reject oversized Content-Length before reading body
        if self.max_body_bytes > 0:
            cl_raw = str_headers.get("content-length")
            if cl_raw:
                try:
                    if int(cl_raw) > self.max_body_bytes:
                        await self._send_413(send, req_id, method, path, client_ip, user_agent, t0)
                        return
                except ValueError:
                    pass

        received_bytes = 0
        response_started = False
        status_code = 500

        async def receive_wrapper() -> Message:
            nonlocal received_bytes
            msg = await receive()
            if self.max_body_bytes > 0 and msg.get("type") == "http.request":
                chunk = msg.get("body") or b""
                received_bytes += len(chunk)
                if received_bytes > self.max_body_bytes:
                    raise _BodyTooLargeError()
            return msg

        async def send_wrapper(message: Message) -> None:
            nonlocal status_code, response_started
            if message["type"] == "http.response.start":
                response_started = True
                status_code = int(message.get("status", 200))
            await send(message)

        try:
            await self.app(scope, receive_wrapper, send_wrapper)
        except _BodyTooLargeError:
            if not response_started:
                await self._send_413(send, req_id, method, path, client_ip, user_agent, t0)
            return
        except Exception as exc:
            latency_ms = int((time.monotonic() - t0) * 1000)
            tb = traceback.format_exc(limit=8)[-1200:]
            logger.exception("Unhandled exception on %s %s (req_id=%s)", method, path, req_id)
            log_event(
                "http.exception",
                request_id=req_id,
                node_id=self.node_id,
                method=method,
                path=path,
                client_ip=client_ip,
                user_agent=user_agent,
                http_status=500,
                status="error",
                latency_ms=latency_ms,
                error_code=type(exc).__name__,
                error_message=str(exc)[:240],
                traceback=tb,
            )
            raise
        else:
            latency_ms = int((time.monotonic() - t0) * 1000)
            is_v1 = path.startswith("/v1/")
            is_admin_mutation = path.startswith("/admin/api/") and method not in ("GET", "HEAD", "OPTIONS")
            is_error = status_code >= 400
            if is_v1 or is_admin_mutation or is_error:
                evt_name = "admin.action" if is_admin_mutation else "http.request"
                log_event(
                    evt_name,
                    request_id=req_id,
                    node_id=self.node_id,
                    method=method,
                    path=path,
                    client_ip=client_ip,
                    user_agent=user_agent,
                    http_status=status_code,
                    status="ok" if status_code < 400 else "error",
                    latency_ms=latency_ms,
                )

    async def _send_413(
        self,
        send: Send,
        req_id: str,
        method: str,
        path: str,
        client_ip: str,
        user_agent: str,
        t0: float,
    ) -> None:
        payload = json.dumps(
            {
                "error": {
                    "message": f"Request body exceeds maximum allowed size ({self.max_body_bytes} bytes).",
                    "type": "invalid_request_error",
                    "code": "payload_too_large",
                }
            }
        ).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(payload)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": payload, "more_body": False})
        log_event(
            "http.request",
            request_id=req_id,
            node_id=self.node_id,
            method=method,
            path=path,
            client_ip=client_ip,
            user_agent=user_agent,
            http_status=413,
            status="rejected",
            error_code="payload_too_large",
            latency_ms=int((time.monotonic() - t0) * 1000),
        )


async def _poll_workers_loop(state: GatewayState, stop_evt: asyncio.Event) -> None:
    while not stop_evt.is_set():
        try:
            await state.redis.heartbeat_node(
                node_id=state.settings.gateway_node_id,
                role=state.settings.gateway_role,
                public_url=state.settings.gateway_public_url,
            )
            workers = await state.get_workers()
            for w in workers:
                wid = w["worker_id"]
                base = str(w["upstream_url"]).rstrip("/")
                tel: dict[str, Any] = {"checked_at": int(time.time()), "healthy": False}
                t0 = time.monotonic()
                try:
                    r = await state.http_client.get(f"{base}/health", timeout=4.0)
                    tel["ping_ms"] = round((time.monotonic() - t0) * 1000, 1)
                    if r.status_code == 200:
                        data = r.json()
                        daemon = data.get("daemon") or {}
                        vram = data.get("vram") or daemon.get("vram") or {}
                        vb = daemon.get("vram_budget") or {}
                        tel.update(
                            {
                                "healthy": bool(data.get("ok") and data.get("state") == "ready"),
                                "state": data.get("state", "unknown"),
                                "pending_requests": int(daemon.get("pending_requests") or 0),
                                "sessions": int(daemon.get("sessions") or 0),
                                "vram_used_mib": round(float(vram.get("used_mib") or 0), 1),
                                "vram_total_mib": round(float(vram.get("total_mib") or 0), 1),
                                "own_vram_mib": round(float(vb.get("own_vram_mib") or 0), 1),
                                "vram_limit_mb": round(float(vb.get("limit_mb") or 0), 1),
                                "experts_resident": int(daemon.get("resident") or 0),
                                "experts_total": int(daemon.get("slots") or 0),
                            }
                        )
                    else:
                        tel["error"] = f"HTTP {r.status_code}"
                except Exception as exc:
                    tel["error"] = type(exc).__name__
                await state.redis.set_worker_telemetry(wid, tel, ttl_s=60)
                if tel.get("healthy"):
                    await state.redis.clear_worker_circuit(wid)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("Worker telemetry poll iteration failed: %s", exc)
        try:
            await asyncio.wait_for(stop_evt.wait(), timeout=state.settings.worker_poll_interval_s)
        except asyncio.TimeoutError:
            pass


async def _pubsub_listener_loop(state: GatewayState, stop_evt: asyncio.Event) -> None:
    while not stop_evt.is_set():
        pubsub = None
        try:
            assert state.redis.client is not None
            pubsub = state.redis.client.pubsub()
            await pubsub.subscribe(INVALIDATE_CHANNEL)
            while not stop_evt.is_set():
                msg = await pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
                if msg and msg.get("type") == "message":
                    state.clear_local_cache()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("Redis Pub/Sub listener reconnecting after error: %s", exc)
            await asyncio.sleep(2.0)
        finally:
            if pubsub is not None:
                with contextlib.suppress(Exception):
                    await pubsub.aclose()


async def _reap_reservations_loop(state: GatewayState, stop_evt: asyncio.Event) -> None:
    """Periodically release expired credit reservations left behind by unclean shutdowns."""
    interval = max(10.0, float(state.settings.reservation_reaper_interval_s))
    while not stop_evt.is_set():
        try:
            reaped = await state.db.reap_expired_reservations(limit=100)
            for item in reaped:
                log_event(
                    "credits.reaped",
                    request_id=item["request_id"],
                    node_id=state.settings.gateway_node_id,
                    account_id=item["account_id"],
                    credits_released=item["amount"],
                    status="expired",
                    http_status=504,
                    error_code="reservation_expired",
                )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("Expired credit reservation reaper failed: %s", exc)
        try:
            await asyncio.wait_for(stop_evt.wait(), timeout=interval)
        except asyncio.TimeoutError:
            pass


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or get_settings()

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI):
        cfg.validate_security()
        log_path = configure_audit_logging(cfg.log_dir, cfg.log_retention_days)
        db = Database(cfg)
        await db.connect()
        rds = RedisStore(cfg.redis_url, slot_ttl_s=cfg.slot_ttl_s)
        await rds.connect()
        gw = GatewayState(cfg, db, rds)
        app.state.gw = gw
        log_event("gateway.start", node_id=cfg.gateway_node_id, role=cfg.gateway_role, log_dir=str(log_path))

        stop_evt = asyncio.Event()
        tasks = [
            asyncio.create_task(_poll_workers_loop(gw, stop_evt)),
            asyncio.create_task(_pubsub_listener_loop(gw, stop_evt)),
            asyncio.create_task(_reap_reservations_loop(gw, stop_evt)),
        ]
        try:
            yield
        finally:
            stop_evt.set()
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await gw.close()
            await rds.close()
            await db.close()
            log_event("gateway.stop", node_id=cfg.gateway_node_id, role=cfg.gateway_role)

    app = FastAPI(
        title="Eke Hive Gateway",
        version="0.2.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.add_middleware(
        AuditLogMiddleware,
        node_id=cfg.gateway_node_id,
        max_body_bytes=cfg.max_request_body_bytes,
        trust_proxy_headers=cfg.trust_proxy_headers,
    )

    role = cfg.gateway_role.strip().lower()
    if role in ("all", "edge"):
        app.include_router(v1_router)
    if role in ("all", "admin"):
        app.include_router(admin_router)

    @app.get("/health")
    async def health():
        gw: GatewayState = app.state.gw
        db_ok = await gw.db.ping()
        rds_ok = await gw.redis.ping()
        ok = db_ok and rds_ok
        return JSONResponse(
            status_code=200 if ok else 503,
            content={
                "ok": ok,
                "service": "eke-hive-gateway",
                "node_id": cfg.gateway_node_id,
                "role": cfg.gateway_role,
                "postgres": db_ok,
                "redis": rds_ok,
            },
        )

    return app


app = create_app()
