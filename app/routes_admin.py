from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel, Field

from app.proxy import GatewayState
from app.security import verify_admin_request

STATIC_DIR = Path(__file__).resolve().parent / "static"

router = APIRouter(tags=["admin"])


def admin_guard(request: Request) -> str:
    state: GatewayState = request.app.state.gw
    return verify_admin_request(request, state.settings)


ADMIN_SPA_TABS = {"overview", "policy", "identities", "workers", "ledger"}


@router.get("/admin", response_class=HTMLResponse)
@router.get("/admin/", response_class=HTMLResponse)
async def admin_index(request: Request, _admin: str = Depends(admin_guard)):
    return FileResponse(STATIC_DIR / "admin.html", media_type="text/html; charset=utf-8")


@router.get("/admin/static/{asset_name}")
async def admin_static(asset_name: str, _admin: str = Depends(admin_guard)):
    allowed = {
        "admin.css": "text/css; charset=utf-8",
        "admin.js": "application/javascript; charset=utf-8",
        "admin_i18n.js": "application/javascript; charset=utf-8",
    }
    if asset_name not in allowed:
        raise HTTPException(status_code=404, detail="asset not found")
    return FileResponse(STATIC_DIR / asset_name, media_type=allowed[asset_name])


@router.get("/admin/identities/{account_id}", response_class=HTMLResponse)
async def admin_identity_page(account_id: str, request: Request, _admin: str = Depends(admin_guard)):
    return FileResponse(STATIC_DIR / "admin.html", media_type="text/html; charset=utf-8")


@router.get("/admin/{tab}", response_class=HTMLResponse)
@router.get("/admin/{tab}/", response_class=HTMLResponse)
async def admin_tab_page(tab: str, request: Request, _admin: str = Depends(admin_guard)):
    if tab not in ADMIN_SPA_TABS:
        raise HTTPException(status_code=404, detail="admin page not found")
    return FileResponse(STATIC_DIR / "admin.html", media_type="text/html; charset=utf-8")


@router.get("/admin/api/me")
async def admin_me(request: Request, admin_email: str = Depends(admin_guard)):
    state: GatewayState = request.app.state.gw
    return {
        "email": admin_email,
        "node_id": state.settings.gateway_node_id,
        "role": state.settings.gateway_role,
        "public_url": state.settings.gateway_public_url,
    }


@router.get("/admin/api/overview")
async def admin_overview(
    request: Request,
    hours: int = Query(default=24, ge=1, le=720),
    _admin: str = Depends(admin_guard),
):
    state: GatewayState = request.app.state.gw
    stats = await state.db.get_overview_stats(hours=hours)
    settings_map = await state.get_runtime_settings()
    workers = await state.get_workers()
    nodes = await state.redis.list_active_nodes()
    global_inflight = await state.redis.get_global_inflight()

    worker_live = []
    total_active_ctx = 0
    for w in workers:
        wid = w["worker_id"]
        cur_w, cur_c = await state.redis.get_worker_load(wid)
        total_active_ctx += cur_c
        tel = await state.redis.get_worker_telemetry(wid)
        worker_live.append(
            {
                **w,
                "active_requests": cur_w,
                "active_ctx_tokens": cur_c,
                "telemetry": tel,
            }
        )

    conc = settings_map.get("concurrency_limits") or {}
    cfg_global_max = int(conc.get("max_concurrent_requests", 10))
    cfg_global_ctx = int(conc.get("max_active_ctx_tokens", 0))
    enabled_workers = [w for w in worker_live if w.get("enabled")]
    eff_max_conc = cfg_global_max if cfg_global_max > 0 else sum(int(w.get("max_concurrent") or 0) for w in enabled_workers)
    if not enabled_workers:
        eff_max_ctx = cfg_global_ctx
    else:
        worker_ctxs = [(int(w.get("max_active_ctx") or 0) or cfg_global_ctx) for w in enabled_workers]
        eff_max_ctx = 0 if any(c <= 0 for c in worker_ctxs) else sum(worker_ctxs)
    return {
        **stats,
        "live": {
            "global_inflight": global_inflight,
            "max_concurrent_requests": eff_max_conc,
            "total_active_ctx_tokens": total_active_ctx,
            "max_active_ctx_tokens": eff_max_ctx,
            "db_ok": await state.db.ping(),
            "redis_ok": await state.redis.ping(),
            "nodes": nodes,
            "workers": worker_live,
        },
        "runtime_settings": settings_map,
    }


@router.get("/admin/api/policy")
async def get_policy(request: Request, _admin: str = Depends(admin_guard)):
    state: GatewayState = request.app.state.gw
    return {
        "runtime_settings": await state.get_runtime_settings(),
        "profiles": await state.get_profiles(),
        "workers": await state.get_workers(),
    }


@router.put("/admin/api/policy")
async def update_policy(request: Request, payload: dict[str, Any], _admin: str = Depends(admin_guard)):
    state: GatewayState = request.app.state.gw
    try:
        updated = await state.db.update_runtime_settings(payload)
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await state.invalidate_all_caches("runtime_settings")
    return {"ok": True, "runtime_settings": updated}


@router.put("/admin/api/profiles/{profile_id}")
async def update_profile(profile_id: str, payload: dict[str, Any], request: Request, _admin: str = Depends(admin_guard)):
    state: GatewayState = request.app.state.gw
    try:
        prof = await state.db.upsert_profile(profile_id, payload)
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await state.invalidate_all_caches("profiles")
    return {"ok": True, "profile": prof}


@router.put("/admin/api/workers/{worker_id}")
async def upsert_worker(worker_id: str, payload: dict[str, Any], request: Request, _admin: str = Depends(admin_guard)):
    state: GatewayState = request.app.state.gw
    try:
        w = await state.db.upsert_worker(worker_id, payload)
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await state.invalidate_all_caches("workers")
    return {"ok": True, "worker": w}


@router.delete("/admin/api/workers/{worker_id}")
async def delete_worker(worker_id: str, request: Request, _admin: str = Depends(admin_guard)):
    state: GatewayState = request.app.state.gw
    ok = await state.db.delete_worker(worker_id)
    await state.invalidate_all_caches("workers")
    return {"ok": ok}


@router.get("/admin/api/identities")
async def list_identities(
    request: Request,
    q: str = Query(default=""),
    status: str = Query(default=""),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _admin: str = Depends(admin_guard),
):
    state: GatewayState = request.app.state.gw
    return await state.db.search_identities(q=q, status=status, limit=limit, offset=offset)


@router.get("/admin/api/identities/{account_id}")
async def get_identity(account_id: str, request: Request, _admin: str = Depends(admin_guard)):
    state: GatewayState = request.app.state.gw
    detail = await state.db.get_identity_detail(account_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="account not found")
    return detail


@router.patch("/admin/api/identities/{account_id}")
async def patch_identity(account_id: str, payload: dict[str, Any], request: Request, _admin: str = Depends(admin_guard)):
    state: GatewayState = request.app.state.gw
    try:
        detail = await state.db.update_account(account_id, payload)
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if detail is None:
        raise HTTPException(status_code=404, detail="account not found")
    return {"ok": True, **detail}


class ManualKeyCreate(BaseModel):
    quota_credits: int = Field(default=30_000_000, ge=0)
    note: str = Field(default="", max_length=120)
    label: str = Field(default="admin-issued", max_length=64)


@router.post("/admin/api/identities/manual-key")
async def create_manual_key(body: ManualKeyCreate, request: Request, _admin: str = Depends(admin_guard)):
    state: GatewayState = request.app.state.gw
    res = await state.db.create_manual_account_and_key(
        quota_credits=body.quota_credits,
        note=body.note,
        label=body.label,
    )
    return {"ok": True, **res}


class TicketGrant(BaseModel):
    credit_amount: int = Field(default=0, ge=0)


@router.post("/admin/api/identities/{account_id}/tickets")
async def grant_ticket(account_id: str, body: TicketGrant, request: Request, _admin: str = Depends(admin_guard)):
    state: GatewayState = request.app.state.gw
    tkt = await state.db.grant_ticket(account_id=account_id, source="admin", credit_amount=body.credit_amount)
    return {"ok": True, "ticket": tkt}


@router.patch("/admin/api/devices/{device_id_hash}")
async def patch_device(device_id_hash: str, payload: dict[str, Any], request: Request, _admin: str = Depends(admin_guard)):
    state: GatewayState = request.app.state.gw
    status = str(payload.get("status") or "")
    if status not in ("active", "suspended", "banned"):
        raise HTTPException(status_code=400, detail="status must be active | suspended | banned")
    ok = await state.db.update_device_status(device_id_hash, status)
    return {"ok": ok}


@router.patch("/admin/api/keys/{key_id}")
async def patch_key(key_id: str, payload: dict[str, Any], request: Request, _admin: str = Depends(admin_guard)):
    state: GatewayState = request.app.state.gw
    status = str(payload.get("status") or "")
    if status not in ("active", "disabled", "revoked"):
        raise HTTPException(status_code=400, detail="status must be active | disabled | revoked")
    ok = await state.db.update_key_status(key_id, status)
    return {"ok": ok}


@router.get("/admin/api/ledger")
async def get_ledger(
    request: Request,
    status: str = Query(default=""),
    profile_id: str = Query(default=""),
    account_id: str = Query(default=""),
    limit: int = Query(default=100, ge=1, le=300),
    offset: int = Query(default=0, ge=0),
    _admin: str = Depends(admin_guard),
):
    state: GatewayState = request.app.state.gw
    return await state.db.list_ledger(status=status, profile_id=profile_id, account_id=account_id, limit=limit, offset=offset)
