from __future__ import annotations

import json
import time
from typing import Any

from redis.asyncio import Redis

ACQUIRE_SLOT_LUA = """
local k_worker   = KEYS[1]
local k_ctx      = KEYS[2]
local k_profile  = KEYS[3]
local k_key      = KEYS[4]
local k_global   = KEYS[5]

local req_id       = ARGV[1]
local now          = tonumber(ARGV[2])
local expires_at   = tonumber(ARGV[3])
local req_ctx      = tonumber(ARGV[4])
local worker_max   = tonumber(ARGV[5])
local ctx_max      = tonumber(ARGV[6])
local profile_max  = tonumber(ARGV[7])
local key_max      = tonumber(ARGV[8])
local global_max   = tonumber(ARGV[9])
local ttl_sec      = tonumber(ARGV[10])

-- Prune expired worker slots and corresponding ctx entries
local expired = redis.call('ZRANGEBYSCORE', k_worker, '-inf', now)
if #expired > 0 then
    redis.call('ZREM', k_worker, unpack(expired))
    redis.call('HDEL', k_ctx, unpack(expired))
end
redis.call('ZREMRANGEBYSCORE', k_profile, '-inf', now)
redis.call('ZREMRANGEBYSCORE', k_key, '-inf', now)
redis.call('ZREMRANGEBYSCORE', k_global, '-inf', now)

local cur_key     = redis.call('ZCARD', k_key)
local cur_profile = redis.call('ZCARD', k_profile)
local cur_worker  = redis.call('ZCARD', k_worker)
local cur_global  = redis.call('ZCARD', k_global)

local cur_ctx = 0
local ctx_vals = redis.call('HVALS', k_ctx)
for i = 1, #ctx_vals do
    cur_ctx = cur_ctx + (tonumber(ctx_vals[i]) or 0)
end

if key_max > 0 and cur_key >= key_max then
    return {'rejected', 'per_key_concurrency', tostring(cur_key), tostring(cur_ctx)}
end
if profile_max > 0 and cur_profile >= profile_max then
    return {'rejected', 'profile_concurrency', tostring(cur_profile), tostring(cur_ctx)}
end
if worker_max > 0 and cur_worker >= worker_max then
    return {'rejected', 'worker_concurrency', tostring(cur_worker), tostring(cur_ctx)}
end
if global_max > 0 and cur_global >= global_max then
    return {'rejected', 'global_concurrency', tostring(cur_global), tostring(cur_ctx)}
end
if ctx_max > 0 and cur_worker > 0 and (cur_ctx + req_ctx) > ctx_max then
    return {'rejected', 'active_context_budget', tostring(cur_worker), tostring(cur_ctx)}
end

redis.call('ZADD', k_worker, expires_at, req_id)
redis.call('HSET', k_ctx, req_id, tostring(req_ctx))
redis.call('ZADD', k_profile, expires_at, req_id)
redis.call('ZADD', k_key, expires_at, req_id)
redis.call('ZADD', k_global, expires_at, req_id)

local pad_ttl = ttl_sec + 60
redis.call('EXPIRE', k_worker, pad_ttl)
redis.call('EXPIRE', k_ctx, pad_ttl)
redis.call('EXPIRE', k_profile, pad_ttl)
redis.call('EXPIRE', k_key, pad_ttl)
redis.call('EXPIRE', k_global, pad_ttl)

return {'ok', tostring(cur_worker + 1), tostring(cur_ctx + req_ctx)}
"""

RELEASE_SLOT_LUA = """
local k_worker   = KEYS[1]
local k_ctx      = KEYS[2]
local k_profile  = KEYS[3]
local k_key      = KEYS[4]
local k_global   = KEYS[5]
local req_id     = ARGV[1]

redis.call('ZREM', k_worker, req_id)
redis.call('HDEL', k_ctx, req_id)
redis.call('ZREM', k_profile, req_id)
redis.call('ZREM', k_key, req_id)
redis.call('ZREM', k_global, req_id)
return 1
"""

WORKER_LOAD_LUA = """
local k_worker = KEYS[1]
local k_ctx    = KEYS[2]
local now      = tonumber(ARGV[1])

local expired = redis.call('ZRANGEBYSCORE', k_worker, '-inf', now)
if #expired > 0 then
    redis.call('ZREM', k_worker, unpack(expired))
    redis.call('HDEL', k_ctx, unpack(expired))
end
local cur_worker = redis.call('ZCARD', k_worker)
local cur_ctx = 0
local ctx_vals = redis.call('HVALS', k_ctx)
for i = 1, #ctx_vals do
    cur_ctx = cur_ctx + (tonumber(ctx_vals[i]) or 0)
end
return {tostring(cur_worker), tostring(cur_ctx)}
"""

RATE_LIMIT_LUA = """
local key = KEYS[1]
local limit = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local cur = redis.call('INCR', key)
if cur == 1 then
    redis.call('EXPIRE', key, window)
end
if cur > limit then
    return {0, cur}
end
return {1, cur}
"""

INVALIDATE_CHANNEL = "ehg:invalidate"


class RedisStore:
    def __init__(self, redis_url: str, slot_ttl_s: int = 900) -> None:
        self.redis_url = redis_url
        self.slot_ttl_s = slot_ttl_s
        self.client: Redis | None = None
        self._acquire_script = None
        self._release_script = None
        self._load_script = None
        self._rl_script = None

    async def connect(self) -> None:
        self.client = Redis.from_url(self.redis_url, decode_responses=True, socket_timeout=5.0, socket_connect_timeout=5.0)
        await self.client.ping()
        self._acquire_script = self.client.register_script(ACQUIRE_SLOT_LUA)
        self._release_script = self.client.register_script(RELEASE_SLOT_LUA)
        self._load_script = self.client.register_script(WORKER_LOAD_LUA)
        self._rl_script = self.client.register_script(RATE_LIMIT_LUA)

    async def close(self) -> None:
        if self.client is not None:
            await self.client.aclose()
            self.client = None

    async def ping(self) -> bool:
        if self.client is None:
            return False
        try:
            return bool(await self.client.ping())
        except Exception:
            return False

    def _slot_keys(self, worker_id: str, profile_id: str, key_id: str) -> list[str]:
        return [
            f"ehg:inflight:worker:{worker_id}",
            f"ehg:ctx:worker:{worker_id}",
            f"ehg:inflight:profile:{worker_id}:{profile_id}",
            f"ehg:inflight:key:{key_id}",
            "ehg:inflight:global",
        ]

    async def acquire_slot(
        self,
        *,
        req_id: str,
        worker_id: str,
        profile_id: str,
        key_id: str,
        est_ctx: int,
        worker_max: int,
        ctx_max: int,
        profile_max: int,
        key_max: int,
        global_max: int,
    ) -> tuple[bool, str, int, int]:
        assert self._acquire_script is not None
        now = int(time.time())
        expires_at = now + self.slot_ttl_s
        res = await self._acquire_script(
            keys=self._slot_keys(worker_id, profile_id, key_id),
            args=[
                req_id,
                now,
                expires_at,
                max(1, int(est_ctx)),
                max(0, int(worker_max)),
                max(0, int(ctx_max)),
                max(0, int(profile_max)),
                max(0, int(key_max)),
                max(0, int(global_max)),
                self.slot_ttl_s,
            ],
        )
        if res and res[0] == "ok":
            return True, "ok", int(res[1]), int(res[2])
        reason = str(res[1]) if res and len(res) > 1 else "busy"
        cur_w = int(res[2]) if res and len(res) > 2 else 0
        cur_c = int(res[3]) if res and len(res) > 3 else 0
        return False, reason, cur_w, cur_c

    async def release_slot(self, *, req_id: str, worker_id: str, profile_id: str, key_id: str) -> None:
        if self._release_script is None:
            return
        try:
            await self._release_script(
                keys=self._slot_keys(worker_id, profile_id, key_id),
                args=[req_id],
            )
        except Exception:
            pass

    async def get_worker_load(self, worker_id: str) -> tuple[int, int]:
        assert self._load_script is not None
        now = int(time.time())
        res = await self._load_script(
            keys=[f"ehg:inflight:worker:{worker_id}", f"ehg:ctx:worker:{worker_id}"],
            args=[now],
        )
        return int(res[0]), int(res[1])

    async def get_global_inflight(self) -> int:
        assert self.client is not None
        now = int(time.time())
        await self.client.zremrangebyscore("ehg:inflight:global", "-inf", now)
        return int(await self.client.zcard("ehg:inflight:global"))

    async def check_rate_limit(self, bucket: str, limit: int, window_s: int = 60) -> tuple[bool, int]:
        if limit <= 0 or self._rl_script is None:
            return True, 0
        res = await self._rl_script(keys=[f"ehg:rl:{bucket}"], args=[limit, window_s])
        return bool(int(res[0]) == 1), int(res[1])

    async def create_attestation_challenge(self, challenge_id: str, payload: dict[str, Any], ttl_s: int = 120) -> None:
        assert self.client is not None
        await self.client.set(
            f"ehg:att_chg:{challenge_id}",
            json.dumps(payload, ensure_ascii=False),
            ex=max(10, int(ttl_s)),
        )

    async def consume_attestation_challenge(self, challenge_id: str) -> dict[str, Any] | None:
        """Atomically fetch and delete a one-time attestation challenge (prevents replay)."""
        assert self.client is not None
        raw = await self.client.getdel(f"ehg:att_chg:{challenge_id}")
        if not raw:
            return None
        try:
            data = json.loads(raw)
            return data if isinstance(data, dict) else None
        except ValueError:
            return None

    async def get_json(self, key: str) -> Any | None:
        assert self.client is not None
        raw = await self.client.get(f"ehg:cache:{key}")
        if raw is None:
            return None
        try:
            return json.loads(raw)
        except ValueError:
            return None

    async def set_json(self, key: str, value: Any, ttl_s: int = 30) -> None:
        assert self.client is not None
        await self.client.set(f"ehg:cache:{key}", json.dumps(value, ensure_ascii=False), ex=ttl_s)

    async def delete_cache(self, *keys: str) -> None:
        assert self.client is not None
        if keys:
            await self.client.delete(*[f"ehg:cache:{k}" for k in keys])

    async def publish_invalidation(self, scope: str) -> None:
        assert self.client is not None
        await self.client.publish(INVALIDATE_CHANNEL, scope)

    async def set_worker_telemetry(self, worker_id: str, payload: dict[str, Any], ttl_s: int = 60) -> None:
        assert self.client is not None
        await self.client.set(f"ehg:telemetry:worker:{worker_id}", json.dumps(payload, ensure_ascii=False), ex=ttl_s)

    async def get_worker_telemetry(self, worker_id: str) -> dict[str, Any] | None:
        assert self.client is not None
        raw = await self.client.get(f"ehg:telemetry:worker:{worker_id}")
        if not raw:
            return None
        try:
            return json.loads(raw)
        except ValueError:
            return None

    async def mark_worker_unhealthy(self, worker_id: str, reason: str = "connect_failed", ttl_s: int = 15) -> None:
        """Open a short circuit breaker for a worker that just failed pre-response."""
        if self.client is None:
            return
        try:
            payload = {"reason": reason[:120], "ts": int(time.time())}
            await self.client.set(
                f"ehg:circuit:worker:{worker_id}",
                json.dumps(payload, ensure_ascii=False),
                ex=max(3, int(ttl_s)),
            )
        except Exception:
            pass

    async def is_worker_circuit_open(self, worker_id: str) -> bool:
        if self.client is None:
            return False
        try:
            return bool(await self.client.exists(f"ehg:circuit:worker:{worker_id}"))
        except Exception:
            return False

    async def clear_worker_circuit(self, worker_id: str) -> None:
        if self.client is None:
            return
        try:
            await self.client.delete(f"ehg:circuit:worker:{worker_id}")
        except Exception:
            pass

    async def heartbeat_node(self, node_id: str, role: str, public_url: str) -> None:
        assert self.client is not None
        payload = {
            "node_id": node_id,
            "role": role,
            "public_url": public_url,
            "ts": int(time.time()),
        }
        await self.client.set(f"ehg:node:{node_id}", json.dumps(payload, ensure_ascii=False), ex=45)

    async def list_active_nodes(self) -> list[dict[str, Any]]:
        assert self.client is not None
        keys = []
        async for k in self.client.scan_iter(match="ehg:node:*"):
            keys.append(k)
        if not keys:
            return []
        vals = await self.client.mget(keys)
        out = []
        for v in vals:
            if not v:
                continue
            try:
                out.append(json.loads(v))
            except ValueError:
                pass
        out.sort(key=lambda x: x.get("node_id", ""))
        return out
