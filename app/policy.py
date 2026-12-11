from __future__ import annotations

import base64
import json
import math
import struct
from dataclasses import dataclass
from typing import Any

THINKING_LEVELS: dict[str, int] = {
    "none": 0,
    "off": 0,
    "low": 1,
    "medium": 2,
    "high": 2,
    "xhigh": 3,
    "max": 3,
}
CANONICAL_LEVEL_BY_RANK: dict[int, str] = {
    0: "none",
    1: "low",
    2: "high",
    3: "xhigh",
}
SUPPORTED_THINKING_ORDER: tuple[str, ...] = ("none", "low", "high", "xhigh")


def normalize_thinking_level(raw: Any) -> str | None:
    if raw is None:
        return None
    if isinstance(raw, bool):
        return "high" if raw else "none"
    if isinstance(raw, (int, float)):
        val = int(raw)
        if val <= 0:
            return "none"
        if val <= 33:
            return "low"
        if val <= 85:
            return "high"
        return "xhigh"
    s = str(raw).strip().lower()
    if s in ("none", "off", "false", "0", "disabled"):
        return "none"
    if s in ("low", "minimal"):
        return "low"
    if s in ("medium", "med", "mid", "high"):
        return "high"
    if s in ("xhigh", "very_high", "max", "ultra", "100"):
        return "xhigh"
    return None


def level_rank(level: str) -> int:
    norm = normalize_thinking_level(level) or "high"
    return THINKING_LEVELS.get(norm, 2)


def min_thinking_level(*levels: str | None) -> str:
    valid = [normalize_thinking_level(x) for x in levels if x is not None]
    valid = [x for x in valid if x is not None]
    if not valid:
        return "high"
    best_rank = min(level_rank(x) for x in valid)
    return CANONICAL_LEVEL_BY_RANK.get(best_rank, "high")


def allowed_thinking_levels(max_level: str | None) -> list[str]:
    cap = level_rank(max_level or "high")
    return [lv for lv in SUPPORTED_THINKING_ORDER if level_rank(lv) <= cap]


def extract_requested_thinking(body: dict[str, Any]) -> str | None:
    if "reasoning_effort" in body:
        lv = normalize_thinking_level(body.get("reasoning_effort"))
        if lv is not None:
            return lv
    reasoning = body.get("reasoning")
    if isinstance(reasoning, dict) and "effort" in reasoning:
        lv = normalize_thinking_level(reasoning.get("effort"))
        if lv is not None:
            return lv
    ctk = body.get("chat_template_kwargs")
    if isinstance(ctk, dict):
        if "reasoning_effort" in ctk:
            lv = normalize_thinking_level(ctk.get("reasoning_effort"))
            if lv is not None:
                return lv
        if "enable_thinking" in ctk:
            lv = normalize_thinking_level(ctk.get("enable_thinking"))
            if lv is not None:
                return lv
        if "thinking" in ctk:
            lv = normalize_thinking_level(ctk.get("thinking"))
            if lv is not None:
                return lv
    if "thinking" in body:
        t = body.get("thinking")
        if isinstance(t, dict):
            ttype = str(t.get("type", "")).lower()
            if ttype == "disabled":
                return "none"
            if ttype == "enabled":
                return "high"
        else:
            lv = normalize_thinking_level(t)
            if lv is not None:
                return lv
    return None


_IMG_FACTOR = 32
_IMG_MIN_PX = 65_536
_IMG_MAX_PX = 8_192_000  # 8000 merged vision tokens * 32 * 32
_IMG_FALLBACK_TOKENS = 1024
_IMG_LOW_DETAIL_TOKENS = 256
_IMG_HEADER_B64_CHARS = 88_000  # ~66 KiB decoded header prefix (covers EXIF/ICC before JPEG SOF)


def _extract_image_dimensions(data: bytes) -> tuple[int, int] | None:
    """Parse (width, height) from common image headers without external dependencies."""
    n = len(data)
    if n < 10:
        return None
    # PNG: 8-byte signature + IHDR chunk (width, height at bytes 16..24)
    if data[:8] == b"\x89PNG\r\n\x1a\n" and n >= 24:
        w, h = struct.unpack(">II", data[16:24])
        return (w, h) if w > 0 and h > 0 else None
    # GIF87a / GIF89a
    if data[:6] in (b"GIF87a", b"GIF89a"):
        w, h = struct.unpack("<HH", data[6:10])
        return (w, h) if w > 0 and h > 0 else None
    # BMP
    if data[:2] == b"BM" and n >= 26:
        w, h = struct.unpack("<ii", data[18:26])
        h = abs(h)
        return (w, h) if w > 0 and h > 0 else None
    # WebP (RIFF....WEBP)
    if data[:4] == b"RIFF" and n >= 30 and data[8:12] == b"WEBP":
        chunk = data[12:16]
        if chunk == b"VP8X" and n >= 30:
            w = 1 + int.from_bytes(data[24:27], "little")
            h = 1 + int.from_bytes(data[27:30], "little")
            return (w, h) if w > 0 and h > 0 else None
        if chunk == b"VP8 " and n >= 30 and data[23:26] == b"\x9d\x01\x2a":
            w, h = struct.unpack("<HH", data[26:30])
            w &= 0x3FFF
            h &= 0x3FFF
            return (w, h) if w > 0 and h > 0 else None
        if chunk == b"VP8L" and n >= 25 and data[20] == 0x2F:
            bits = struct.unpack("<I", data[21:25])[0]
            w = (bits & 0x3FFF) + 1
            h = ((bits >> 14) & 0x3FFF) + 1
            return (w, h) if w > 0 and h > 0 else None
    # JPEG: scan marker segments until SOF0..SOF15 (excluding DHT/DAC/JPG)
    if data[:2] == b"\xff\xd8":
        i = 2
        while i + 4 <= n:
            if data[i] != 0xFF:
                i += 1
                continue
            while i < n and data[i] == 0xFF:
                i += 1
            if i >= n:
                break
            marker = data[i]
            i += 1
            if marker in (0xD8, 0xD9, 0x01) or 0xD0 <= marker <= 0xD7:
                continue
            if i + 2 > n:
                break
            seg_len = struct.unpack(">H", data[i : i + 2])[0]
            if seg_len < 2:
                break
            if (0xC0 <= marker <= 0xC3) or (0xC5 <= marker <= 0xC7) or (0xC9 <= marker <= 0xCB) or (0xCD <= marker <= 0xCF):
                if i + 7 <= n:
                    h, w = struct.unpack(">HH", data[i + 3 : i + 7])
                    return (w, h) if w > 0 and h > 0 else None
                break
            if marker == 0xDA:  # SOS: image scan data starts
                break
            i += seg_len
    return None


def _qwen4_image_tokens(width: int, height: int) -> int:
    """Exact Qwen4 16x16 patch + 2x2 merge (factor 32) vision token count plus start/end tokens."""
    if width <= 0 or height <= 0:
        return _IMG_FALLBACK_TOKENS
    f = _IMG_FACTOR
    hb = max(f, round(height / f) * f)
    wb = max(f, round(width / f) * f)
    if hb * wb > _IMG_MAX_PX:
        beta = math.sqrt(height * width / _IMG_MAX_PX)
        hb = max(f, math.floor(height / beta / f) * f)
        wb = max(f, math.floor(width / beta / f) * f)
    elif hb * wb < _IMG_MIN_PX:
        beta = math.sqrt(_IMG_MIN_PX / (height * width))
        hb = math.ceil(height * beta / f) * f
        wb = math.ceil(width * beta / f) * f
    return (hb // f) * (wb // f) + 2


def _decode_data_uri_prefix(uri: str) -> bytes | None:
    if not uri.startswith("data:"):
        return None
    comma = uri.find(",")
    if comma < 0 or ";base64" not in uri[:comma].lower():
        return None
    raw = uri[comma + 1 : comma + 1 + _IMG_HEADER_B64_CHARS]
    if "\n" in raw or "\r" in raw or " " in raw:
        raw = "".join(raw.split())
    usable = (len(raw) // 4) * 4
    if usable <= 0:
        return None
    try:
        return base64.b64decode(raw[:usable], validate=False)
    except Exception:
        return None


def _estimate_image_item_tokens(item: dict[str, Any]) -> int:
    url = ""
    detail = ""
    img_obj = item.get("image_url")
    if isinstance(img_obj, dict):
        url = str(img_obj.get("url") or "")
        detail = str(img_obj.get("detail") or "").lower()
    elif isinstance(img_obj, str):
        url = img_obj
    elif isinstance(item.get("url"), str):
        url = item["url"]
    elif isinstance(item.get("source"), dict):
        src = item["source"]
        if isinstance(src.get("data"), str):
            raw = src["data"][:_IMG_HEADER_B64_CHARS]
            usable = (len(raw) // 4) * 4
            if usable > 0:
                try:
                    dims = _extract_image_dimensions(base64.b64decode(raw[:usable], validate=False))
                    if dims is not None:
                        return _qwen4_image_tokens(dims[0], dims[1])
                except Exception:
                    pass
        elif isinstance(src.get("url"), str):
            url = src["url"]

    if url:
        header = _decode_data_uri_prefix(url)
        if header is not None:
            dims = _extract_image_dimensions(header)
            if dims is not None:
                return _qwen4_image_tokens(dims[0], dims[1])
    return _IMG_LOW_DETAIL_TOKENS if detail == "low" else _IMG_FALLBACK_TOKENS


def estimate_prompt_tokens(body: dict[str, Any]) -> int:
    """Calibrated Qwen4 token estimator separating ASCII/JSON (~3.5 chars/tok), non-ASCII/CJK (~1.5 chars/tok), and header-parsed image geometry."""
    ascii_chars = 0
    non_ascii_chars = 0
    msg_overhead = 0
    image_tokens = 0

    def add_text(s: str) -> None:
        nonlocal ascii_chars, non_ascii_chars
        if not s:
            return
        if s.isascii():
            ascii_chars += len(s)
        else:
            n_ascii = sum(1 for ch in s if ord(ch) < 128)
            ascii_chars += n_ascii
            non_ascii_chars += len(s) - n_ascii

    def add_json(obj: Any) -> None:
        add_text(json.dumps(obj, ensure_ascii=False, separators=(",", ":")))

    def walk_content(val: Any) -> None:
        nonlocal image_tokens
        if isinstance(val, str):
            add_text(val)
        elif isinstance(val, list):
            for item in val:
                if isinstance(item, str):
                    add_text(item)
                elif isinstance(item, dict):
                    itype = item.get("type")
                    if itype in ("image_url", "input_image", "image"):
                        image_tokens += _estimate_image_item_tokens(item)
                    elif "text" in item and isinstance(item["text"], str):
                        add_text(item["text"])
                    else:
                        add_json(item)
        elif isinstance(val, dict):
            add_json(val)

    messages = body.get("messages")
    if isinstance(messages, list):
        for m in messages:
            if not isinstance(m, dict):
                continue
            walk_content(m.get("content"))
            if "tool_calls" in m and m["tool_calls"]:
                add_json(m["tool_calls"])
            if "reasoning_content" in m and isinstance(m["reasoning_content"], str):
                add_text(m["reasoning_content"])
            if "name" in m and isinstance(m["name"], str):
                add_text(m["name"])
            msg_overhead += 8  # role / template framing overhead per message

    if "tools" in body and body["tools"]:
        add_json(body["tools"])

    # Calibrated against Qwen4-35B-A3B tokenizer (json_tools 3.76, code 3.91, kor ~1.7 non-ascii chars/tok)
    text_tokens = math.ceil(ascii_chars / 3.5 + non_ascii_chars / 1.5) + msg_overhead
    return max(16, text_tokens + image_tokens)


def compute_credits(prompt_tokens: int, cached_tokens: int, completion_tokens: int, rates: dict[str, Any]) -> int:
    p = max(0, int(prompt_tokens or 0))
    c = min(p, max(0, int(cached_tokens or 0)))
    uncached = max(0, p - c)
    comp = max(0, int(completion_tokens or 0))

    r_in = float(rates.get("uncached_input", 1.0))
    r_cached = float(rates.get("cached_input", 0.0))
    r_out = float(rates.get("output", 1.0))
    total = (uncached * r_in) + (c * r_cached) + (comp * r_out)
    return max(0, int(math.ceil(total)))


@dataclass
class EffectivePolicy:
    profile_id: str
    upstream_model: str
    effective_max_context: int
    effective_max_tokens: int
    effective_max_thinking_tokens: int
    thinking_requested: str
    thinking_applied: str
    thinking_clamped: bool
    max_tokens_clamped: bool
    priority: int
    hanja_filter: bool
    estimated_input_tokens: int
    estimated_reserve_credits: int
    transformed_body: dict[str, Any]


def apply_request_policy(
    raw_body: dict[str, Any],
    profile: dict[str, Any],
    runtime_settings: dict[str, Any],
    account_override: dict[str, Any],
    available_credits: int,
    quota_credits: int,
) -> tuple[EffectivePolicy | None, tuple[int, str, str] | None]:
    """
    Validate and transform an OpenAI chat completion request body.
    Returns (EffectivePolicy, None) or (None, (http_status, code, message)).
    """
    if quota_credits <= 0:
        return None, (402, "quota_exceeded", "This key currently has 0 credit quota. Please activate or add credits.")

    est_input = estimate_prompt_tokens(raw_body)

    # 1) Effective max_context_length (default 256K = 262144)
    ctx_candidates = [
        int(runtime_settings.get("max_context_length", 262_144)),
        int(profile.get("max_context_length", 262_144)),
    ]
    if account_override.get("max_context_length"):
        ctx_candidates.append(int(account_override["max_context_length"]))
    effective_max_ctx = max(1024, min(ctx_candidates))

    if est_input >= effective_max_ctx - 16:
        return None, (
            400,
            "context_length_exceeded",
            f"Estimated input context ({est_input:,} tokens) exceeds the allowed max_context_length ({effective_max_ctx:,}).",
        )

    # 2) Effective thinking level (default ceiling: high; requests above ceiling are clamped to ceiling)
    global_max_lv = str(runtime_settings.get("max_thinking_level", "high"))
    profile_max_lv = str(profile.get("max_thinking_level", "high"))
    profile_default_lv = str(profile.get("default_thinking_level", "high"))
    acct_max_lv = account_override.get("max_thinking_level")

    ceiling_lv = min_thinking_level(global_max_lv, profile_max_lv, acct_max_lv)
    requested_lv = extract_requested_thinking(raw_body)
    thinking_clamped = False

    if requested_lv is None:
        applied_lv = min_thinking_level(profile_default_lv, ceiling_lv)
        requested_str = ""
    else:
        requested_str = requested_lv
        if level_rank(requested_lv) > level_rank(ceiling_lv):
            applied_lv = ceiling_lv
            thinking_clamped = True
        else:
            applied_lv = requested_lv

    # 3) Effective max_tokens & max_thinking_tokens (clamp above ceiling to ceiling)
    prof_max_tok = int(profile.get("max_tokens", 32_768))
    if account_override.get("max_tokens"):
        prof_max_tok = min(prof_max_tok, int(account_override["max_tokens"]))
    ctx_remaining = max(16, effective_max_ctx - est_input)
    max_tok_ceiling = min(prof_max_tok, ctx_remaining)

    req_max_tok = raw_body.get("max_completion_tokens")
    if req_max_tok is None:
        req_max_tok = raw_body.get("max_tokens")

    max_tokens_clamped = False
    if req_max_tok is None:
        effective_max_tok = max_tok_ceiling
    else:
        try:
            req_mt = int(req_max_tok)
        except (TypeError, ValueError):
            req_mt = max_tok_ceiling
        if req_mt <= 0 or req_mt > max_tok_ceiling:
            effective_max_tok = max_tok_ceiling
            max_tokens_clamped = req_mt > max_tok_ceiling
        else:
            effective_max_tok = req_mt

    # Credit-based clamping
    rates = runtime_settings.get("credit_rates") or {"uncached_input": 1.0, "cached_input": 0.0, "output": 1.0}
    conc = runtime_settings.get("concurrency_limits") or {}
    min_out = max(16, int(conc.get("min_reserve_output_tokens", 128)))

    r_in = float(rates.get("uncached_input", 1.0))
    r_out = float(rates.get("output", 1.0))
    est_in_cost = int(math.ceil(est_input * r_in))

    if available_credits <= 0:
        return None, (402, "quota_exceeded", "Insufficient remaining credits.")

    if r_out > 0:
        # Reserve pessimistically assuming uncached input + max_tokens output,
        # but allow cached-heavy requests if remaining >= min_out * r_out
        if available_credits < int(math.ceil(min_out * r_out)):
            return None, (402, "quota_exceeded", "Remaining credits below minimum practical output budget.")
        # Compute affordable output tokens against remaining credits
        budget_after_in = available_credits - min(est_in_cost, int(available_credits * 0.8))
        affordable_out = int(budget_after_in // r_out)
        if affordable_out < min_out:
            # If full uncached input would exceed balance, still allow if balance covers at least min_out*r_out
            # (e.g. heavily cached conversation where cached_input=0.0)
            affordable_out = max(min_out, int((available_credits * 0.5) // r_out))
        if effective_max_tok > affordable_out:
            effective_max_tok = max(min_out, affordable_out)
            max_tokens_clamped = True

    est_reserve = min(
        available_credits,
        compute_credits(est_input, 0, effective_max_tok, rates),
    )
    if est_reserve <= 0 and (r_in > 0 or r_out > 0):
        est_reserve = 1

    # max_thinking_tokens clamping
    prof_max_think = int(profile.get("max_thinking_tokens", 16_384))
    if account_override.get("max_thinking_tokens") is not None:
        prof_max_think = min(prof_max_think, int(account_override["max_thinking_tokens"]))
    req_think_cap = raw_body.get("max_thinking_tokens")
    if req_think_cap is None:
        req_think_cap = raw_body.get("thinking_token_budget")
    if applied_lv == "none":
        effective_think_tok = 0
    elif req_think_cap is not None:
        try:
            effective_think_tok = max(0, min(int(req_think_cap), prof_max_think))
        except (TypeError, ValueError):
            effective_think_tok = prof_max_think
    else:
        effective_think_tok = prof_max_think

    # 4) Construct sanitized upstream payload (strip client-spoofed priority/service_tier)
    out = dict(raw_body)
    out.pop("priority", None)
    out.pop("service_tier", None)
    out.pop("max_completion_tokens", None)
    out.pop("thinking_token_budget", None)
    out.pop("reasoning", None)
    out.pop("thinking", None)

    out["model"] = str(profile.get("upstream_model") or "qwen4-35b-a3b")
    out["max_tokens"] = effective_max_tok
    out["priority"] = int(profile.get("priority", 0))

    # Normalize thinking fields for Eke Hive
    ctk = dict(out.get("chat_template_kwargs")) if isinstance(out.get("chat_template_kwargs"), dict) else {}
    ctk.pop("reasoning_effort", None)
    ctk.pop("thinking", None)
    if applied_lv == "none":
        out["reasoning_effort"] = "none"
        ctk["enable_thinking"] = False
        out.pop("max_thinking_tokens", None)
    else:
        out["reasoning_effort"] = applied_lv
        ctk["enable_thinking"] = True
        if effective_think_tok > 0:
            out["max_thinking_tokens"] = effective_think_tok
    out["chat_template_kwargs"] = ctk

    # Opt-in mode-separated sampling defaults (fills only omitted client fields when enabled)
    msd = runtime_settings.get("mode_sampling_defaults")
    if isinstance(msd, dict) and bool(msd.get("enabled", False)):
        preset_key = "non_thinking" if applied_lv == "none" else "thinking"
        preset = msd.get(preset_key)
        if isinstance(preset, dict):
            for field in ("temperature", "top_p", "top_k", "min_p", "presence_penalty", "frequency_penalty"):
                if field not in out or out.get(field) is None:
                    val = preset.get(field)
                    if val is not None:
                        out[field] = val

    hanja = bool(profile.get("hanja_filter", True))
    if "hanja_filter" not in out:
        # Omit hanja_filter when profile enables it so Eke Hive applies its soft server
        # default (Δ=5) instead of forcing a hard infinity mask; explicitly pass False only to disable.
        if not hanja:
            out["hanja_filter"] = False

    if out.get("stream"):
        so = dict(out.get("stream_options")) if isinstance(out.get("stream_options"), dict) else {}
        so["include_usage"] = True
        out["stream_options"] = so

    return EffectivePolicy(
        profile_id=str(profile["profile_id"]),
        upstream_model=out["model"],
        effective_max_context=effective_max_ctx,
        effective_max_tokens=effective_max_tok,
        effective_max_thinking_tokens=effective_think_tok,
        thinking_requested=requested_str,
        thinking_applied=applied_lv,
        thinking_clamped=thinking_clamped,
        max_tokens_clamped=max_tokens_clamped,
        priority=out["priority"],
        hanja_filter=bool(out.get("hanja_filter", hanja)),
        estimated_input_tokens=est_input,
        estimated_reserve_credits=est_reserve,
        transformed_body=out,
    ), None
