from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from logging.handlers import TimedRotatingFileHandler
from pathlib import Path
from typing import Any

_BASE_DIR = Path(__file__).resolve().parent.parent

_req_logger: logging.Logger | None = None
_err_logger: logging.Logger | None = None
_console_logger = logging.getLogger("eke_hive_gateway.events")


def configure_audit_logging(log_dir: str = "logs", retention_days: int = 30) -> Path:
    """Initialize daily-rotated JSONL loggers for requests and errors (Zero-PII metadata only)."""
    global _req_logger, _err_logger

    base = Path(log_dir)
    if not base.is_absolute():
        base = _BASE_DIR / base
    base.mkdir(parents=True, exist_ok=True)

    # Ensure console logger emits to uvicorn's stderr/journalctl
    if not _console_logger.handlers:
        h = logging.StreamHandler()
        h.setFormatter(logging.Formatter("%(levelname)s [ehg] %(message)s"))
        _console_logger.addHandler(h)
        _console_logger.setLevel(logging.INFO)
        _console_logger.propagate = False

    def _make_jsonl_logger(name: str, filename: str) -> logging.Logger:
        lg = logging.getLogger(name)
        for existing in list(lg.handlers):
            lg.removeHandler(existing)
            try:
                existing.close()
            except Exception:
                pass
        handler = TimedRotatingFileHandler(
            filename=str(base / filename),
            when="midnight",
            interval=1,
            backupCount=max(1, int(retention_days)),
            encoding="utf-8",
            utc=False,
        )
        handler.setFormatter(logging.Formatter("%(message)s"))
        lg.addHandler(handler)
        lg.setLevel(logging.INFO)
        lg.propagate = False
        return lg

    _req_logger = _make_jsonl_logger("eke_hive_gateway.jsonl.requests", "requests.jsonl")
    _err_logger = _make_jsonl_logger("eke_hive_gateway.jsonl.errors", "errors.jsonl")
    return base


def _is_problem_event(event: str, payload: dict[str, Any]) -> bool:
    http_status = int(payload.get("http_status") or 0)
    status = str(payload.get("status") or "")
    if http_status >= 400:
        return True
    if status in ("error", "cancelled", "quota_exceeded", "rate_limited", "context_exceeded", "rejected"):
        return True
    if event.endswith(".error") or event.endswith(".rejected") or event == "http.exception":
        return True
    return False


def log_event(event: str, **fields: Any) -> None:
    """Emit a single Zero-PII JSONL audit record (and mirror errors/problems to errors.jsonl + journalctl)."""
    rec: dict[str, Any] = {
        "ts": datetime.now(timezone.utc).astimezone().isoformat(timespec="milliseconds"),
        "event": event,
    }
    for k, v in fields.items():
        if v is not None:
            rec[k] = v

    line = json.dumps(rec, ensure_ascii=False, separators=(",", ":"), default=str)
    if _req_logger is not None:
        _req_logger.info(line)

    is_err = _is_problem_event(event, rec)
    if is_err and _err_logger is not None:
        _err_logger.info(line)

    # Compact summary to journalctl for key lifecycle events and all problems
    if is_err or event in ("chat.done", "keys.issue", "ticket.redeem", "account.delete", "admin.action"):
        parts = [f"event={event}"]
        for key in (
            "request_id",
            "method",
            "path",
            "account_id",
            "key_prefix",
            "profile_id",
            "requested_model",
            "worker_id",
            "status",
            "http_status",
            "prompt_tokens",
            "cached_tokens",
            "completion_tokens",
            "credits_charged",
            "ttft_ms",
            "latency_ms",
            "error_code",
            "error_message",
        ):
            val = rec.get(key)
            if val is not None and val != "":
                parts.append(f"{key}={val}")
        summary = " ".join(parts)
        if is_err:
            _console_logger.warning(summary)
        else:
            _console_logger.info(summary)
