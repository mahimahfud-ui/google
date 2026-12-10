"""Credential capture helpers — in-memory ring buffer + JSONL append."""
from __future__ import annotations

import json
import logging
import threading
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any

from flask import Flask, current_app, has_request_context, request

logger = logging.getLogger("adminlog")
_lock = threading.Lock()


def init_capture(app: Flask) -> None:
    """Attach a per-app capture deque so tests do not leak state."""
    app.extensions["captures"] = deque(maxlen=400)
    app.extensions["captures_lock"] = _lock
    # Ensure parent dirs exist for log/capture files (best-effort).
    for key in ("CAPTURE_FILE", "LOG_FILE"):
        path = app.config.get(key)
        if path is not None:
            try:
                Path(path).parent.mkdir(parents=True, exist_ok=True)
            except OSError:
                pass


def _captures() -> deque:
    return current_app.extensions["captures"]


def _cap_lock() -> threading.Lock:
    return current_app.extensions["captures_lock"]


def client_ip() -> str:
    """Client IP after ProxyFix normalises X-Forwarded-For."""
    if has_request_context() and request.access_route:
        return request.access_route[0] or "unknown"
    return "unknown"


def payload() -> dict[str, str]:
    """Parse JSON object, JSON list, or form body; truncate values at 800."""
    data = request.get_json(silent=True)
    if isinstance(data, dict):
        src: dict[str, Any] = data
    elif isinstance(data, list):
        src = {"items": data}
    else:
        src = request.form.to_dict()
    out: dict[str, str] = {}
    for key, value in src.items():
        if value is None:
            continue
        out[str(key)] = str(value)[:800]
    return out


def capture(kind: str, data: dict[str, str]) -> dict[str, Any]:
    """Record a capture event to memory, JSONL, and the admin log."""
    record: dict[str, Any] = {
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "kind": kind,
        "ip": client_ip(),
        "ua": (request.headers.get("User-Agent") or "")[:300],
        "data": {k: v for k, v in data.items() if v != ""},
    }
    lock = _cap_lock()
    with lock:
        _captures().appendleft(record)
        try:
            path = current_app.config["CAPTURE_FILE"]
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        except OSError as exc:
            logger.info("!! could not write capture file: %s", exc)
    lines = [
        "",
        "=" * 66,
        f"[{kind.upper()}] {record['time']}",
        f"IP : {record['ip']}",
        f"UA : {record['ua'] or '-'}",
    ]
    for key, value in record["data"].items():
        lines.append(f"{key:<12}: {value}")
    lines.append("=" * 66)
    logger.info("\n".join(lines))
    return record


def all_records() -> list[dict[str, Any]]:
    with _cap_lock():
        return list(_captures())


def clear_records() -> None:
    with _cap_lock():
        _captures().clear()
