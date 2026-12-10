"""Basic-auth gate for the admin panel with per-IP failure throttling."""
from __future__ import annotations

import secrets
import time
from collections import defaultdict, deque
from collections.abc import Callable
from functools import wraps
from typing import Any, TypeVar

from flask import Response, current_app, request

F = TypeVar("F", bound=Callable[..., Any])

_failures: dict[str, deque[float]] = defaultdict(deque)
_fail_lock = __import__("threading").Lock()
_WINDOW = 60.0
_MAX_FAILS = 10


def _client_key() -> str:
    if request.access_route:
        return request.access_route[0] or "unknown"
    return request.remote_addr or "unknown"


def _note_failure(ip: str) -> None:
    now = time.time()
    with _fail_lock:
        bucket = _failures[ip]
        while bucket and now - bucket[0] > _WINDOW:
            bucket.popleft()
        bucket.append(now)


def _too_many_failures(ip: str) -> bool:
    now = time.time()
    with _fail_lock:
        bucket = _failures[ip]
        while bucket and now - bucket[0] > _WINDOW:
            bucket.popleft()
        return len(bucket) >= _MAX_FAILS


def check_auth() -> bool:
    """Constant-time compare of Basic-Auth credentials against config."""
    auth = request.authorization
    if not auth or auth.username is None or auth.password is None:
        return False
    user_ok = secrets.compare_digest(
        auth.username, current_app.config["ADMIN_USER"]
    )
    pass_ok = secrets.compare_digest(
        auth.password, current_app.config["ADMIN_PASS"]
    )
    return bool(user_ok and pass_ok)


def auth_required(view: F) -> F:
    """Require valid Basic Auth; throttle repeated failures per IP."""

    @wraps(view)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        ip = _client_key()
        if _too_many_failures(ip):
            resp = Response("Too many attempts", 429, mimetype="text/plain")
            resp.headers["Retry-After"] = "60"
            return resp
        if check_auth():
            return view(*args, **kwargs)
        _note_failure(ip)
        return Response(
            "Authentication required",
            401,
            {
                "WWW-Authenticate": 'Basic realm="Admin"',
                "Content-Type": "text/plain",
            },
        )

    return wrapped  # type: ignore[return-value]
