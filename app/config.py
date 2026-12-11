"""Application configuration loaded from environment variables."""
from __future__ import annotations

import logging
import os
import secrets
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

_log = logging.getLogger("google_clone.config")
_ROOT = Path(__file__).resolve().parent.parent


def _resolve_admin_pass() -> str:
    """Env var first, then a persisted file so every worker shares one value."""
    configured = os.environ.get("ADMIN_PASS")
    if configured:
        return configured

    pass_file = _ROOT / ".admin_pass"
    try:
        stored = pass_file.read_text(encoding="utf-8").strip()
    except OSError:
        stored = ""

    if stored:
        return stored

    generated = secrets.token_urlsafe(9)
    try:
        pass_file.write_text(generated, encoding="utf-8")
        pass_file.chmod(0o600)
    except OSError:
        pass
    _log.warning("WARNING: generated admin password: %s", generated)
    return generated


class Config:
    """Runtime settings for the Flask app."""

    HOST: str = os.environ.get("HOST", "127.0.0.1")
    DEBUG: bool = os.environ.get("DEBUG", "0") == "1"
    ADMIN_USER: str = os.environ.get("ADMIN_USER", "admin")
    CORS_ORIGIN: str = os.environ.get("CORS_ORIGIN", "*")
    MAX_CONTENT_LENGTH: int = 64 * 1024

    try:
        PORT = int(os.environ.get("PORT", "5000"))
    except (TypeError, ValueError):
        _log.warning("Invalid PORT value; falling back to 5000")
        PORT = 5000

    ADMIN_PASS: str = _resolve_admin_pass()

    LOG_FILE: Path = Path(
        os.environ.get("LOG_FILE", str(_ROOT / "admin_credentials.log"))
    ).resolve()
    CAPTURE_FILE: Path = Path(
        os.environ.get("CAPTURE_FILE", str(_ROOT / "captures.jsonl"))
    ).resolve()
