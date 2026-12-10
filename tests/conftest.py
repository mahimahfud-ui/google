"""Shared fixtures — isolated capture/log files under tmp_path."""
from __future__ import annotations

import base64

import pytest

from app import create_app
from app.config import Config


@pytest.fixture()
def app(tmp_path, monkeypatch):
    monkeypatch.setenv("ADMIN_PASS", "test-admin-pass")
    monkeypatch.setenv("ADMIN_USER", "admin")
    monkeypatch.setenv("LOG_FILE", str(tmp_path / "admin.log"))
    monkeypatch.setenv("CAPTURE_FILE", str(tmp_path / "captures.jsonl"))
    from app import config as cfg_mod

    monkeypatch.setattr(cfg_mod.Config, "ADMIN_PASS", "test-admin-pass")
    monkeypatch.setattr(cfg_mod.Config, "ADMIN_USER", "admin")
    monkeypatch.setattr(cfg_mod.Config, "LOG_FILE", tmp_path / "admin.log")
    monkeypatch.setattr(cfg_mod.Config, "CAPTURE_FILE", tmp_path / "captures.jsonl")

    application = create_app(Config)
    application.config.update(TESTING=True)
    return application


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def auth_headers():
    token = base64.b64encode(b"admin:test-admin-pass").decode()
    return {"Authorization": f"Basic {token}"}
