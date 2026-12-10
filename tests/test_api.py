"""API intake routes."""
from __future__ import annotations

import json
from pathlib import Path

import pytest


def test_index_renders(client):
    r = client.get("/")
    assert r.status_code == 200
    assert b"Sign in" in r.data or b"Google" in r.data


def test_healthz(client):
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.get_json()["status"] == "ok"


def test_favicon(client):
    assert client.get("/favicon.ico").status_code == 204


API_CASES = [
    ("/api/email", {"email": "a@b.com"}, "email"),
    ("/api/login", {"email": "a@b.com", "password": "x"}, "login"),
    ("/api/2sv", {"email": "a@b.com", "code": "123456"}, "2fa"),
    ("/api/recovery-email", {"value": "r@b.com"}, "recovery-email"),
    ("/api/recovery-password", {"email": "a@b.com", "last_password": "old"}, "recovery-password"),
    ("/api/create", {"gmail": "n@gmail.com", "password": "p"}, "create-account"),
    ("/api/event", {"event": "resend-2fa", "email": "a@b.com"}, "event"),
]


@pytest.mark.parametrize("path,body,kind", API_CASES)
def test_api_ok_and_jsonl(client, app, path, body, kind):
    r = client.post(path, json=body)
    assert r.status_code == 200
    assert r.get_json() == {"ok": True}
    text = Path(app.config["CAPTURE_FILE"]).read_text()
    lines = [json.loads(x) for x in text.splitlines() if x.strip()]
    assert lines[-1]["kind"] == kind


def test_api_empty_body_still_ok(client):
    r = client.post("/api/email", json={})
    assert r.status_code == 200
    assert r.get_json()["ok"] is True


def test_api_list_json_payload(client):
    r = client.post("/api/event", json=[{"event": "x"}])
    assert r.status_code == 200
