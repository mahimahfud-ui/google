"""Capture helpers: IP resolution, payload shapes, truncation."""
from __future__ import annotations

from app.capture import payload


def test_xff_honoured_with_proxyfix(client, app):
    r = client.post(
        "/api/email",
        json={"email": "a@b.com"},
        headers={"X-Forwarded-For": "203.0.113.9, 10.0.0.1"},
    )
    assert r.status_code == 200
    assert app.extensions["captures"][0]["ip"] == "203.0.113.9"


def test_payload_list_json(app):
    with app.test_request_context(
        "/api/event", method="POST", json=["a", "b"], content_type="application/json"
    ):
        d = payload()
    assert "items" in d
    assert "a" in d["items"]


def test_payload_truncates_long_values(app):
    with app.test_request_context(
        "/api/email", method="POST", json={"email": "x" * 2000}, content_type="application/json"
    ):
        d = payload()
    assert len(d["email"]) == 800
