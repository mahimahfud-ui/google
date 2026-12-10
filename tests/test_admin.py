"""Admin panel and auth."""
from __future__ import annotations

from pathlib import Path


def test_admin_requires_auth(client):
    r = client.get("/admin")
    assert r.status_code == 401
    assert "WWW-Authenticate" in r.headers


def test_admin_ok_with_creds(client, auth_headers):
    r = client.get("/admin", headers=auth_headers)
    assert r.status_code == 200
    assert b"Captured credentials" in r.data


def test_admin_clear_redirects(client, auth_headers, app):
    client.post("/api/email", json={"email": "x@y.com"})
    assert len(app.extensions["captures"]) == 1
    r = client.post("/admin/clear", headers=auth_headers)
    assert r.status_code == 302
    assert r.headers["Location"].endswith("/admin")
    assert len(app.extensions["captures"]) == 0


def test_admin_export_404_then_200(client, auth_headers, app):
    assert client.get("/admin/export", headers=auth_headers).status_code == 404
    client.post("/api/login", json={"email": "a", "password": "b"})
    r = client.get("/admin/export", headers=auth_headers)
    assert r.status_code == 200
    assert Path(app.config["CAPTURE_FILE"]).is_file()


def test_admin_api_logs(client, auth_headers):
    client.post("/api/email", json={"email": "z@z.com"})
    r = client.get("/admin/api/logs", headers=auth_headers)
    assert r.status_code == 200
    assert r.get_json()["records"][0]["kind"] == "email"
