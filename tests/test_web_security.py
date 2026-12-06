"""HTTP-level security: login on every /api route, CSRF, host allowlist, generic errors."""
from conftest import ADMIN_PASSWORD, ALLOWED_HOST, CSRF, TEST_API_KEY

PUBLIC = {"/api/session", "/api/login", "/api/logout"}
GENERIC_HOST = "This FortiSOC host cannot be used (see the server log for the reason)."


def _flat_routes(routes):
    """The route table, with included routers expanded (FastAPI wraps them)."""
    for r in routes:
        inner = getattr(r, "original_router", None)
        if inner is not None:
            yield from _flat_routes(inner.routes)
        elif hasattr(r, "routes") and not hasattr(r, "path"):
            yield from _flat_routes(r.routes)
        else:
            yield r


def _api_routes(app):
    for r in _flat_routes(app.routes):
        path = getattr(r, "path", "")
        if path.startswith("/api/") and getattr(r, "methods", None):
            yield path, sorted(r.methods)


def test_every_api_route_requires_login(app, client):
    """Iterate the real route table: each non-public route answers 401 without a session."""
    seen = 0
    for path, methods in _api_routes(app):
        if path in PUBLIC:
            continue
        url = path.replace("{agent_uuid}", "00000000-0000-0000-0000-000000000001") \
                  .replace("{config_id}", "00000000-0000-0000-0000-000000000002") \
                  .replace("{session_id}", "abc").replace("{job_id}", "abc") \
                  .replace("{name}", "fortigate-firewall")
        for method in methods:
            r = client.request(method, url, headers=CSRF, json={"name": "x", "password": "y"})
            assert r.status_code == 401, (method, path, r.status_code)
            seen += 1
    assert seen >= 15  # the Manage and provisioning routes are all covered


def test_public_routes_are_the_only_unauthenticated_ones(app):
    paths = {p for p, _ in _api_routes(app)}
    assert PUBLIC <= paths
    assert "/api/connectors" not in paths  # the old local-DB route is gone


def test_session_status_is_false_without_cookie(client):
    assert client.get("/api/session").json() == {"authenticated": False}


def test_login_cookie_is_hardened(client):
    r = client.post("/api/login", json={"password": ADMIN_PASSWORD}, headers=CSRF)
    assert r.status_code == 200
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "path=/" in cookie
    assert client.get("/api/session").json() == {"authenticated": True}


def test_wrong_password_is_refused(client):
    r = client.post("/api/login", json={"password": "nope"}, headers=CSRF)
    assert r.status_code == 401


def test_login_rate_limit_locks_out_even_the_right_password(client):
    for _ in range(5):
        assert client.post("/api/login", json={"password": "wrong"}, headers=CSRF).status_code == 401
    r = client.post("/api/login", json={"password": ADMIN_PASSWORD}, headers=CSRF)
    assert r.status_code == 429
    assert "Try again" in r.json()["detail"]


def test_logout_ends_the_session(authed):
    assert authed.get("/api/config").status_code == 200
    assert authed.post("/api/logout", headers=CSRF).status_code == 200
    assert authed.get("/api/config").status_code == 401


def test_csrf_header_is_required_for_state_changes(authed):
    assert authed.post("/api/logout").status_code == 403   # no X-Requested-With
    assert authed.post("/api/logout", headers=CSRF).status_code == 200


def test_csrf_origin_must_match(authed):
    bad = {**CSRF, "Origin": "https://evil.example"}
    assert authed.post("/api/precheck", json={}, headers=bad).status_code == 403
    good = {**CSRF, "Origin": "http://testserver"}
    assert authed.post("/api/precheck", json={"fsoc_host": ""}, headers=good).status_code == 200


def test_config_never_returns_the_api_key(authed):
    body = authed.get("/api/config").json()
    assert body["fsoc_api_key_configured"] is True
    assert TEST_API_KEY not in str(body)


def test_host_allowlist_is_default_deny(settings, tmp_path):
    import server
    from app_config import Settings
    open_settings = Settings(**{**settings.__dict__, "allowed_hosts": ()})
    app = server.create_app(open_settings)
    from fastapi.testclient import TestClient
    with TestClient(app) as c:
        c.post("/api/login", json={"password": ADMIN_PASSWORD}, headers=CSRF)
        r = c.post("/api/precheck", json={"fsoc_host": ALLOWED_HOST, "fsoc_api_key": "k"}, headers=CSRF)
        assert r.json()["errors"]["fsoc_host"] == GENERIC_HOST


def test_unlisted_host_gets_only_the_generic_error(authed):
    r = authed.post("/api/precheck", json={"fsoc_host": "169.254.169.254", "fsoc_api_key": "k"},
                    headers=CSRF)
    errors = r.json()["errors"]
    assert errors["fsoc_host"] == GENERIC_HOST
    assert "169.254" not in r.text and "allowed" not in r.text.lower()


def test_provision_refuses_bad_remote_fields(authed):
    r = authed.post("/api/provision", headers=CSRF, json={
        "fsoc_host": "evil.example", "fsoc_api_key": "k", "agent_name": "a1",
        "agent_host": "bad host;rm", "ssh_password": ""})
    assert r.status_code == 400
    errors = r.json()["detail"]["errors"]
    assert errors["fsoc_host"] == GENERIC_HOST
    assert "agent_host" in errors and "ssh_password" in errors


def test_security_headers_present(authed):
    r = authed.get("/api/config")
    assert r.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"


def test_static_ui_is_served_without_secrets(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "fsoc_api_key" in r.text and TEST_API_KEY not in r.text
    assert "Developed by" not in r.text
