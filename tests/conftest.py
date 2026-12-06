"""Shared fixtures. Puts the repo root and web/ on sys.path, the same way the
web server does when it starts."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT, ROOT / "web"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

ADMIN_PASSWORD = "correct horse battery staple"  # test-only value
CSRF = {"X-Requested-With": "fsoc-provisioner"}
ALLOWED_HOST = "fsoc.example.com"
TEST_API_KEY = "test-api-key-0123456789"  # test-only value


@pytest.fixture
def settings(tmp_path):
    from app_config import Settings
    return Settings(
        data_dir=tmp_path / "data",
        mode="remote",
        provision_script=ROOT / "provision_agent.py",
        admin_password=ADMIN_PASSWORD,
        fsoc_host=ALLOWED_HOST,
        fsoc_api_key=TEST_API_KEY,
        allowed_hosts=(ALLOWED_HOST,),
    )


@pytest.fixture
def app(settings):
    import server
    return server.create_app(settings)


@pytest.fixture
def client(app):
    from fastapi.testclient import TestClient
    with TestClient(app) as c:
        yield c


@pytest.fixture
def authed(client):
    r = client.post("/api/login", json={"password": ADMIN_PASSWORD}, headers=CSRF)
    assert r.status_code == 200, r.text
    return client
