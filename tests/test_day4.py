from fastapi.testclient import TestClient

from phishing_checker.api import app
from phishing_checker.security import RequestRateLimiter


def test_api_requires_key_and_validates_http_urls() -> None:
    client = TestClient(app)
    assert client.post("/verdict", json={"url": "https://example.com"}).status_code == 401

    authenticated = TestClient(app, headers={"X-API-Key": "pytest-api-key-which-is-long-enough-32-characters"})
    assert authenticated.post(
        "/lists",
        json={"list_type": "allowlist", "pattern": "ftp://example.test"},
    ).status_code == 422
    assert authenticated.post("/verdict", json={"url": "javascript:alert(1)"}).status_code == 422
    assert authenticated.post("/report", json={"url": "https://bad host/", "reported_label": "benign"}).status_code == 422


def test_admin_console_requires_basic_auth() -> None:
    client = TestClient(app)
    response = client.get("/console")
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Basic"


def test_rate_limiter_enforces_sliding_window() -> None:
    limiter = RequestRateLimiter()
    assert limiter.allow("client", limit=2)
    assert limiter.allow("client", limit=2)
    assert not limiter.allow("client", limit=2)
