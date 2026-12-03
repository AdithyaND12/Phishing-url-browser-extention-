"""Day 2 tests: brand lookalike features, plain-English reasons, list overrides, and caching."""

import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from phishing_checker.api import app
from phishing_checker.cache import verdict_cache
from phishing_checker.features import analyze_url, explain_url_verdict, levenshtein_distance


def test_brand_lookalike_and_tld_features() -> None:
    assert levenshtein_distance("paypal", "paypa1") == 1

    analysis = analyze_url("http://paypa1-security.xyz/login/verify")
    assert analysis.is_suspicious_tld is True
    assert analysis.tld == "xyz"
    assert analysis.matched_brand == "paypal"
    assert "login" in analysis.matched_keywords
    assert "verify" in analysis.matched_keywords

    reasons = explain_url_verdict(analysis, verdict="phishing", score=0.95, decision_source="model")
    assert len(reasons) >= 3
    assert any("paypal" in r.lower() for r in reasons)
    assert any(".xyz" in r.lower() for r in reasons)


def test_official_brand_domain_not_flagged_as_lookalike() -> None:
    analysis = analyze_url("https://accounts.google.com/signin")
    assert analysis.matched_brand is None


def test_verdict_caching_and_invalidation() -> None:
    verdict_cache.invalidate()
    client = TestClient(app, headers={"X-API-Key": "pytest-api-key-which-is-long-enough-32-characters", "Authorization": "Basic YWRtaW46cHl0ZXN0LWFkbWluLXBhc3N3b3Jk"})
    url = "http://verify-account-test-cache-9911.xyz/login"

    r1 = client.post("/verdict", json={"url": url})
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["cached"] is False
    assert isinstance(d1["reasons"], list) and len(d1["reasons"]) >= 1

    r2 = client.post("/verdict", json={"url": url})
    assert r2.status_code == 200
    d2 = r2.json()
    assert d2["cached"] is True
    assert d2["verdict"] == d1["verdict"]
    assert d2["reasons"] == d1["reasons"]


def test_allowlist_and_blocklist_subdomain_overrides() -> None:
    verdict_cache.invalidate()
    client = TestClient(app, headers={"X-API-Key": "pytest-api-key-which-is-long-enough-32-characters", "Authorization": "Basic YWRtaW46cHl0ZXN0LWFkbWluLXBhc3N3b3Jk"})

    # 1. Add allowlist for parent domain
    allow_resp = client.post(
        "/lists",
        json={
            "list_type": "allowlist",
            "pattern": "day2-allow-test.example",
            "source": "pytest",
            "reason": "Test allowlist",
        },
    )
    assert allow_resp.status_code == 200
    allow_id = allow_resp.json()["id"]

    # Subdomain should match parent allowlist
    v_allow = client.post("/verdict", json={"url": "https://portal.day2-allow-test.example/login?x=1"})
    assert v_allow.status_code == 200
    assert v_allow.json()["verdict"] == "benign"
    assert v_allow.json()["decision_source"] == "allowlist"
    assert v_allow.json()["score"] == 0.0

    # 2. Add blocklist for the exact subdomain -> blocklist must override allowlist & invalidate cache
    block_resp = client.post(
        "/lists",
        json={
            "list_type": "blocklist",
            "pattern": "portal.day2-allow-test.example",
            "source": "pytest",
            "reason": "Test blocklist precedence",
        },
    )
    assert block_resp.status_code == 200
    block_id = block_resp.json()["id"]

    v_block = client.post("/verdict", json={"url": "https://portal.day2-allow-test.example/login?x=1"})
    assert v_block.status_code == 200
    assert v_block.json()["verdict"] == "phishing"
    assert v_block.json()["decision_source"] == "blocklist"
    assert v_block.json()["score"] == 1.0
    assert v_block.json()["cached"] is False

    # Cleanup test entries
    assert client.delete(f"/lists/{allow_id}").status_code == 200
    assert client.delete(f"/lists/{block_id}").status_code == 200
