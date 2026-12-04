"""End-to-end tests for data model, feature extraction, and verdict API."""

import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from phishing_checker.api import app
from phishing_checker.db import get_session
from phishing_checker.features import LEXICAL_FEATURE_NAMES, extract_lexical_features, normalize_url
from phishing_checker.models import ModelVersion, Verdict
from phishing_checker.train import ensure_default_model


def test_normalize_and_features() -> None:
    norm, domain = normalize_url("HTTPS://Example.COM:443/login?user=1#frag")
    assert norm == "https://example.com/login?user=1"
    assert domain == "example.com"
    feats = extract_lexical_features(norm)
    assert len(feats) == len(LEXICAL_FEATURE_NAMES) == 21
    assert feats[12] == 1.0  # is_https


def test_active_model_registered() -> None:
    ensure_default_model()
    with get_session() as session:
        active = session.query(ModelVersion).filter(ModelVersion.is_active.is_(True)).one()
        active_models = session.query(ModelVersion).filter(ModelVersion.is_active.is_(True)).count()
        metrics = json.loads(active.metrics_json)
    assert active_models == 1
    assert metrics["threshold"] == 0.65
    assert metrics["confusion_matrix"]["matrix"] == [[27495, 74], [290, 19738]]


def test_api_verdict_and_persistence() -> None:
    client = TestClient(app, headers={"X-API-Key": "pytest-api-key-which-is-long-enough-32-characters", "Authorization": "Basic YWRtaW46cHl0ZXN0LWFkbWluLXBhc3N3b3Jk"})

    health_resp = client.get("/health")
    assert health_resp.status_code == 200
    assert health_resp.json()["status"] == "ok"

    # Evaluate a novel suspicious URL (not in allowlist/blocklist) to exercise the ML model
    test_url = "http://secure-login-verify-account-update-19283.xyz/paypal/signin"
    resp = client.post("/verdict", json={"url": test_url})
    assert resp.status_code == 200
    data = resp.json()
    assert data["verdict"] in ("phishing", "benign")
    assert 0.0 <= data["score"] <= 1.0
    assert data["decision_source"] == "model"
    assert data["model_version"] is not None
    assert isinstance(data["verdict_id"], int)

    with get_session() as session:
        verdict_row = session.get(Verdict, data["verdict_id"])
        assert verdict_row is not None
        assert verdict_row.verdict == data["verdict"]
