"""Day 3 tests: Chromium extension structure and Admin Console routes/workflows."""

import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from phishing_checker.api import app
from phishing_checker.cache import verdict_cache
from phishing_checker.config import BASE_DIR


def test_extension_manifest_and_assets() -> None:
    ext_dir = BASE_DIR / "extension"
    manifest_path = ext_dir / "manifest.json"
    assert manifest_path.exists()

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 3
    assert "webNavigation" in manifest["permissions"]
    assert "storage" in manifest["permissions"]

    for rel in (
        manifest["background"]["service_worker"],
        manifest["action"]["default_popup"],
        manifest["options_page"],
        "warning.html",
        "warning.js",
        "popup.js",
        "options.js",
        "icons/icon16.png",
        "icons/icon48.png",
        "icons/icon128.png",
    ):
        assert (ext_dir / rel).exists(), f"Missing extension asset: {rel}"


def test_admin_console_pages_render() -> None:
    client = TestClient(app, headers={"X-API-Key": "pytest-api-key-which-is-long-enough-32-characters", "Authorization": "Basic YWRtaW46cHl0ZXN0LWFkbWluLXBhc3N3b3Jk"})

    root = client.get("/", follow_redirects=False)
    assert root.status_code == 302
    assert root.headers["location"] == "/console"

    for path in ("/console", "/console/lists", "/console/reports", "/console/models"):
        resp = client.get(path)
        assert resp.status_code == 200, f"Failed on {path}"
        assert "Phishing Link Checker" in resp.text
    assert "TN 27495 / FP 74" in client.get("/console/models").text


def test_console_list_add_and_report_resolve() -> None:
    verdict_cache.invalidate()
    client = TestClient(app, headers={"X-API-Key": "pytest-api-key-which-is-long-enough-32-characters", "Authorization": "Basic YWRtaW46cHl0ZXN0LWFkbWluLXBhc3N3b3Jk"})

    # Add a rule via console form
    resp_add = client.post(
        "/console/lists/add",
        data={"list_type": "allowlist", "pattern": "day3-console-test.example", "reason": "Day 3 test"},
        follow_redirects=False,
    )
    assert resp_add.status_code == 303

    lists_page = client.get("/console/lists?q=day3-console-test.example")
    assert lists_page.status_code == 200
    assert "day3-console-test.example" in lists_page.text

    # Submit a staff report and verify it appears in /console/reports
    rep_resp = client.post(
        "/report",
        json={
            "url": "https://portal.day3-report-test.example/login",
            "reported_label": "benign",
            "reporter": "staff-user",
            "notes": "Vendor portal",
        },
    )
    assert rep_resp.status_code == 200
    report_id = rep_resp.json()["report_id"]

    reports_page = client.get("/console/reports")
    assert reports_page.status_code == 200
    assert "day3-report-test.example" in reports_page.text

    # Resolve the report by allowlisting its domain
    resolve_resp = client.post(
        f"/console/reports/{report_id}/resolve",
        data={"action": "allowlist"},
        follow_redirects=False,
    )
    assert resolve_resp.status_code == 303

    # Verify the allowlisted domain now overrides the model
    v_resp = client.post("/verdict", json={"url": "https://portal.day3-report-test.example/login"})
    assert v_resp.status_code == 200
    assert v_resp.json()["verdict"] == "benign"
    assert v_resp.json()["decision_source"] == "allowlist"
