"""API tests for CRACK BugHunter endpoints (/api/bughunter/*)."""

from __future__ import annotations

import os
import tempfile

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

_TMP_DB = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_TMP_DB.close()
os.environ["CRACK_DATABASE_URL"] = f"sqlite:///{_TMP_DB.name}"

from app.database import Base, get_db  # noqa: E402
from app.main import create_app  # noqa: E402


def _client() -> TestClient:
    engine = create_engine(f"sqlite:///{_TMP_DB.name}", connect_args={"check_same_thread": False})
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)

    app = create_app()

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    return TestClient(app)


def test_bughunter_phases_patterns_and_validate_endpoints():
    client = _client()
    assert client.get("/api/bughunter/phases").status_code == 401

    reg = client.post(
        "/api/auth/register",
        json={"email": "hunter@crack.local", "full_name": "Bug Hunter", "password": "StrongPassword123!"},
    )
    assert reg.status_code == 201
    headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

    phases_resp = client.get("/api/bughunter/phases", headers=headers)
    assert phases_resp.status_code == 200
    phases_data = phases_resp.json()
    assert len(phases_data["phases"]) == 6
    assert len(phases_data["never_submit_blacklist"]) >= 7

    patterns_resp = client.get("/api/bughunter/patterns?cwe=CWE-918", headers=headers)
    assert patterns_resp.status_code == 200
    assert patterns_resp.json()["count"] >= 1
    assert patterns_resp.json()["patterns"][0]["id"] == "ssrf-cloud-metadata"

    fake_gh_token = "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"
    val_resp = client.post(
        "/api/bughunter/validate",
        headers=headers,
        json={
            "rule_id": "ssrf-fetch",
            "title": "Unvalidated URL fetch in webhook tester",
            "description": "User-supplied URL passed to httpx.get",
            "severity": "high",
            "file_path": "app/webhooks.py",
            "line": 28,
            "analyzer": "static_rules",
            "cwe": "CWE-918",
            "snippet": f"httpx.get(payload.url) {fake_gh_token}",
            "recommendation": "Enforce HTTPS and private-IP blocking.",
        },
    )
    assert val_resp.status_code == 200
    body = val_resp.json()
    assert body["validation_gate"]["accepted"] is True
    assert body["validation_gate"]["score"] == 7
    assert "***REDACTED***" in body["sanitized_snippet"]
