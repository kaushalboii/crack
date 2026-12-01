"""End-to-end tests for CRACK backend: auth, projects, scope, real HTTP target assessment, repo scan, reports."""

from __future__ import annotations

import os
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

# Configure isolated test DB before importing app
_TMP_DB = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_TMP_DB.close()
os.environ["CRACK_DATABASE_URL"] = f"sqlite:///{_TMP_DB.name}"

from app.database import Base, get_db  # noqa: E402
from app.main import create_app  # noqa: E402


class _SampleAppHandler(BaseHTTPRequestHandler):
    """Real local HTTP server exhibiting real misconfigurations for live verification."""

    def log_message(self, format, *args):  # noqa: A002
        return

    def do_GET(self):  # noqa: N802
        if self.path == "/.env":
            body = b"APP_ENV=staging\nDB_HOST=localhost\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if "crack_check=" in self.path:
            body = b"Traceback (most recent call last):\n  File 'app.py', line 12\n"
            self.send_response(500)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        body = b"<html><body><h1>CRACK Test Target</h1></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "DemoServer/1.2.3")
        self.send_header("Set-Cookie", "session_id=abc123; Path=/")
        origin = self.headers.get("Origin")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _build_test_client():
    engine = create_engine(
        f"sqlite:///{_TMP_DB.name}",
        future=True,
        connect_args={"check_same_thread": False},
    )
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)

    app = create_app()

    def override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    return TestClient(app)


def test_full_auth_project_asset_website_and_report_workflow():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _SampleAppHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        client = _build_test_client()

        # 1. Protected routes reject unauthenticated access
        assert client.get("/api/projects").status_code == 401

        # 2. Register user & obtain JWT
        reg = client.post(
            "/api/auth/register",
            json={"email": "owner@crack.local", "full_name": "Sec Owner", "password": "StrongPassword123!"},
        )
        assert reg.status_code == 201
        headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

        # 3. Create project
        proj = client.post(
            "/api/projects",
            headers=headers,
            json={"name": "Zonr Staging", "description": "Owned staging app", "environment": "staging"},
        )
        assert proj.status_code == 201
        project_id = proj.json()["id"]

        # 4. Register unauthorized asset -> assessment must be blocked (403)
        asset_resp = client.post(
            "/api/assets",
            headers=headers,
            json={
                "project_id": project_id,
                "name": "Local Test Site",
                "asset_type": "website",
                "target": f"http://127.0.0.1:{port}/",
                "environment": "staging",
                "authorization_confirmed": False,
                "scope": {
                    "allowed_domains": ["127.0.0.1"],
                    "excluded_paths": ["/admin"],
                    "max_requests": 20,
                    "rate_limit_per_second": 20.0,
                },
            },
        )
        assert asset_resp.status_code == 201
        asset_id = asset_resp.json()["id"]

        blocked = client.post(
            "/api/assessments",
            headers=headers,
            json={"asset_id": asset_id, "assessment_type": "website", "run_async": False},
        )
        assert blocked.status_code == 403

        # 5. Confirm authorization & run real website assessment
        authz = client.post(
            f"/api/assets/{asset_id}/authorize",
            headers=headers,
            json={"authorization_confirmed": True, "authorization_note": "Owned local test server"},
        )
        assert authz.status_code == 200
        assert authz.json()["authorization_confirmed"] is True

        assess = client.post(
            "/api/assessments",
            headers=headers,
            json={"asset_id": asset_id, "assessment_type": "website", "run_async": False},
        )
        assert assess.status_code == 201
        assessment_data = assess.json()
        assert assessment_data["status"] == "completed", assessment_data.get("error_message")
        assert assessment_data["total_requests"] >= 3
        assessment_id = assessment_data["id"]

        # 6. Verify real evidence-backed findings
        findings_resp = client.get(f"/api/findings?assessment_id={assessment_id}", headers=headers)
        assert findings_resp.status_code == 200
        findings = findings_resp.json()
        titles = {f["title"] for f in findings}
        assert any("Exposed Environment Configuration File" in t for t in titles)
        assert any("Permissive CORS Reflects Arbitrary Origin" in t for t in titles)
        assert any("Unhandled Stack Trace" in t for t in titles)
        assert any("DemoServer/1.2.3" in f["reproducible_observation"] for f in findings)
        assert all(len(f["evidence_items"]) >= 1 for f in findings)

        # 7. Update remediation status & verify audit logs + report export
        first_id = findings[0]["id"]
        patched = client.patch(
            f"/api/findings/{first_id}",
            headers=headers,
            json={"remediation_status": "Fixed", "validation_status": "Confirmed"},
        )
        assert patched.status_code == 200
        assert patched.json()["remediation_status"] == "Fixed"

        for fmt in ("json", "csv", "html"):
            rep = client.post(
                "/api/reports",
                headers=headers,
                json={"assessment_id": assessment_id, "format": fmt},
            )
            assert rep.status_code == 201
            dl = client.get(f"/api/reports/{rep.json()['id']}/download", headers=headers)
            assert dl.status_code == 200
            assert "CRACK" in dl.text or "Exposed" in dl.text

        ov = client.get("/api/dashboard/overview", headers=headers)
        assert ov.status_code == 200
        assert ov.json()["total_assets"] == 1
        assert ov.json()["total_assessments"] == 1

        logs = client.get("/api/dashboard/audit-logs", headers=headers)
        assert logs.status_code == 200
        actions = {row["action"] for row in logs.json()}
        assert "assessment.completed" in actions
        assert "report.generated" in actions

    finally:
        server.shutdown()
        server.server_close()


def test_repository_and_openapi_assessments():
    client = _build_test_client()
    reg = client.post(
        "/api/auth/register",
        json={"email": "code@crack.local", "full_name": "Code Owner", "password": "StrongPassword123!"},
    )
    headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}
    proj = client.post("/api/projects", headers=headers, json={"name": "Code & API"}).json()

    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        (repo / "service.py").write_text("import yaml\ncfg = yaml.load(raw)\n", encoding="utf-8")

        repo_asset = client.post(
            "/api/assets",
            headers=headers,
            json={
                "project_id": proj["id"],
                "name": "Local Python Service",
                "asset_type": "repository",
                "target": str(repo),
                "authorization_confirmed": True,
                "authorization_note": "Local repo",
            },
        ).json()

        repo_assess = client.post(
            "/api/assessments",
            headers=headers,
            json={"asset_id": repo_asset["id"], "assessment_type": "repository", "run_async": False},
        )
        assert repo_assess.status_code == 201
        assert repo_assess.json()["status"] == "completed"
        findings = client.get(f"/api/findings?assessment_id={repo_assess.json()['id']}", headers=headers).json()
        assert any("yaml.load" in f["title"] for f in findings)

    api_asset = client.post(
        "/api/assets",
        headers=headers,
        json={
            "project_id": proj["id"],
            "name": "Orders API",
            "asset_type": "api",
            "target": "https://api.example.internal",
            "authorization_confirmed": True,
            "authorization_note": "Owned OpenAPI spec audit",
        },
    ).json()

    spec = {
        "openapi": "3.0.0",
        "servers": [{"url": "http://api.example.internal"}],
        "paths": {
            "/orders": {
                "post": {
                    "parameters": [{"name": "api_key", "in": "query"}],
                }
            }
        },
    }
    # Spec-only check (target domain unreachable, spec findings still recorded)
    api_assess = client.post(
        "/api/assessments",
        headers=headers,
        json={"asset_id": api_asset["id"], "assessment_type": "api", "run_async": False, "openapi_spec": spec},
    )
    assert api_assess.status_code == 201
    # Note: api target https://api.example.internal is not reachable so http check may fail or error; test pure OpenAPI helper directly too
    from app.engines.api_assessor import analyze_openapi_spec

    spec_findings = analyze_openapi_spec(spec, "https://api.example.internal")
    assert len(spec_findings) == 3
