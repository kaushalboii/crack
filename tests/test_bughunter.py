"""Unit and CLI tests for CRACK BugHunter catalog, 7-Question Validation Gate, engagement tracker, and plugin bundle."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from appguard.bughunter import (
    NEVER_SUBMIT_BLACKLIST,
    PHASES,
    VULN_PATTERNS,
    advance_phase,
    filter_and_score_findings,
    get_pattern,
    init_engagement,
    load_engagement,
    search_patterns,
    validate_finding_7q,
)
from appguard.bughunter.cli import main as cbh_main
from appguard.models import Finding, Severity


class BugHunterTests(unittest.TestCase):
    def test_catalog_has_6_phases_and_24_patterns(self) -> None:
        self.assertEqual(len(PHASES), 6)
        self.assertEqual([p.key for p in PHASES], ["scope", "recon", "surface", "classify", "triage", "report"])
        self.assertGreaterEqual(len(VULN_PATTERNS), 24)
        self.assertGreaterEqual(len(NEVER_SUBMIT_BLACKLIST), 7)

        ssrf = get_pattern("ssrf-cloud-metadata")
        self.assertIsNotNone(ssrf)
        assert ssrf is not None
        self.assertIn("CWE-918", ssrf.cwes)

        cwe_matches = search_patterns(cwe="CWE-639")
        self.assertTrue(any(p.id == "idor-bola" for p in cwe_matches))

    def test_7q_gate_accepts_valid_finding_and_redacts_secrets(self) -> None:
        fake_aws_key = "AKIA" + "1234567890ABCDEF"
        finding = Finding(
            rule_id="sqli-raw-query",
            title="Raw SQL string formatting in order lookup",
            description="User input reaches cursor.execute via f-string.",
            severity=Severity.CRITICAL,
            file_path="app/orders.py",
            line=42,
            analyzer="static_rules",
            cwe="CWE-89",
            snippet=f"{fake_aws_key} cursor.execute(f'SELECT * FROM orders WHERE id={{oid}}')",
            recommendation="Use parameterized SQL queries.",
            confidence="high",
        )
        gate = validate_finding_7q(finding, exclude_paths=["docs"], exposed_files={"app/orders.py"})
        self.assertTrue(gate.accepted)
        self.assertEqual(gate.score, 7)
        self.assertEqual(gate.disposition, "validated")
        self.assertEqual(gate.matched_pattern_id, "sqli-orm-raw")
        self.assertNotIn(fake_aws_key, finding.snippet)
        self.assertIn("***REDACTED***", finding.snippet)

    def test_7q_gate_rejects_noise_blacklist_and_out_of_scope(self) -> None:
        header_noise = Finding(
            rule_id="missing-header",
            title="Missing X-Frame-Options security header",
            description="Header not set on response.",
            severity=Severity.INFO,
            file_path="app/main.py",
            line=10,
            analyzer="web_assessor",
            snippet="Response headers missing X-Frame-Options",
            recommendation="Set X-Frame-Options: DENY",
        )
        test_fixture = Finding(
            rule_id="hardcoded-secret",
            title="Hardcoded API key",
            description="Test token in fixture",
            severity=Severity.HIGH,
            file_path="tests/fixtures/sample.py",
            line=5,
            analyzer="secrets",
            cwe="CWE-798",
            snippet="token = 'test'",
            recommendation="Move to env",
        )
        out_of_scope = Finding(
            rule_id="cmd-inj",
            title="Shell true",
            description="Shell call",
            severity=Severity.HIGH,
            file_path="vendor/legacy.py",
            line=9,
            analyzer="static_rules",
            cwe="CWE-78",
            snippet="subprocess.run(cmd, shell=True)",
            recommendation="Use shell=False",
        )
        accepted, rejected = filter_and_score_findings(
            [header_noise, test_fixture, out_of_scope],
            exclude_paths=["vendor"],
        )
        self.assertEqual(len(accepted), 0)
        self.assertEqual(len(rejected), 3)
        dispositions = [g.disposition for _, g in rejected]
        self.assertEqual(dispositions, ["rejected_noise", "rejected_noise", "out_of_scope"])

    def test_engagement_lifecycle_and_cli_hunt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "app").mkdir()
            (repo / "app" / "api.py").write_text(
                "import requests\nfrom fastapi import FastAPI\napp = FastAPI()\n"
                "@app.get('/fetch')\n"
                "def fetch(url: str):\n"
                "    return requests.get(url, verify=False).text\n",
                encoding="utf-8",
            )

            state = init_engagement(repo, program_name="TestTarget", excluded_paths=["docs", "tests"])
            self.assertEqual(state.program_name, "TestTarget")
            self.assertEqual(state.completed_phases, ["scope"])

            advanced = advance_phase(repo, "recon")
            self.assertIn("recon", advanced.completed_phases)
            self.assertEqual(load_engagement(repo).current_phase, "recon")

            out_buf = io.StringIO()
            with redirect_stdout(out_buf):
                rc = cbh_main(["hunt", str(repo), "--format", "json"])
            self.assertEqual(rc, 0)
            payload = json.loads(out_buf.getvalue())
            self.assertGreaterEqual(payload["summary"]["validated_count"], 1)

    def test_plugin_bundle_files_exist(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        plugin_root = repo_root / ".agents" / "plugins" / "crack-bughunter"
        manifest = json.loads((plugin_root / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["name"], "crack-bughunter")
        self.assertTrue((plugin_root / "rules" / "AGENTS.md").is_file())
        self.assertTrue((plugin_root / "skills" / "crack-bughunter" / "SKILL.md").is_file())
        self.assertGreaterEqual(len(list((plugin_root / "skills").glob("*/SKILL.md"))), 15)
        self.assertGreaterEqual(len(list((plugin_root / "commands").glob("*.md"))), 8)
        self.assertTrue((repo_root / "scripts" / "install.sh").is_file())
