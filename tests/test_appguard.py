"""Unit and integration tests for AppGuard."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from appguard.cli import main as cli_main
from appguard.detector import detect_project
from appguard.pipeline import run_scan
from appguard.sandbox import (
    AuthorizationPolicy,
    SandboxViolationError,
    WorkspaceSandbox,
    sanitized_env,
)


class AppGuardTests(unittest.TestCase):
    def test_detect_monorepo_splits_scan_units(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "services" / "api").mkdir(parents=True)
            (root / "services" / "api" / "pyproject.toml").write_text("[project]\nname='api'\n", encoding="utf-8")
            (root / "services" / "api" / "tests").mkdir()

            (root / "apps" / "web").mkdir(parents=True)
            (root / "apps" / "web" / "package.json").write_text(
                json.dumps({"name": "web", "scripts": {"test": "vitest"}}),
                encoding="utf-8",
            )
            (root / "Dockerfile").write_text("FROM python:3.11-slim\n", encoding="utf-8")

            profile = detect_project(root)
            self.assertIn("python", profile.ecosystems)
            self.assertIn("node", profile.ecosystems)
            self.assertIn("docker", profile.ecosystems)
            self.assertEqual(len(profile.scan_units), 2)
            unit_names = {u.name for u in profile.scan_units}
            self.assertEqual(unit_names, {"services/api", "apps/web"})

    def test_sandbox_blocks_path_traversal_and_strips_host_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sandbox = WorkspaceSandbox(root)
            inside = sandbox.resolve_in_root(Path("sub/file.py"))
            self.assertTrue(str(inside).startswith(str(root.resolve())))

            with self.assertRaises(SandboxViolationError):
                sandbox.resolve_in_root(Path("../outside.txt"))

            old_aws = os.environ.get("AWS_SECRET_ACCESS_KEY")
            os.environ["AWS_SECRET_ACCESS_KEY"] = "should_be_stripped"
            try:
                env = sanitized_env()
                self.assertNotIn("AWS_SECRET_ACCESS_KEY", env)
            finally:
                if old_aws is None:
                    os.environ.pop("AWS_SECRET_ACCESS_KEY", None)
                else:
                    os.environ["AWS_SECRET_ACCESS_KEY"] = old_aws

    def test_authorization_policy_blocks_unverified_external_urls(self) -> None:
        policy = AuthorizationPolicy()
        with self.assertRaises(SandboxViolationError):
            policy.validate_target_url("https://example.com")

    def test_secret_and_sast_detection_with_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_aws = "AKIA" + "1234567890ABCDEF"
            (root / "app.py").write_text(
                f'AWS_KEY = "{fake_aws}"\n'
                'import yaml\n'
                'data = yaml.load(raw)\n'
                'cursor.execute(f"SELECT * FROM users WHERE id = {uid}")\n',
                encoding="utf-8",
            )
            (root / "Dockerfile").write_text("FROM node:latest\nCMD ['node', 'index.js']\n", encoding="utf-8")

            report = run_scan(root)
            rule_ids = {f.rule_id for f in report.findings}
            self.assertIn("SEC-AWS-KEY", rule_ids)
            self.assertIn("PY-YAML-UNSAFE", rule_ids)
            self.assertIn("PY-SQL-FSTRING", rule_ids)
            self.assertIn("DOCKER-UNPINNED-LATEST", rule_ids)
            self.assertIn("DOCKER-ROOT-USER", rule_ids)

            aws_finding = next(f for f in report.findings if f.rule_id == "SEC-AWS-KEY")
            self.assertNotIn(fake_aws, aws_finding.snippet)
            self.assertIn("REDACTED", aws_finding.snippet)

            sarif = report.to_sarif()
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["results"]), len(report.findings))

    def test_deterministic_fix_verifies_with_tests_and_applies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pyproject.toml").write_text("[project]\nname='demo'\n", encoding="utf-8")
            (root / "config_loader.py").write_text(
                "import requests\n\ndef fetch(url):\n    return requests.get(url, verify=False)\n",
                encoding="utf-8",
            )
            (root / "tests").mkdir()
            (root / "tests" / "test_loader.py").write_text(
                "import unittest\nfrom pathlib import Path\n\n"
                "class TestLoader(unittest.TestCase):\n"
                "    def test_tls_enabled(self):\n"
                "        src = Path('config_loader.py').read_text()\n"
                "        self.assertIn('verify=True', src)\n",
                encoding="utf-8",
            )

            # Dry run verifies and rolls back
            dry_report = run_scan(root, apply_fixes=True, dry_run=True, require_tests=True)
            self.assertEqual(len(dry_report.verifications), 1)
            self.assertTrue(dry_report.verifications[0].accepted)
            self.assertTrue(dry_report.verifications[0].rolled_back)
            self.assertIn("verify=False", (root / "config_loader.py").read_text())

            # Real fix applies and passes all 4 gates
            applied_report = run_scan(root, apply_fixes=True, dry_run=False, require_tests=True)
            self.assertEqual(len(applied_report.verifications), 1)
            self.assertTrue(applied_report.verifications[0].accepted)
            self.assertFalse(applied_report.verifications[0].rolled_back)
            self.assertTrue(applied_report.verifications[0].patch.applied)
            self.assertIn("verify=True", (root / "config_loader.py").read_text())

    def test_fix_rolls_back_if_tests_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pyproject.toml").write_text("[project]\nname='demo'\n", encoding="utf-8")
            (root / "client.py").write_text(
                "import hashlib\n\ndef digest(b):\n    return hashlib.md5(b).hexdigest()\n",
                encoding="utf-8",
            )
            (root / "tests").mkdir()
            (root / "tests" / "test_client.py").write_text(
                "import unittest\nimport client\n\n"
                "class TestClient(unittest.TestCase):\n"
                "    def test_expected_md5_len(self):\n"
                "        self.assertEqual(len(client.digest(b'hi')), 32)\n",
                encoding="utf-8",
            )

            report = run_scan(root, apply_fixes=True, dry_run=False, require_tests=True)
            self.assertEqual(len(report.verifications), 1)
            v = report.verifications[0]
            self.assertFalse(v.accepted)
            self.assertTrue(v.rolled_back)
            self.assertFalse(v.patch.applied)
            # Original code restored cleanly
            self.assertIn("hashlib.md5", (root / "client.py").read_text())

    def test_cli_detect_and_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "main.py").write_text("print('hello')\n", encoding="utf-8")
            self.assertEqual(cli_main(["detect", str(root)]), 0)
            self.assertEqual(cli_main(["scan", str(root), "--format", "json"]), 0)
            self.assertEqual(cli_main(["playbooks"]), 0)
            self.assertEqual(cli_main(["init", str(root)]), 0)
            self.assertTrue((root / ".appguard" / "scope.json").is_file())

    def test_attack_surface_ssrf_and_scope_triage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "routes.py").write_text(
                "import requests\n"
                "@app.post('/proxy')\n"
                "def proxy(target_url: str):\n"
                "    return requests.get(target_url).text\n",
                encoding="utf-8",
            )
            (root / "docs").mkdir()
            (root / "docs" / "demo.py").write_text("eval('1+1')\n", encoding="utf-8")

            cli_main(["init", str(root)])  # default scope excludes 'docs'
            report = run_scan(root)
            rule_ids = {f.rule_id for f in report.findings}
            self.assertIn("SURFACE-MUTATING-NO-AUTH", rule_ids)
            self.assertIn("SURFACE-SSRF-RISK", rule_ids)
            # Excluded by .appguard/scope.json
            self.assertNotIn("PY-EXEC-EVAL", rule_ids)

            ssrf = next(f for f in report.findings if f.rule_id == "SURFACE-SSRF-RISK")
            self.assertEqual(ssrf.metadata.get("exposure"), "external_surface")
            self.assertIn("SSRF", ssrf.metadata.get("playbook", ""))


if __name__ == "__main__":
    unittest.main()
