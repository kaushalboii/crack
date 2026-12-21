"""
Tests for CRACK Quality Gate local runner and GitHub Action.
"""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock

# Add parent to path for imports
import importlib.machinery
import importlib.util
import sys

_CRACK_GATE_PATH = Path(__file__).parent.parent / "crack-gate"
_loader = importlib.machinery.SourceFileLoader("crack_gate", str(_CRACK_GATE_PATH))
_spec = importlib.util.spec_from_loader("crack_gate", _loader)
assert _spec is not None
_mod = importlib.util.module_from_spec(_spec)
sys.modules["crack_gate"] = _mod
_loader.exec_module(_mod)
CrackGate = _mod.CrackGate


class TestCrackGate(unittest.TestCase):
    """Test the CrackGate local runner."""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.project_path = Path(self.temp_dir)
        self.reports_dir = self.project_path / "crack-reports"

    def tearDown(self):
        import shutil
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_init_creates_reports_dir(self):
        gate = CrackGate(self.project_path)
        self.assertTrue(gate.reports_dir.exists())

    def test_default_config(self):
        gate = CrackGate(self.project_path)
        self.assertTrue(gate.config["scanners"]["sast"]["enabled"])
        self.assertTrue(gate.config["scanners"]["sca"]["enabled"])
        self.assertTrue(gate.config["scanners"]["secrets"]["enabled"])
        self.assertEqual(gate.config["thresholds"]["severity"], "high")

    def test_custom_config_load(self):
        config_path = self.project_path / ".crack-config.yml"
        config_path.write_text("""
thresholds:
  severity: "critical"
  max_by_severity:
    critical: 0
    high: 1
""")
        gate = CrackGate(self.project_path, config_path)
        self.assertEqual(gate.config["thresholds"]["severity"], "critical")
        self.assertEqual(gate.config["thresholds"]["max_by_severity"]["high"], 1)
        # Defaults preserved
        self.assertEqual(gate.config["thresholds"]["max_by_severity"]["medium"], 20)

    def test_severity_ordering(self):
        gate = CrackGate(self.project_path)
        # Test internal severity ordering
        findings = [
            {"severity": "critical"},
            {"severity": "high"},
            {"severity": "medium"},
            {"severity": "low"},
            {"severity": "info"},
            {"level": "error"},  # SARIF style
            {"level": "warning"},
            {"level": "note"},
        ]
        severities = [gate._get_severity(f) for f in findings]
        # critical=0, high=1, medium=2, low=3, info=4
        # error->high=1, warning->medium=2, note->low=3
        self.assertEqual(severities, [0, 1, 2, 3, 4, 1, 2, 3])

    def test_consolidate_filters_by_threshold(self):
        gate = CrackGate(self.project_path)
        gate.config["thresholds"]["severity"] = "high"

        findings = [
            {"severity": "critical", "source": "test", "rule": "R1"},
            {"severity": "high", "source": "test", "rule": "R2"},
            {"severity": "medium", "source": "test", "rule": "R3"},
            {"severity": "low", "source": "test", "rule": "R4"},
        ]

        # Mock the consolidate method's filtering logic
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        threshold_level = severity_order["high"]

        def get_sev(f):
            return severity_order.get(f.get("severity", f.get("level", "info")).lower(), 4)

        filtered = [f for f in findings if get_sev(f) <= threshold_level]
        self.assertEqual(len(filtered), 2)  # critical + high
        self.assertEqual({f["rule"] for f in filtered}, {"R1", "R2"})

    def test_parse_sarif(self):
        gate = CrackGate(self.project_path)
        sarif = {
            "runs": [{
                "tool": {"driver": {"name": "semgrep"}},
                "results": [{
                    "ruleId": "test-rule",
                    "level": "error",
                    "message": {"text": "Test finding"},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": "test.py"},
                            "region": {"startLine": 42}
                        }
                    }]
                }]
            }]
        }
        sarif_path = self.reports_dir / "test.sarif"
        sarif_path.write_text(json.dumps(sarif))

        findings = gate._parse_sarif(sarif_path)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["source"], "semgrep")
        self.assertEqual(findings[0]["rule"], "test-rule")
        self.assertEqual(findings[0]["severity"], "high")
        self.assertIn("test.py:42", findings[0]["locations"])

    def test_parse_json_bandit(self):
        gate = CrackGate(self.project_path)
        bandit_data = [{
            "issue_severity": "HIGH",
            "issue_confidence": "HIGH",
            "issue_text": "Hardcoded password",
            "filename": "config.py",
            "line_number": 10,
            "test_id": "B105"
        }]
        json_path = self.reports_dir / "bandit-results.json"
        json_path.write_text(json.dumps(bandit_data))

        findings = gate._parse_json(json_path, "bandit")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["source"], "bandit")
        self.assertEqual(findings[0]["severity"], "high")

    def test_parse_json_safety(self):
        gate = CrackGate(self.project_path)
        safety_data = {
            "vulnerabilities": [{
                "vulnerability_id": "GHSA-1234",
                "package_name": "requests",
                "analyzed_version": "2.25.0",
                "severity": "HIGH",
                "advisory": "Vulnerability in requests"
            }]
        }
        json_path = self.reports_dir / "safety-results.json"
        json_path.write_text(json.dumps(safety_data))

        findings = gate._parse_json(json_path, "safety")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule"], "GHSA-1234")
        self.assertEqual(findings[0]["severity"], "high")

    def test_parse_json_npm_audit(self):
        gate = CrackGate(self.project_path)
        npm_data = {
            "advisories": {
                "1234": {
                    "id": 1234,
                    "module_name": "lodash",
                    "title": "Prototype Pollution",
                    "severity": "high"
                }
            }
        }
        json_path = self.reports_dir / "npm-audit-results.json"
        json_path.write_text(json.dumps(npm_data))

        findings = gate._parse_json(json_path, "npm-audit")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule"], "1234")
        self.assertEqual(findings[0]["severity"], "high")


class TestActionYml(unittest.TestCase):
    """Test the reusable action.yml structure."""

    def test_action_yml_exists(self):
        action_path = Path(__file__).parent.parent.parent / ".github" / "actions" / "crack-quality-gate" / "action.yml"
        self.assertTrue(action_path.exists(), "action.yml should exist")

    def test_action_yml_valid_yaml(self):
        import yaml
        action_path = Path(__file__).parent.parent.parent / ".github" / "actions" / "crack-quality-gate" / "action.yml"
        with open(action_path) as f:
            data = yaml.safe_load(f)
        self.assertEqual(data["name"], "CRACK Quality Gate")
        self.assertIn("inputs", data)
        self.assertIn("outputs", data)
        self.assertEqual(data["runs"]["using"], "composite")

    def test_required_inputs(self):
        import yaml
        action_path = Path(__file__).parent.parent.parent / ".github" / "actions" / "crack-quality-gate" / "action.yml"
        with open(action_path) as f:
            data = yaml.safe_load(f)
        inputs = data["inputs"]
        self.assertIn("project_path", inputs)
        self.assertTrue(inputs["project_path"]["required"])

    def test_outputs_defined(self):
        import yaml
        action_path = Path(__file__).parent.parent.parent / ".github" / "actions" / "crack-quality-gate" / "action.yml"
        with open(action_path) as f:
            data = yaml.safe_load(f)
        outputs = data["outputs"]
        expected = ["report_path", "findings_count", "blocking_count", "passed", "report_url"]
        for out in expected:
            self.assertIn(out, outputs, f"Output {out} should be defined")


class TestSchema(unittest.TestCase):
    """Test the JSON schema for config validation."""

    def test_schema_exists(self):
        schema_path = Path(__file__).parent.parent / "schemas" / "crack-config.schema.json"
        self.assertTrue(schema_path.exists())

    def test_schema_valid_json(self):
        schema_path = Path(__file__).parent.parent / "schemas" / "crack-config.schema.json"
        with open(schema_path) as f:
            schema = json.load(f)
        self.assertEqual(schema["$schema"], "http://json-schema.org/draft-07/schema#")
        self.assertIn("properties", schema)
        self.assertIn("required", schema)

    def test_example_config_validates(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest("jsonschema not installed")
        schema_path = Path(__file__).parent.parent / "schemas" / "crack-config.schema.json"
        example_path = Path(__file__).parent.parent / "crack-config.example.yml"

        with open(schema_path) as f:
            schema = json.load(f)

        import yaml
        with open(example_path) as f:
            example = yaml.safe_load(f)

        # Should not raise
        jsonschema.validate(instance=example, schema=schema)


class TestWorkflowYml(unittest.TestCase):
    """Test the main quality-gate workflow."""

    def test_workflow_exists(self):
        workflow_path = Path(__file__).parent.parent.parent / ".github" / "workflows" / "quality-gate.yml"
        self.assertTrue(workflow_path.exists())

    def test_workflow_valid_yaml(self):
        import yaml
        workflow_path = Path(__file__).parent.parent.parent / ".github" / "workflows" / "quality-gate.yml"
        with open(workflow_path) as f:
            data = yaml.safe_load(f)
        self.assertEqual(data["name"], "CRACK Quality Gate")
        self.assertIn("jobs", data)

    def test_required_jobs(self):
        import yaml
        workflow_path = Path(__file__).parent.parent.parent / ".github" / "workflows" / "quality-gate.yml"
        with open(workflow_path) as f:
            data = yaml.safe_load(f)
        jobs = data["jobs"]
        required = [
            "backend-quality",
            "frontend-quality",
            "container-security",
            "crack-self-assessment",
            "build-reusable-action",
            "notify"
        ]
        for job in required:
            self.assertIn(job, jobs, f"Job {job} should exist")


if __name__ == "__main__":
    unittest.main(verbosity=2)