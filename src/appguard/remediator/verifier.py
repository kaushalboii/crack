"""Multi-gate verification pipeline with automatic rollback on failure."""

from __future__ import annotations

from pathlib import Path
from typing import List

from appguard.analyzers.secrets import SecretAnalyzer
from appguard.analyzers.static_rules import StaticRulesAnalyzer
from appguard.models import (
    Finding,
    FixPatch,
    ProjectProfile,
    ScanUnit,
    VerificationGateResult,
    VerificationResult,
)
from appguard.sandbox import WorkspaceSandbox


class FixVerifier:
    """Applies a candidate fix, runs syntax/test/security gates, and rolls back if any gate fails."""

    def __init__(self, require_tests: bool = False) -> None:
        self.require_tests = require_tests
        self._rescan_analyzers = [SecretAnalyzer(), StaticRulesAnalyzer()]

    def verify_and_apply(
        self,
        sandbox: WorkspaceSandbox,
        profile: ProjectProfile,
        unit: ScanUnit,
        finding: Finding,
        patch: FixPatch,
        original_text: str,
        updated_text: str,
        dry_run: bool = False,
    ) -> VerificationResult:
        target = sandbox.resolve_in_root(Path(patch.file_path))
        gates: List[VerificationGateResult] = []

        # Gate 1: Diff sanity
        if not patch.diff.strip() or original_text == updated_text:
            gates.append(VerificationGateResult("diff_sanity", False, "Empty or no-op patch"))
            return VerificationResult(patch=patch, accepted=False, rolled_back=False, gates=gates)
        gates.append(VerificationGateResult("diff_sanity", True, "Localized non-empty patch"))

        target.write_text(updated_text, encoding="utf-8")
        try:
            # Gate 2: Syntax / compiler check
            syntax_ok = True
            if unit.syntax_command:
                res = sandbox.run(unit.syntax_command, cwd=Path(unit.root))
                syntax_ok = res.returncode == 0
                gates.append(
                    VerificationGateResult(
                        "syntax_check",
                        syntax_ok,
                        (res.stderr or res.stdout or "Syntax check passed").strip()[:300],
                    )
                )
            elif target.suffix == ".py":
                res = sandbox.run(["python3", "-m", "py_compile", str(target)], cwd=Path(unit.root))
                syntax_ok = res.returncode == 0
                gates.append(
                    VerificationGateResult(
                        "syntax_check",
                        syntax_ok,
                        (res.stderr or "py_compile passed").strip()[:300],
                    )
                )
            else:
                gates.append(VerificationGateResult("syntax_check", True, "No syntax command configured"))

            # Gate 3: Existing test suite regression check
            tests_ok = True
            if unit.test_command:
                res = sandbox.run(unit.test_command, cwd=Path(unit.root))
                tests_ok = res.returncode == 0
                gates.append(
                    VerificationGateResult(
                        "test_suite",
                        tests_ok,
                        (res.stdout or res.stderr or "Tests completed").strip()[:300],
                    )
                )
            elif self.require_tests:
                tests_ok = False
                gates.append(VerificationGateResult("test_suite", False, "No test suite found and require_tests=True"))
            else:
                gates.append(VerificationGateResult("test_suite", True, "No test command configured (skipped)"))

            # Gate 4: Security re-scan on modified file
            new_findings: List[Finding] = []
            for analyzer in self._rescan_analyzers:
                new_findings.extend(analyzer.analyze(profile, unit, [target]))
            still_present = any(
                f.rule_id == finding.rule_id and f.line == finding.line for f in new_findings
            )
            rescan_ok = not still_present
            rescan_msg = (
                "Target finding eliminated on re-scan"
                if rescan_ok
                else f"Finding {finding.rule_id} still detected after patch"
            )
            gates.append(VerificationGateResult("security_rescan", rescan_ok, rescan_msg))

            all_passed = syntax_ok and tests_ok and rescan_ok
            if not all_passed or dry_run:
                target.write_text(original_text, encoding="utf-8")
                patch.applied = False
                return VerificationResult(
                    patch=patch,
                    accepted=all_passed,
                    rolled_back=True,
                    gates=gates,
                )

            patch.applied = True
            return VerificationResult(
                patch=patch,
                accepted=True,
                rolled_back=False,
                gates=gates,
            )
        except Exception:
            target.write_text(original_text, encoding="utf-8")
            patch.applied = False
            raise
