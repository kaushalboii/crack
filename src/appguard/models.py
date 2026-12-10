"""Core domain models, SARIF 2.1.0 serialization, and policy structures."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        order = {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }
        return order[self]

    @property
    def sarif_level(self) -> str:
        if self in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        if self == Severity.MEDIUM:
            return "warning"
        return "note"


class FixStrategy(str, Enum):
    DETERMINISTIC = "deterministic"
    AI_WITH_VERIFICATION = "ai_with_verification"
    MANUAL_REVIEW = "manual_review"


@dataclass(frozen=True)
class ScanUnit:
    """An independent build/test/scan boundary (single app or monorepo sub-project)."""

    name: str
    root: str
    ecosystems: List[str] = field(default_factory=list)
    manifests: List[str] = field(default_factory=list)
    test_command: Optional[List[str]] = None
    syntax_command: Optional[List[str]] = None


@dataclass
class ProjectProfile:
    """Auto-discovered metadata describing a target repository."""

    root: str
    ecosystems: List[str] = field(default_factory=list)
    scan_units: List[ScanUnit] = field(default_factory=list)
    dockerfiles: List[str] = field(default_factory=list)
    ci_workflows: List[str] = field(default_factory=list)
    iac_files: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    """Normalized security or bug finding across all analyzers."""

    rule_id: str
    title: str
    description: str
    severity: Severity
    file_path: str
    line: int
    analyzer: str
    cwe: Optional[str] = None
    snippet: str = ""
    recommendation: str = ""
    fix_strategy: FixStrategy = FixStrategy.MANUAL_REVIEW
    unit_name: str = "root"
    confidence: str = "medium"
    metadata: Dict[str, Any] = field(default_factory=dict)
    # Compliance framework mappings
    owasp_asvs: List[str] = field(default_factory=list)
    nist_800_53: List[str] = field(default_factory=list)
    pci_dss: List[str] = field(default_factory=list)

    @property
    def fingerprint(self) -> str:
        return f"{self.rule_id}:{self.file_path}:{self.line}"

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["fix_strategy"] = self.fix_strategy.value
        return data


@dataclass
class FixPatch:
    """A proposed or applied file modification with unified diff."""

    finding_fingerprint: str
    rule_id: str
    file_path: str
    description: str
    diff: str
    applied: bool = False


@dataclass
class VerificationGateResult:
    """Outcome of a single verification gate."""

    gate: str
    passed: bool
    details: str = ""


@dataclass
class VerificationResult:
    """Result of the 4-gate verification pipeline for a candidate fix."""

    patch: FixPatch
    accepted: bool
    rolled_back: bool
    gates: List[VerificationGateResult] = field(default_factory=list)


@dataclass
class ScanReport:
    """Complete output of an AppGuard scan (and optional remediation run)."""

    profile: ProjectProfile
    findings: List[Finding] = field(default_factory=list)
    verifications: List[VerificationResult] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    def summary_counts(self) -> Dict[str, int]:
        counts = {sev.value: 0 for sev in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def to_dict(self) -> Dict[str, Any]:
        return {
            "profile": self.profile.to_dict(),
            "summary": self.summary_counts(),
            "total_findings": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "verifications": [
                {
                    "file_path": v.patch.file_path,
                    "rule_id": v.patch.rule_id,
                    "accepted": v.accepted,
                    "rolled_back": v.rolled_back,
                    "gates": [asdict(g) for g in v.gates],
                    "diff": v.patch.diff,
                }
                for v in self.verifications
            ],
            "errors": self.errors,
        }

    def to_sarif(self) -> Dict[str, Any]:
        """Export findings as SARIF 2.1.0."""
        rules_by_id: Dict[str, Dict[str, Any]] = {}
        results: List[Dict[str, Any]] = []

        for finding in self.findings:
            if finding.rule_id not in rules_by_id:
                rule_entry: Dict[str, Any] = {
                    "id": finding.rule_id,
                    "name": finding.title,
                    "shortDescription": {"text": finding.title},
                    "fullDescription": {"text": finding.description},
                    "defaultConfiguration": {"level": finding.severity.sarif_level},
                }
                if finding.cwe:
                    rule_entry["properties"] = {"tags": [finding.cwe]}
                rules_by_id[finding.rule_id] = rule_entry

            results.append(
                {
                    "ruleId": finding.rule_id,
                    "level": finding.severity.sarif_level,
                    "message": {"text": f"{finding.title}: {finding.description}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": finding.file_path},
                                "region": {"startLine": max(1, finding.line)},
                            }
                        }
                    ],
                }
            )

        return {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "AppGuard",
                            "version": "0.1.0",
                            "rules": list(rules_by_id.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }
