"""Adapter integrating existing AppGuard source-code scanner into CRACK findings."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List

from app.engines.web_assessor import DraftEvidence, DraftFinding
from app.compliance import enrich_finding_with_compliance


def _ensure_appguard_on_path() -> None:
    repo_root = Path(__file__).resolve().parents[3]
    src_dir = repo_root / "src"
    if str(src_dir) not in sys.path:
        sys.path.insert(0, str(src_dir))


def run_repository_assessment(repo_target: str) -> tuple[List[DraftFinding], Dict[str, Any]]:
    """Run the verified AppGuard local repository scanner and map results to CRACK findings."""
    _ensure_appguard_on_path()
    from appguard.pipeline import run_scan  # type: ignore

    report = run_scan(Path(repo_target), apply_fixes=False)
    findings: List[DraftFinding] = []

    for f in report.findings:
        category = f"Source Code ({f.analyzer})"
        cwe = f.cwe
        compliance = enrich_finding_with_compliance(category, cwe)
        findings.append(
            DraftFinding(
                title=f.title,
                category=category,
                severity=f.severity.value,
                confidence=f.confidence,
                validation_status="High confidence" if f.confidence == "high" else "Potential",
                affected_component=f"{f.file_path}:{f.line}",
                cwe=cwe,
                technical_explanation=f.description,
                reproducible_observation=f"Detected rule {f.rule_id} at {f.file_path}:{f.line} (unit: {f.unit_name}).",
                potential_impact=f"Exposure classification: {f.metadata.get('exposure', 'internal')}.",
                remediation_instructions=f.recommendation or "Review and apply secure coding pattern.",
                evidence=[
                    DraftEvidence(
                        evidence_type="code_snippet",
                        label=f"{f.rule_id} ({f.file_path}:{f.line})",
                        data={
                            "file_path": f.file_path,
                            "line": f.line,
                            "snippet": f.snippet,
                            "exposure": f.metadata.get("exposure", "internal"),
                            "playbook": f.metadata.get("playbook"),
                            "compliance": compliance,
                        },
                    )
                ],
            )
        )

    summary = {
        "ecosystems": report.profile.ecosystems,
        "scan_units": len(report.profile.scan_units),
        "finding_counts": report.summary_counts(),
    }
    return findings, summary
