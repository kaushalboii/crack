"""BugHunter Markdown & JSON report generation with 7-Question Validation scorecards."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from appguard.bughunter.catalog import PHASES, get_pattern
from appguard.bughunter.engagement import EngagementState
from appguard.bughunter.gate import ValidationGateResult
from appguard.models import Finding, ScanReport


def render_bughunter_json(
    scan_report: ScanReport,
    accepted: Sequence[Tuple[Finding, ValidationGateResult]],
    rejected: Sequence[Tuple[Finding, ValidationGateResult]],
    engagement: Optional[EngagementState] = None,
) -> str:
    """Render structured BugHunter JSON report."""
    payload: Dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "engagement": engagement.to_dict() if engagement else None,
        "profile": scan_report.profile.to_dict(),
        "summary": {
            "total_candidates": len(accepted) + len(rejected),
            "validated_count": len(accepted),
            "rejected_noise_count": len(rejected),
            "by_severity": _count_by_severity([f for f, _ in accepted]),
        },
        "phases": [p.to_dict() for p in PHASES],
        "validated_findings": [
            {
                "finding": finding.to_dict(),
                "validation_gate": gate.to_dict(),
            }
            for finding, gate in accepted
        ],
        "rejected_findings": [
            {
                "finding": finding.to_dict(),
                "validation_gate": gate.to_dict(),
            }
            for finding, gate in rejected
        ],
        "errors": scan_report.errors,
    }
    return json.dumps(payload, indent=2)


def render_bughunter_markdown(
    scan_report: ScanReport,
    accepted: Sequence[Tuple[Finding, ValidationGateResult]],
    rejected: Sequence[Tuple[Finding, ValidationGateResult]],
    engagement: Optional[EngagementState] = None,
    include_rejected: bool = False,
) -> str:
    """Render triage-ready BugHunter Markdown security report."""
    lines: List[str] = []
    prog = engagement.program_name if engagement else scan_report.profile.root
    lines.append(f"# CRACK BugHunter Assessment Report — `{prog}`")
    lines.append("")
    lines.append(f"- **Generated:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
    lines.append(f"- **Target Root:** `{scan_report.profile.root}`")
    lines.append(f"- **Ecosystems:** {', '.join(scan_report.profile.ecosystems) or 'none detected'}")
    if engagement:
        lines.append(f"- **Authorization:** {engagement.authorization_note}")
        lines.append(f"- **Excluded Scope:** {', '.join(engagement.excluded_paths) or 'none'}")
    lines.append("")

    counts = _count_by_severity([f for f, _ in accepted])
    lines.append("## Executive Summary")
    lines.append("")
    lines.append(
        f"- **Validated Findings (7/7 Gate Passed):** {len(accepted)} "
        f"(Critical: {counts['critical']}, High: {counts['high']}, Medium: {counts['medium']}, Low: {counts['low']}, Info: {counts['info']})"
    )
    lines.append(f"- **Filtered Noise / Out-of-Scope:** {len(rejected)}")
    lines.append("")

    if not accepted:
        lines.append("No candidate findings passed the 7-Question Validation Gate.")
        lines.append("")
    else:
        lines.append("## Validated Findings")
        lines.append("")
        for idx, (finding, gate) in enumerate(accepted, start=1):
            pattern = get_pattern(gate.matched_pattern_id) if gate.matched_pattern_id else None
            lines.append(f"### {idx}. [{finding.severity.value.upper()}] {finding.title}")
            lines.append("")
            lines.append(f"- **Rule / CWE:** `{finding.rule_id}` ({finding.cwe or 'N/A'})")
            lines.append(f"- **Location:** `{finding.file_path}:{finding.line}`")
            lines.append(f"- **Exposure:** `{finding.metadata.get('exposure', 'internal')}`")
            lines.append(f"- **7-Question Validation Gate:** **{gate.score}/{gate.max_score} ({gate.disposition})**")
            if pattern:
                lines.append(f"- **Matched Pattern:** `{pattern.id}` — {pattern.title} ({pattern.owasp})")
            lines.append("")
            lines.append(f"**Summary:** {finding.description}")
            lines.append("")
            if finding.snippet:
                lines.append("**Sanitized Evidence:**")
                lines.append("```")
                lines.append(finding.snippet)
                lines.append("```")
                lines.append("")
            if finding.recommendation:
                lines.append(f"**Remediation:** {finding.recommendation}")
                lines.append("")
            if pattern:
                lines.append(f"**Verification Test:** {pattern.verification_test}")
                lines.append("")

    if include_rejected and rejected:
        lines.append("## Filtered Out (7-Question Gate / Never-Submit Blacklist)")
        lines.append("")
        for finding, gate in rejected:
            reasons = [q.evidence for q in gate.questions if not q.passed]
            lines.append(
                f"- `{finding.rule_id}` at `{finding.file_path}:{finding.line}` — "
                f"**{gate.disposition}** ({gate.score}/7): {'; '.join(reasons)}"
            )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _count_by_severity(findings: Sequence[Finding]) -> Dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
    return counts
