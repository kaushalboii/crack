"""Triage quality gate and evidence hygiene checks (inspired by multi-gate audit validation)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional, Set

from appguard.models import Finding
from appguard.playbooks import playbook_for_cwe

RAW_SECRET_PATTERNS = (
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
)


@dataclass(frozen=True)
class TriageDecision:
    """Result of validating a finding before reporting or remediation."""

    accepted: bool
    reasons: List[str]
    exposure: str


def sanitize_evidence_snippet(snippet: str) -> str:
    """Ensure evidence snippets never retain unmasked sensitive tokens."""
    cleaned = snippet
    for pattern in RAW_SECRET_PATTERNS:
        cleaned = pattern.sub("***REDACTED***", cleaned)
    return cleaned


def triage_finding(
    finding: Finding,
    exclude_paths: Optional[List[str]] = None,
    exposed_files: Optional[Set[str]] = None,
) -> TriageDecision:
    """Run a 5-point triage & evidence-hygiene gate on a finding."""
    reasons: List[str] = []

    # 1. Scope check
    if exclude_paths:
        for prefix in exclude_paths:
            norm = prefix.strip().rstrip("/")
            if norm and (finding.file_path == norm or finding.file_path.startswith(f"{norm}/")):
                return TriageDecision(accepted=False, reasons=[f"Excluded by scope: {norm}"], exposure="out_of_scope")

    # 2. Evidence check
    if not finding.file_path or finding.line < 1:
        return TriageDecision(accepted=False, reasons=["Missing file/line evidence"], exposure="unknown")

    # 3. Evidence hygiene (redact raw secrets if any analyzer missed masking)
    finding.snippet = sanitize_evidence_snippet(finding.snippet)

    # 4. Exposure / blast-radius annotation
    exposure = "external_surface" if (exposed_files and finding.file_path in exposed_files) else "internal"
    finding.metadata["exposure"] = exposure

    # 5. Playbook enrichment
    playbook = playbook_for_cwe(finding.cwe)
    if playbook:
        finding.metadata["playbook"] = playbook.vuln_class
        finding.metadata["verification_test_hint"] = playbook.verification_test
        reasons.append(f"Matched playbook: {playbook.vuln_class}")
    else:
        reasons.append("Passed baseline triage gate")

    return TriageDecision(accepted=True, reasons=reasons, exposure=exposure)
