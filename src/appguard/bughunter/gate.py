"""7-Question Validation Gate and Never-Submit noise filter for CRACK BugHunter."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from appguard.bughunter.catalog import NEVER_SUBMIT_BLACKLIST, VulnPattern, search_patterns
from appguard.models import Finding, Severity
from appguard.triage import sanitize_evidence_snippet


@dataclass(frozen=True)
class ValidationQuestion:
    """Result of a single gate question in the 7-Question Validation Gate."""

    number: int
    key: str
    question: str
    passed: bool
    evidence: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ValidationGateResult:
    """Full 7-Question Validation Gate outcome for a finding."""

    fingerprint: str
    accepted: bool
    score: int
    max_score: int
    disposition: str
    matched_pattern_id: Optional[str]
    blacklist_hits: List[str] = field(default_factory=list)
    questions: List[ValidationQuestion] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "accepted": self.accepted,
            "score": self.score,
            "max_score": self.max_score,
            "disposition": self.disposition,
            "matched_pattern_id": self.matched_pattern_id,
            "blacklist_hits": list(self.blacklist_hits),
            "questions": [q.to_dict() for q in self.questions],
        }


def _match_pattern_for_finding(finding: Finding) -> Optional[VulnPattern]:
    if finding.cwe:
        matches = search_patterns(cwe=finding.cwe)
        if matches:
            return matches[0]
    title_l = f"{finding.rule_id} {finding.title} {finding.description}".lower()
    keyword_map = (
        ("ssrf", "ssrf-cloud-metadata"),
        ("sql", "sqli-orm-raw"),
        ("command", "cmd-injection"),
        ("shell", "cmd-injection"),
        ("xss", "xss-stored-dom"),
        ("oauth", "oauth-oidc-flaws"),
        ("jwt", "jwt-session-weakness"),
        ("ssti", "ssti-template"),
        ("xxe", "xxe-xml-parser"),
        ("pickle", "deserialization-unsafe"),
        ("yaml", "deserialization-unsafe"),
        ("traversal", "path-traversal-zipslip"),
        ("upload", "file-upload-polyglot"),
        ("cors", "cors-csrf-misconfig"),
        ("csrf", "cors-csrf-misconfig"),
        ("redirect", "open-redirect"),
        ("idor", "idor-bola"),
        ("bola", "idor-bola"),
        ("secret", "secrets-config-exposure"),
        ("password", "weak-crypto-tls"),
        ("tls", "weak-crypto-tls"),
        ("docker", "cloud-container-ci"),
    )
    for needle, pattern_id in keyword_map:
        if needle in title_l:
            for pat in search_patterns(query=pattern_id):
                if pat.id == pattern_id:
                    return pat
    return None


def evaluate_never_submit(finding: Finding) -> List[str]:
    """Check whether a finding triggers any never-submit informational noise rule."""
    hits: List[str] = []
    path_l = (finding.file_path or "").lower()
    text_l = f"{finding.rule_id} {finding.title} {finding.description} {finding.snippet}".lower()

    is_test_fixture = any(
        marker in path_l
        for marker in ("/tests/", "/test/", "test_", "_test.", "/fixtures/", "/examples/", "/mocks/")
    ) or path_l.startswith(("tests/", "test/", "examples/", "fixtures/"))
    if is_test_fixture and finding.metadata.get("allow_test_paths") is not True:
        hits.append(NEVER_SUBMIT_BLACKLIST[3]["id"])

    if finding.severity == Severity.INFO and (
        "header" in text_l or "x-frame-options" in text_l or "permissions-policy" in text_l
    ):
        hits.append(NEVER_SUBMIT_BLACKLIST[0]["id"])

    if "rate limit" in text_l and finding.severity in (Severity.INFO, Severity.LOW):
        hits.append(NEVER_SUBMIT_BLACKLIST[1]["id"])

    if "self-xss" in text_l:
        hits.append(NEVER_SUBMIT_BLACKLIST[2]["id"])

    if ("version" in text_l or "banner" in text_l) and finding.severity == Severity.INFO:
        hits.append(NEVER_SUBMIT_BLACKLIST[4]["id"])

    if "logout csrf" in text_l:
        hits.append(NEVER_SUBMIT_BLACKLIST[5]["id"])

    if any(tok in text_l for tok in ("pk_live_", "pk_test_", "publishable_key")):
        hits.append(NEVER_SUBMIT_BLACKLIST[6]["id"])

    return hits


def validate_finding_7q(
    finding: Finding,
    exclude_paths: Optional[Sequence[str]] = None,
    exposed_files: Optional[Set[str]] = None,
    seen_fingerprints: Optional[Set[str]] = None,
) -> ValidationGateResult:
    """Evaluate a candidate finding against the 7-Question Validation Gate."""
    # Redact any raw secret tokens before recording evidence
    finding.snippet = sanitize_evidence_snippet(finding.snippet)

    # Q1: Concrete reproducible proof / file+line or request trace
    has_proof = bool(finding.file_path and finding.line >= 1 and (finding.snippet or finding.description))
    q1 = ValidationQuestion(
        number=1,
        key="reproducible_proof",
        question="Is there a concrete file/line location or reproducible HTTP trace?",
        passed=has_proof,
        evidence=f"{finding.file_path}:{finding.line}" if has_proof else "Missing file/line or snippet evidence",
    )

    # Q2: Impact aligned with accepted vulnerability taxonomy (CWE / pattern / non-info)
    matched_pattern = _match_pattern_for_finding(finding)
    accepted_impact = bool(finding.cwe or matched_pattern or finding.severity.rank >= Severity.LOW.rank)
    q2 = ValidationQuestion(
        number=2,
        key="accepted_impact",
        question="Does the impact align with accepted vulnerability criteria (CWE/VRT)?",
        passed=accepted_impact,
        evidence=f"CWE={finding.cwe or 'N/A'}, Pattern={matched_pattern.id if matched_pattern else 'general'}",
    )

    # Q3: Explicit scope check
    in_scope = True
    scope_reason = "Target file within authorized workspace scope"
    if exclude_paths:
        for prefix in exclude_paths:
            norm = prefix.strip().rstrip("/")
            if norm and (finding.file_path == norm or finding.file_path.startswith(f"{norm}/")):
                in_scope = False
                scope_reason = f"Excluded by scope rule: {norm}"
                break
    q3 = ValidationQuestion(
        number=3,
        key="in_scope",
        question="Is the asset/file explicitly confirmed in authorized scope?",
        passed=in_scope,
        evidence=scope_reason,
    )

    # Q4: Privilege & trust boundary assumptions verified
    exposure = "external_surface" if (exposed_files and finding.file_path in exposed_files) else "internal"
    trust_ok = finding.confidence != "unverified" and bool(finding.analyzer)
    q4 = ValidationQuestion(
        number=4,
        key="trust_boundary",
        question="Do the privilege and trust boundary assumptions hold?",
        passed=trust_ok,
        evidence=f"exposure={exposure}, analyzer={finding.analyzer}, confidence={finding.confidence}",
    )

    # Q5: Genuinely new / non-duplicate / unmitigated
    is_unique = seen_fingerprints is None or finding.fingerprint not in seen_fingerprints
    if seen_fingerprints is not None:
        seen_fingerprints.add(finding.fingerprint)
    q5 = ValidationQuestion(
        number=5,
        key="unmitigated_unique",
        question="Is the finding genuinely unmitigated and non-duplicate?",
        passed=is_unique,
        evidence="Unique fingerprint" if is_unique else f"Duplicate fingerprint: {finding.fingerprint}",
    )

    # Q6: Practical consequence / blast radius demonstrated
    has_consequence = bool(finding.recommendation or (matched_pattern and matched_pattern.remediation)) and (
        finding.severity.rank >= Severity.LOW.rank or exposure == "external_surface"
    )
    q6 = ValidationQuestion(
        number=6,
        key="practical_consequence",
        question="Are practical security consequences and remediation clear?",
        passed=has_consequence,
        evidence=f"severity={finding.severity.value}, exposure={exposure}",
    )

    # Q7: Clear of never-submit blacklist
    blacklist_hits = evaluate_never_submit(finding)
    q7 = ValidationQuestion(
        number=7,
        key="not_blacklisted",
        question="Does the finding stay clear of the never-submit noise blacklist?",
        passed=len(blacklist_hits) == 0,
        evidence="Clean" if not blacklist_hits else f"Blacklist hits: {', '.join(blacklist_hits)}",
    )

    questions = [q1, q2, q3, q4, q5, q6, q7]
    score = sum(1 for q in questions if q.passed)
    accepted = all(q.passed for q in questions)

    if not in_scope:
        disposition = "out_of_scope"
    elif blacklist_hits:
        disposition = "rejected_noise"
    elif not is_unique:
        disposition = "duplicate"
    elif accepted:
        disposition = "validated"
    else:
        disposition = "needs_verification"

    finding.metadata["exposure"] = exposure
    finding.metadata["bughunter_pattern"] = matched_pattern.id if matched_pattern else None
    finding.metadata["validation_gate"] = {
        "accepted": accepted,
        "score": f"{score}/7",
        "disposition": disposition,
        "blacklist_hits": blacklist_hits,
    }

    return ValidationGateResult(
        fingerprint=finding.fingerprint,
        accepted=accepted,
        score=score,
        max_score=7,
        disposition=disposition,
        matched_pattern_id=matched_pattern.id if matched_pattern else None,
        blacklist_hits=blacklist_hits,
        questions=questions,
    )


def filter_and_score_findings(
    findings: Sequence[Finding],
    exclude_paths: Optional[Sequence[str]] = None,
    exposed_files: Optional[Set[str]] = None,
) -> Tuple[List[Tuple[Finding, ValidationGateResult]], List[Tuple[Finding, ValidationGateResult]]]:
    """Run the 7-Question Validation Gate across findings, returning (accepted, rejected)."""
    accepted: List[Tuple[Finding, ValidationGateResult]] = []
    rejected: List[Tuple[Finding, ValidationGateResult]] = []
    seen: Set[str] = set()

    for finding in findings:
        gate = validate_finding_7q(
            finding,
            exclude_paths=exclude_paths,
            exposed_files=exposed_files,
            seen_fingerprints=seen,
        )
        if gate.accepted:
            accepted.append((finding, gate))
        else:
            rejected.append((finding, gate))

    return accepted, rejected
