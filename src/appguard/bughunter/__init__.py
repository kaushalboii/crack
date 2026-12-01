"""CRACK BugHunter — 6-phase authorized security assessment framework, pattern catalog, and 7-question validation gate."""

from appguard.bughunter.catalog import (
    NEVER_SUBMIT_BLACKLIST,
    PHASES,
    VULN_PATTERNS,
    AssessmentPhase,
    VulnPattern,
    get_pattern,
    search_patterns,
)
from appguard.bughunter.engagement import (
    EngagementState,
    advance_phase,
    init_engagement,
    load_engagement,
)
from appguard.bughunter.gate import (
    ValidationGateResult,
    ValidationQuestion,
    evaluate_never_submit,
    filter_and_score_findings,
    validate_finding_7q,
)
from appguard.bughunter.reporter import render_bughunter_json, render_bughunter_markdown

__all__ = [
    "AssessmentPhase",
    "EngagementState",
    "NEVER_SUBMIT_BLACKLIST",
    "PHASES",
    "VULN_PATTERNS",
    "ValidationGateResult",
    "ValidationQuestion",
    "VulnPattern",
    "advance_phase",
    "evaluate_never_submit",
    "filter_and_score_findings",
    "get_pattern",
    "init_engagement",
    "load_engagement",
    "render_bughunter_json",
    "render_bughunter_markdown",
    "search_patterns",
    "validate_finding_7q",
]
