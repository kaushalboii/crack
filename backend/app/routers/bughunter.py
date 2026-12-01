"""BugHunter methodology, disclosed-pattern catalog, and 7-Question Validation Gate endpoints (/api/bughunter)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field

from app.engines.code_adapter import _ensure_appguard_on_path
from app.models import User
from app.security import get_current_user

router = APIRouter(prefix="/bughunter", tags=["bughunter"])


class ValidateFindingRequest(BaseModel):
    rule_id: str = "custom-finding"
    title: str
    description: str = ""
    severity: str = "medium"
    file_path: str = ""
    line: int = 0
    analyzer: str = "manual"
    cwe: Optional[str] = None
    snippet: str = ""
    recommendation: str = ""
    confidence: str = "medium"
    exclude_paths: List[str] = Field(default_factory=list)


@router.get("/phases")
def list_phases(current_user: User = Depends(get_current_user)) -> Dict[str, Any]:
    """Return the 6-phase CRACK BugHunter assessment methodology."""
    _ensure_appguard_on_path()
    from appguard.bughunter.catalog import NEVER_SUBMIT_BLACKLIST, PHASES

    return {
        "phases": [p.to_dict() for p in PHASES],
        "never_submit_blacklist": list(NEVER_SUBMIT_BLACKLIST),
    }


@router.get("/patterns")
def list_patterns(
    category: Optional[str] = Query(default=None),
    cwe: Optional[str] = Query(default=None),
    q: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    """Search the 24 curated disclosed-report vulnerability patterns."""
    _ensure_appguard_on_path()
    from appguard.bughunter.catalog import search_patterns

    matches = search_patterns(category=category, cwe=cwe, query=q)
    return {
        "count": len(matches),
        "patterns": [m.to_dict() for m in matches],
    }


@router.post("/validate")
def validate_candidate(
    payload: ValidateFindingRequest,
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    """Run a candidate finding through the 7-Question Validation Gate."""
    _ensure_appguard_on_path()
    from appguard.bughunter.gate import validate_finding_7q
    from appguard.models import Finding as AppGuardFinding, Severity

    sev_norm = payload.severity.lower().strip()
    sev = Severity(sev_norm) if sev_norm in {s.value for s in Severity} else Severity.MEDIUM
    candidate = AppGuardFinding(
        rule_id=payload.rule_id,
        title=payload.title,
        description=payload.description,
        severity=sev,
        file_path=payload.file_path,
        line=payload.line,
        analyzer=payload.analyzer,
        cwe=payload.cwe,
        snippet=payload.snippet,
        recommendation=payload.recommendation,
        confidence=payload.confidence,
    )
    gate = validate_finding_7q(candidate, exclude_paths=payload.exclude_paths)
    return {
        "sanitized_snippet": candidate.snippet,
        "validation_gate": gate.to_dict(),
    }
