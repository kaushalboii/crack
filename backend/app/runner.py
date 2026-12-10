"""Assessment execution worker (supports background tasks, cancellation, and score calculation)."""

from __future__ import annotations

import asyncio
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.database import SessionLocal
from app.engines.api_assessor import analyze_openapi_spec
from app.engines.code_adapter import run_repository_assessment
from app.engines.scope_guard import (
    AssessmentCancelledError,
    RequestBudget,
    ScopeViolationError,
    validate_asset_authorization,
)
from app.engines.web_assessor import DraftFinding, run_website_assessment
from app.models import Assessment, Asset, Evidence, Finding
from app.notifications import (
    notify_assessment_completed,
    notify_assessment_failed,
    notify_critical_finding,
    notify_scan_started,
)
from app.security import record_audit_log

SEVERITY_PENALTY = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
    "info": 0,
}


def _compute_score_and_risk(findings: List[DraftFinding]) -> tuple[int, str]:
    penalty = sum(SEVERITY_PENALTY.get(f.severity, 0) for f in findings)
    score = max(0, 100 - penalty)
    severities = {f.severity for f in findings}
    if "critical" in severities:
        risk = "critical"
    elif "high" in severities:
        risk = "high"
    elif "medium" in severities:
        risk = "medium"
    elif "low" in severities:
        risk = "low"
    else:
        risk = "clean"
    return score, risk


def _persist_findings(
    db: Session,
    assessment: Assessment,
    asset: Asset,
    drafts: List[DraftFinding],
) -> None:
    for d in drafts:
        finding = Finding(
            assessment_id=assessment.id,
            asset_id=asset.id,
            title=d.title,
            category=d.category,
            severity=d.severity,
            confidence=d.confidence,
            validation_status=d.validation_status,
            remediation_status="Open",
            affected_component=d.affected_component,
            cwe=d.cwe,
            technical_explanation=d.technical_explanation,
            reproducible_observation=d.reproducible_observation,
            potential_impact=d.potential_impact,
            remediation_instructions=d.remediation_instructions,
            owasp_asvs=getattr(d, "owasp_asvs", []),
            nist_800_53=getattr(d, "nist_800_53", []),
            pci_dss=getattr(d, "pci_dss", []),
        )
        db.add(finding)
        db.flush()
        for ev in d.evidence:
            db.add(
                Evidence(
                    finding_id=finding.id,
                    evidence_type=ev.evidence_type,
                    label=ev.label,
                    data=ev.data,
                )
            )


def _send_notification_async(coro) -> None:
    """Run async notification without interrupting assessment execution."""
    try:
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            asyncio.run(coro)
            return
        t = threading.Thread(target=lambda: asyncio.run(coro), daemon=True)
        t.start()
        t.join(timeout=5)
    except Exception:
        try:
            coro.close()
        except Exception:
            pass


def execute_assessment(
    assessment_id: str,
    openapi_spec: Optional[Dict[str, Any]] = None,
    session_factory=SessionLocal,
) -> None:
    """Execute a registered assessment job and persist real findings and evidence."""
    db: Session = session_factory()
    try:
        assessment = db.get(Assessment, assessment_id)
        if assessment is None:
            return
        asset = db.get(Asset, assessment.asset_id)
        if asset is None:
            assessment.status = "failed"
            assessment.error_message = "Associated asset not found."
            db.commit()
            return

        if assessment.cancel_requested:
            assessment.status = "cancelled"
            assessment.completed_at = datetime.now(timezone.utc)
            db.commit()
            return

        assessment.status = "running"
        assessment.started_at = datetime.now(timezone.utc)
        assessment.progress_pct = 10
        db.commit()

        _send_notification_async(notify_scan_started(db, assessment))

        validate_asset_authorization(asset)

        scope = asset.scope
        budget = RequestBudget(
            max_requests=scope.max_requests if scope else 30,
            rate_limit_per_second=scope.rate_limit_per_second if scope else 5.0,
            cancel_check=lambda: bool(
                db.query(Assessment.cancel_requested)
                .filter(Assessment.id == assessment_id)
                .scalar()
            ),
        )

        draft_findings: List[DraftFinding] = []
        summary: Dict[str, Any] = {}

        if assessment.assessment_type == "website":
            res = run_website_assessment(asset, scope, budget)
            draft_findings.extend(res.findings)
            summary = res.summary
            assessment.total_requests = res.requests_used
        elif assessment.assessment_type == "api":
            if openapi_spec:
                draft_findings.extend(analyze_openapi_spec(openapi_spec, asset.target))
                summary["openapi_paths"] = len(openapi_spec.get("paths", {}) or {})
            if asset.target.startswith(("http://", "https://")):
                try:
                    res = run_website_assessment(asset, scope, budget)
                    draft_findings.extend(res.findings)
                    summary["http"] = res.summary
                    assessment.total_requests = res.requests_used
                except Exception as http_exc:
                    if not openapi_spec:
                        raise
                    summary["http_warning"] = f"Live HTTP target unreachable: {http_exc}"
        elif assessment.assessment_type == "repository":
            code_findings, code_summary = run_repository_assessment(asset.target)
            draft_findings.extend(code_findings)
            summary = code_summary
        else:
            raise ScopeViolationError(f"Unsupported assessment_type: {assessment.assessment_type}")

        assessment.progress_pct = 80
        _persist_findings(db, assessment, asset, draft_findings)

        for draft in draft_findings:
            if draft.severity in ("critical", "high"):
                finding = db.query(Finding).filter(
                    Finding.assessment_id == assessment.id,
                    Finding.title == draft.title,
                    Finding.severity == draft.severity,
                ).first()
                if finding:
                    _send_notification_async(notify_critical_finding(db, finding))

        score, risk_level = _compute_score_and_risk(draft_findings)
        asset.security_score = score
        asset.risk_level = risk_level
        asset.last_assessed_at = datetime.now(timezone.utc)

        severity_counts = {sev: 0 for sev in ("critical", "high", "medium", "low", "info")}
        for df in draft_findings:
            severity_counts[df.severity] = severity_counts.get(df.severity, 0) + 1

        summary["severity_counts"] = severity_counts
        summary["total_findings"] = len(draft_findings)
        summary["security_score"] = score

        assessment.summary = summary
        assessment.status = "completed"
        assessment.progress_pct = 100
        assessment.completed_at = datetime.now(timezone.utc)

        record_audit_log(
            db,
            assessment.created_by_id,
            "assessment.completed",
            "assessment",
            assessment.id,
            {"asset_id": asset.id, "total_findings": len(draft_findings), "security_score": score},
        )
        db.commit()

        _send_notification_async(
            notify_assessment_completed(
                db,
                assessment,
                db.query(Finding).filter(Finding.assessment_id == assessment.id).all(),
            )
        )

    except AssessmentCancelledError as exc:
        db.rollback()
        assessment = db.get(Assessment, assessment_id)
        if assessment:
            assessment.status = "cancelled"
            assessment.error_message = str(exc)
            assessment.completed_at = datetime.now(timezone.utc)
            db.commit()
    except (ScopeViolationError, Exception) as exc:
        db.rollback()
        assessment = db.get(Assessment, assessment_id)
        if assessment:
            assessment.status = "failed"
            assessment.error_message = str(exc)
            assessment.completed_at = datetime.now(timezone.utc)
            record_audit_log(
                db,
                assessment.created_by_id,
                "assessment.failed",
                "assessment",
                assessment.id,
                {"error": str(exc)},
            )
            db.commit()
            _send_notification_async(notify_assessment_failed(db, assessment, str(exc)))
    finally:
        db.close()
