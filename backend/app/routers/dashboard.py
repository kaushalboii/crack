"""Dashboard summary and audit log endpoints (/api/dashboard)."""

from __future__ import annotations

from typing import Any, Dict, List

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Assessment, Asset, AuditLog, Finding, Project, User
from app.schemas import AuditLogOut
from app.security import get_current_user

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/overview")
def overview(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    projects = db.query(Project).filter(Project.owner_id == current_user.id).all()
    project_ids = [p.id for p in projects]

    if not project_ids:
        return {
            "total_projects": 0,
            "total_assets": 0,
            "total_assessments": 0,
            "confirmed_vulnerabilities": 0,
            "critical_findings": 0,
            "high_findings": 0,
            "average_security_score": None,
        }

    assets = db.query(Asset).filter(Asset.project_id.in_(project_ids)).all()
    assessments = db.query(Assessment).filter(Assessment.project_id.in_(project_ids)).count()
    findings = (
        db.query(Finding)
        .join(Asset, Finding.asset_id == Asset.id)
        .filter(Asset.project_id.in_(project_ids))
        .all()
    )
    scored = [a.security_score for a in assets if a.security_score is not None]
    avg_score = round(sum(scored) / len(scored)) if scored else None

    return {
        "total_projects": len(projects),
        "total_assets": len(assets),
        "total_assessments": assessments,
        "confirmed_vulnerabilities": sum(1 for f in findings if f.validation_status == "Confirmed"),
        "critical_findings": sum(1 for f in findings if f.severity == "critical" and f.remediation_status == "Open"),
        "high_findings": sum(1 for f in findings if f.severity == "high" and f.remediation_status == "Open"),
        "average_security_score": avg_score,
    }


@router.get("/audit-logs", response_model=List[AuditLogOut])
def audit_logs(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[AuditLogOut]:
    rows = (
        db.query(AuditLog)
        .filter(AuditLog.user_id == current_user.id)
        .order_by(AuditLog.created_at.desc())
        .limit(100)
        .all()
    )
    return [AuditLogOut.model_validate(r) for r in rows]
