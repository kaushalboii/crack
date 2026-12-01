"""Findings, evidence inspection, and remediation tracking endpoints (/api/findings)."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session, joinedload

from app.database import get_db
from app.models import Asset, Finding, Project, User
from app.schemas import FindingOut, FindingUpdate
from app.security import get_current_user, record_audit_log

router = APIRouter(prefix="/findings", tags=["findings"])


@router.get("", response_model=List[FindingOut])
def list_findings(
    assessment_id: Optional[str] = Query(default=None),
    asset_id: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[FindingOut]:
    query = (
        db.query(Finding)
        .options(joinedload(Finding.evidence_items))
        .join(Asset, Finding.asset_id == Asset.id)
        .join(Project, Asset.project_id == Project.id)
        .filter(Project.owner_id == current_user.id)
    )
    if assessment_id:
        query = query.filter(Finding.assessment_id == assessment_id)
    if asset_id:
        query = query.filter(Finding.asset_id == asset_id)
    if severity:
        query = query.filter(Finding.severity == severity.lower())

    rows = query.order_by(Finding.created_at.desc()).all()
    return [FindingOut.model_validate(r) for r in rows]


@router.patch("/{finding_id}", response_model=FindingOut)
def update_finding(
    finding_id: str,
    payload: FindingUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> FindingOut:
    finding = (
        db.query(Finding)
        .options(joinedload(Finding.evidence_items))
        .join(Asset, Finding.asset_id == Asset.id)
        .join(Project, Asset.project_id == Project.id)
        .filter(Finding.id == finding_id, Project.owner_id == current_user.id)
        .first()
    )
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")

    changes = {}
    if payload.validation_status is not None:
        finding.validation_status = payload.validation_status
        changes["validation_status"] = payload.validation_status
    if payload.remediation_status is not None:
        finding.remediation_status = payload.remediation_status
        changes["remediation_status"] = payload.remediation_status

    record_audit_log(db, current_user.id, "finding.updated", "finding", finding.id, changes)
    db.commit()
    db.refresh(finding)
    return FindingOut.model_validate(finding)
