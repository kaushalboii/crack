"""Assessment job orchestration, status, cancellation, and history endpoints (/api/assessments)."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.engines.scope_guard import ScopeViolationError, validate_asset_authorization
from app.models import Assessment, Asset, Project, User
from app.runner import execute_assessment
from app.schemas import AssessmentCreate, AssessmentOut
from app.security import get_current_user, record_audit_log

router = APIRouter(prefix="/assessments", tags=["assessments"])


@router.get("", response_model=List[AssessmentOut])
def list_assessments(
    project_id: Optional[str] = Query(default=None),
    asset_id: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[AssessmentOut]:
    query = (
        db.query(Assessment)
        .join(Project, Assessment.project_id == Project.id)
        .filter(Project.owner_id == current_user.id)
    )
    if project_id:
        query = query.filter(Assessment.project_id == project_id)
    if asset_id:
        query = query.filter(Assessment.asset_id == asset_id)
    rows = query.order_by(Assessment.created_at.desc()).all()
    return [AssessmentOut.model_validate(r) for r in rows]


@router.post("", response_model=AssessmentOut, status_code=status.HTTP_201_CREATED)
def create_assessment(
    payload: AssessmentCreate,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AssessmentOut:
    asset = (
        db.query(Asset)
        .join(Project, Asset.project_id == Project.id)
        .filter(Asset.id == payload.asset_id, Project.owner_id == current_user.id)
        .first()
    )
    if asset is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found.")

    try:
        validate_asset_authorization(asset)
    except ScopeViolationError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

    assessment = Assessment(
        project_id=asset.project_id,
        asset_id=asset.id,
        created_by_id=current_user.id,
        assessment_type=payload.assessment_type,
        status="pending",
    )
    db.add(assessment)
    db.flush()
    record_audit_log(
        db,
        current_user.id,
        "assessment.started",
        "assessment",
        assessment.id,
        {"asset_id": asset.id, "type": payload.assessment_type},
    )
    db.commit()
    db.refresh(assessment)

    if payload.run_async:
        background_tasks.add_task(execute_assessment, assessment.id, payload.openapi_spec)
    else:
        bind = db.get_bind()
        execute_assessment(
            assessment.id,
            payload.openapi_spec,
            session_factory=lambda: Session(bind=bind, expire_on_commit=False),
        )
        db.refresh(assessment)

    return AssessmentOut.model_validate(assessment)


@router.get("/{assessment_id}", response_model=AssessmentOut)
def get_assessment(
    assessment_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AssessmentOut:
    row = (
        db.query(Assessment)
        .join(Project, Assessment.project_id == Project.id)
        .filter(Assessment.id == assessment_id, Project.owner_id == current_user.id)
        .first()
    )
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found.")
    return AssessmentOut.model_validate(row)


@router.post("/{assessment_id}/cancel", response_model=AssessmentOut)
def cancel_assessment(
    assessment_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AssessmentOut:
    row = (
        db.query(Assessment)
        .join(Project, Assessment.project_id == Project.id)
        .filter(Assessment.id == assessment_id, Project.owner_id == current_user.id)
        .first()
    )
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found.")

    row.cancel_requested = True
    if row.status == "pending":
        row.status = "cancelled"
    record_audit_log(db, current_user.id, "assessment.cancel_requested", "assessment", row.id, {})
    db.commit()
    db.refresh(row)
    return AssessmentOut.model_validate(row)
