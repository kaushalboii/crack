"""Scan policy management endpoints (/api/scan-policies)."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Project, ScanPolicy, User
from app.schemas import ScanPolicyCreate, ScanPolicyOut, ScanPolicyUpdate
from app.security import get_current_user, record_audit_log

router = APIRouter(prefix="/scan-policies", tags=["scan-policies"])


def _owned_policy_or_404(db: Session, policy_id: str, user_id: str) -> ScanPolicy:
    policy = (
        db.query(ScanPolicy)
        .join(Project, ScanPolicy.project_id == Project.id)
        .filter(ScanPolicy.id == policy_id, Project.owner_id == user_id)
        .first()
    )
    if policy is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan policy not found.")
    return policy


def _owned_project_or_404(db: Session, project_id: str, user_id: str) -> Project:
    project = db.query(Project).filter(Project.id == project_id, Project.owner_id == user_id).first()
    if project is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")
    return project


@router.get("", response_model=List[ScanPolicyOut])
def list_scan_policies(
    project_id: Optional[str] = Query(default=None),
    assessment_type: Optional[str] = Query(default=None),
    is_default: Optional[bool] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[ScanPolicyOut]:
    query = (
        db.query(ScanPolicy)
        .join(Project, ScanPolicy.project_id == Project.id)
        .filter(Project.owner_id == current_user.id)
    )
    if project_id:
        query = query.filter(ScanPolicy.project_id == project_id)
    if assessment_type:
        query = query.filter(ScanPolicy.assessment_type == assessment_type)
    if is_default is not None:
        query = query.filter(ScanPolicy.is_default == is_default)
    policies = query.order_by(ScanPolicy.created_at.desc()).all()
    return [ScanPolicyOut.model_validate(p) for p in policies]


@router.post("", response_model=ScanPolicyOut, status_code=status.HTTP_201_CREATED)
def create_scan_policy(
    payload: ScanPolicyCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ScanPolicyOut:
    _owned_project_or_404(db, payload.project_id, current_user.id)

    # If setting as default, unset other defaults for this project/type
    if payload.is_default:
        db.query(ScanPolicy).filter(
            ScanPolicy.project_id == payload.project_id,
            ScanPolicy.assessment_type == payload.assessment_type,
            ScanPolicy.is_default == True,
        ).update({ScanPolicy.is_default: False})

    policy = ScanPolicy(
        project_id=payload.project_id,
        created_by_id=current_user.id,
        name=payload.name.strip(),
        description=payload.description.strip(),
        assessment_type=payload.assessment_type,
        engine_config=payload.engine_config,
        scope_overrides=payload.scope_overrides,
        max_requests=payload.max_requests,
        timeout_seconds=payload.timeout_seconds,
        rate_limit_per_second=payload.rate_limit_per_second,
        min_severity=payload.min_severity,
        fail_on_severity=payload.fail_on_severity,
        notify_on_completion=payload.notify_on_completion,
        notify_on_findings=payload.notify_on_findings,
        notification_channels=payload.notification_channels,
        is_default=payload.is_default,
    )
    db.add(policy)
    db.flush()
    record_audit_log(
        db,
        current_user.id,
        "scan_policy.created",
        "scan_policy",
        policy.id,
        {"name": policy.name, "type": policy.assessment_type, "project_id": policy.project_id},
    )
    db.commit()
    db.refresh(policy)
    return ScanPolicyOut.model_validate(policy)


@router.get("/{policy_id}", response_model=ScanPolicyOut)
def get_scan_policy(
    policy_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ScanPolicyOut:
    policy = _owned_policy_or_404(db, policy_id, current_user.id)
    return ScanPolicyOut.model_validate(policy)


@router.put("/{policy_id}", response_model=ScanPolicyOut)
def update_scan_policy(
    policy_id: str,
    payload: ScanPolicyUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ScanPolicyOut:
    policy = _owned_policy_or_404(db, policy_id, current_user.id)

    # If setting as default, unset other defaults for this project/type
    if payload.is_default is True:
        db.query(ScanPolicy).filter(
            ScanPolicy.project_id == policy.project_id,
            ScanPolicy.assessment_type == policy.assessment_type,
            ScanPolicy.is_default == True,
            ScanPolicy.id != policy_id,
        ).update({ScanPolicy.is_default: False})

    update_data = payload.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        if isinstance(value, str):
            setattr(policy, field, value.strip())
        else:
            setattr(policy, field, value)

    record_audit_log(db, current_user.id, "scan_policy.updated", "scan_policy", policy.id, update_data)
    db.commit()
    db.refresh(policy)
    return ScanPolicyOut.model_validate(policy)


@router.delete("/{policy_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_scan_policy(
    policy_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> None:
    policy = _owned_policy_or_404(db, policy_id, current_user.id)
    record_audit_log(db, current_user.id, "scan_policy.deleted", "scan_policy", policy.id, {"name": policy.name})
    db.delete(policy)
    db.commit()


@router.post("/{policy_id}/set-default", response_model=ScanPolicyOut)
def set_default_scan_policy(
    policy_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ScanPolicyOut:
    policy = _owned_policy_or_404(db, policy_id, current_user.id)

    # Unset other defaults for this project/type
    db.query(ScanPolicy).filter(
        ScanPolicy.project_id == policy.project_id,
        ScanPolicy.assessment_type == policy.assessment_type,
        ScanPolicy.is_default == True,
    ).update({ScanPolicy.is_default: False})

    policy.is_default = True
    record_audit_log(db, current_user.id, "scan_policy.set_default", "scan_policy", policy.id, {})
    db.commit()
    db.refresh(policy)
    return ScanPolicyOut.model_validate(policy)


@router.get("/{policy_id}/validate", response_model=dict)
def validate_scan_policy(
    policy_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict:
    """Validate a scan policy configuration."""
    policy = _owned_policy_or_404(db, policy_id, current_user.id)

    errors = []
    warnings = []

    # Validate cron expression if used in scheduled assessments
    # (This would be checked when creating scheduled assessments)

    # Check engine config
    if policy.assessment_type == "api" and not policy.engine_config.get("openapi_spec"):
        warnings.append("API assessment type typically requires an OpenAPI spec in engine_config")

    # Check rate limits
    if policy.rate_limit_per_second > 25:
        warnings.append("Rate limit above 25 req/s may cause target instability")

    if policy.max_requests > 200:
        warnings.append("Max requests above 200 may take a long time to complete")

    # Check timeout
    if policy.timeout_seconds > 30:
        warnings.append("Timeout above 30 seconds may cause slow assessments")

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
    }