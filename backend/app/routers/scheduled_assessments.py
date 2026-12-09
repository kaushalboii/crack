"""Scheduled assessment management endpoints (/api/scheduled-assessments)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Asset, Assessment, Finding, Project, ScheduledAssessment, ScheduledAssessmentRun, ScanPolicy, User
from app.runner import execute_assessment
from app.schemas import ScheduledAssessmentCreate, ScheduledAssessmentOut, ScheduledAssessmentRunOut, ScheduledAssessmentUpdate
from app.security import get_current_user, record_audit_log

router = APIRouter(prefix="/scheduled-assessments", tags=["scheduled-assessments"])

# Import croniter for cron expression validation and next run calculation
try:
    from croniter import croniter
    CRONITER_AVAILABLE = True
except ImportError:
    CRONITER_AVAILABLE = False


def _owned_scheduled_or_404(db: Session, scheduled_id: str, user_id: str) -> ScheduledAssessment:
    scheduled = (
        db.query(ScheduledAssessment)
        .join(Project, ScheduledAssessment.project_id == Project.id)
        .filter(ScheduledAssessment.id == scheduled_id, Project.owner_id == user_id)
        .first()
    )
    if scheduled is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scheduled assessment not found.")
    return scheduled


def _owned_asset_or_404(db: Session, asset_id: str, user_id: str) -> Asset:
    asset = (
        db.query(Asset)
        .join(Project, Asset.project_id == Project.id)
        .filter(Asset.id == asset_id, Project.owner_id == user_id)
        .first()
    )
    if asset is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found.")
    return asset


def _validate_cron_expression(cron_expr: str) -> bool:
    """Validate a cron expression."""
    if not CRONITER_AVAILABLE:
        return True  # Skip validation if croniter not available
    try:
        croniter(cron_expr)
        return True
    except Exception:
        return False


def _calculate_next_run(cron_expr: str, timezone_str: str = "UTC", from_time: Optional[datetime] = None) -> Optional[datetime]:
    """Calculate the next run time for a cron expression."""
    if not CRONITER_AVAILABLE:
        return None
    try:
        base = from_time or datetime.now(timezone.utc)
        cron = croniter(cron_expr, base)
        return cron.get_next(datetime)
    except Exception:
        return None


@router.get("", response_model=List[ScheduledAssessmentOut])
def list_scheduled_assessments(
    project_id: Optional[str] = Query(default=None),
    asset_id: Optional[str] = Query(default=None),
    enabled: Optional[bool] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[ScheduledAssessmentOut]:
    query = (
        db.query(ScheduledAssessment)
        .join(Project, ScheduledAssessment.project_id == Project.id)
        .filter(Project.owner_id == current_user.id)
    )
    if project_id:
        query = query.filter(ScheduledAssessment.project_id == project_id)
    if asset_id:
        query = query.filter(ScheduledAssessment.asset_id == asset_id)
    if enabled is not None:
        query = query.filter(ScheduledAssessment.enabled == enabled)
    scheduled = query.order_by(ScheduledAssessment.created_at.desc()).all()
    return [ScheduledAssessmentOut.model_validate(s) for s in scheduled]


@router.post("", response_model=ScheduledAssessmentOut, status_code=status.HTTP_201_CREATED)
def create_scheduled_assessment(
    payload: ScheduledAssessmentCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ScheduledAssessmentOut:
    _owned_project_or_404(db, payload.project_id, current_user.id)

    # Validate asset if provided
    if payload.asset_id:
        asset = _owned_asset_or_404(db, payload.asset_id, current_user.id)
        if asset.project_id != payload.project_id:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Asset does not belong to the specified project.")

    # Validate scan policy if provided
    if payload.scan_policy_id:
        policy = (
            db.query(ScanPolicy)
            .join(Project, ScanPolicy.project_id == Project.id)
            .filter(ScanPolicy.id == payload.scan_policy_id, Project.owner_id == current_user.id)
            .first()
        )
        if policy is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan policy not found.")
        if policy.project_id != payload.project_id:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Scan policy does not belong to the specified project.")

    # Validate cron expression
    if not _validate_cron_expression(payload.cron_expression):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid cron expression.")

    # Calculate next run time
    next_run = _calculate_next_run(payload.cron_expression, payload.timezone)

    scheduled = ScheduledAssessment(
        project_id=payload.project_id,
        asset_id=payload.asset_id,
        scan_policy_id=payload.scan_policy_id,
        created_by_id=current_user.id,
        name=payload.name.strip(),
        description=payload.description.strip(),
        cron_expression=payload.cron_expression.strip(),
        timezone=payload.timezone.strip(),
        assessment_type=payload.assessment_type,
        engine_config=payload.engine_config,
        scope_overrides=payload.scope_overrides,
        openapi_spec=payload.openapi_spec,
        enabled=payload.enabled,
        max_concurrent_runs=payload.max_concurrent_runs,
        timeout_minutes=payload.timeout_minutes,
        retry_on_failure=payload.retry_on_failure,
        max_retries=payload.max_retries,
        retry_delay_minutes=payload.retry_delay_minutes,
        notify_on_success=payload.notify_on_success,
        notify_on_failure=payload.notify_on_failure,
        notification_channels=payload.notification_channels,
        next_run_at=next_run,
    )
    db.add(scheduled)
    db.flush()
    record_audit_log(
        db,
        current_user.id,
        "scheduled_assessment.created",
        "scheduled_assessment",
        scheduled.id,
        {"name": scheduled.name, "cron": scheduled.cron_expression, "project_id": scheduled.project_id},
    )
    db.commit()
    db.refresh(scheduled)
    return ScheduledAssessmentOut.model_validate(scheduled)


def _owned_project_or_404(db: Session, project_id: str, user_id: str) -> Project:
    project = db.query(Project).filter(Project.id == project_id, Project.owner_id == user_id).first()
    if project is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")
    return project


@router.get("/{scheduled_id}", response_model=ScheduledAssessmentOut)
def get_scheduled_assessment(
    scheduled_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ScheduledAssessmentOut:
    scheduled = _owned_scheduled_or_404(db, scheduled_id, current_user.id)
    return ScheduledAssessmentOut.model_validate(scheduled)


@router.put("/{scheduled_id}", response_model=ScheduledAssessmentOut)
def update_scheduled_assessment(
    scheduled_id: str,
    payload: ScheduledAssessmentUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ScheduledAssessmentOut:
    scheduled = _owned_scheduled_or_404(db, scheduled_id, current_user.id)

    update_data = payload.model_dump(exclude_unset=True)

    # Validate asset if provided
    if "asset_id" in update_data and update_data["asset_id"]:
        asset = _owned_asset_or_404(db, update_data["asset_id"], current_user.id)
        if asset.project_id != scheduled.project_id:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Asset does not belong to the project.")

    # Validate scan policy if provided
    if "scan_policy_id" in update_data and update_data["scan_policy_id"]:
        policy = (
            db.query(ScanPolicy)
            .join(Project, ScanPolicy.project_id == Project.id)
            .filter(ScanPolicy.id == update_data["scan_policy_id"], Project.owner_id == current_user.id)
            .first()
        )
        if policy is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan policy not found.")
        if policy.project_id != scheduled.project_id:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Scan policy does not belong to the project.")

    # Validate cron expression if being updated
    if "cron_expression" in update_data:
        if not _validate_cron_expression(update_data["cron_expression"]):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid cron expression.")
        # Recalculate next run
        tz = update_data.get("timezone", scheduled.timezone)
        next_run = _calculate_next_run(update_data["cron_expression"], tz)
        update_data["next_run_at"] = next_run

    for field, value in update_data.items():
        if isinstance(value, str):
            setattr(scheduled, field, value.strip())
        else:
            setattr(scheduled, field, value)

    record_audit_log(db, current_user.id, "scheduled_assessment.updated", "scheduled_assessment", scheduled.id, update_data)
    db.commit()
    db.refresh(scheduled)
    return ScheduledAssessmentOut.model_validate(scheduled)


@router.delete("/{scheduled_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_scheduled_assessment(
    scheduled_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> None:
    scheduled = _owned_scheduled_or_404(db, scheduled_id, current_user.id)
    record_audit_log(db, current_user.id, "scheduled_assessment.deleted", "scheduled_assessment", scheduled.id, {"name": scheduled.name})
    db.delete(scheduled)
    db.commit()


@router.post("/{scheduled_id}/enable", response_model=ScheduledAssessmentOut)
def enable_scheduled_assessment(
    scheduled_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ScheduledAssessmentOut:
    scheduled = _owned_scheduled_or_404(db, scheduled_id, current_user.id)
    scheduled.enabled = True
    # Recalculate next run
    scheduled.next_run_at = _calculate_next_run(scheduled.cron_expression, scheduled.timezone)
    record_audit_log(db, current_user.id, "scheduled_assessment.enabled", "scheduled_assessment", scheduled.id, {})
    db.commit()
    db.refresh(scheduled)
    return ScheduledAssessmentOut.model_validate(scheduled)


@router.post("/{scheduled_id}/disable", response_model=ScheduledAssessmentOut)
def disable_scheduled_assessment(
    scheduled_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ScheduledAssessmentOut:
    scheduled = _owned_scheduled_or_404(db, scheduled_id, current_user.id)
    scheduled.enabled = False
    scheduled.next_run_at = None
    record_audit_log(db, current_user.id, "scheduled_assessment.disabled", "scheduled_assessment", scheduled.id, {})
    db.commit()
    db.refresh(scheduled)
    return ScheduledAssessmentOut.model_validate(scheduled)


@router.post("/{scheduled_id}/run", response_model=ScheduledAssessmentRunOut)
def trigger_scheduled_assessment(
    scheduled_id: str,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ScheduledAssessmentRunOut:
    """Manually trigger a scheduled assessment run."""
    scheduled = _owned_scheduled_or_404(db, scheduled_id, current_user.id)

    # Check for concurrent runs
    running_count = (
        db.query(ScheduledAssessmentRun)
        .filter(
            ScheduledAssessmentRun.scheduled_assessment_id == scheduled.id,
            ScheduledAssessmentRun.status.in_(["pending", "running"]),
        )
        .count()
    )
    if running_count >= scheduled.max_concurrent_runs:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Maximum concurrent runs ({scheduled.max_concurrent_runs}) reached.",
        )

    # Create run record
    run = ScheduledAssessmentRun(
        scheduled_assessment_id=scheduled.id,
        status="pending",
        trigger_type="manual",
    )
    db.add(run)
    db.flush()

    record_audit_log(
        db,
        current_user.id,
        "scheduled_assessment.manual_trigger",
        "scheduled_assessment",
        scheduled.id,
        {"run_id": run.id},
    )
    db.commit()
    db.refresh(run)

    # Execute in background
    background_tasks.add_task(_execute_scheduled_run, run.id, scheduled.id)

    return ScheduledAssessmentRunOut.model_validate(run)


def _execute_scheduled_run(run_id: str, scheduled_id: str) -> None:
    """Background task to execute a scheduled assessment run."""
    from app.database import SessionLocal

    db = SessionLocal()
    try:
        run = db.query(ScheduledAssessmentRun).filter(ScheduledAssessmentRun.id == run_id).first()
        scheduled = db.query(ScheduledAssessment).filter(ScheduledAssessment.id == scheduled_id).first()

        if not run or not scheduled:
            return

        # Check if asset is authorized
        if scheduled.asset_id:
            asset = db.query(Asset).filter(Asset.id == scheduled.asset_id).first()
            if not asset or not asset.authorization_confirmed:
                run.status = "failed"
                run.error_message = "Asset not authorized or not found"
                run.completed_at = datetime.now(timezone.utc)
                db.commit()
                return

        # Update run status
        run.status = "running"
        run.started_at = datetime.now(timezone.utc)
        db.commit()

        # Build assessment configuration
        # Start with scan policy if available
        engine_config = dict(scheduled.engine_config)
        scope_overrides = dict(scheduled.scope_overrides)
        openapi_spec = scheduled.openapi_spec

        if scheduled.scan_policy_id:
            policy = db.query(ScanPolicy).filter(ScanPolicy.id == scheduled.scan_policy_id).first()
            if policy:
                # Merge policy config (scheduled overrides take precedence)
                engine_config = {**policy.engine_config, **engine_config}
                scope_overrides = {**policy.scope_overrides, **scope_overrides}
                if not openapi_spec:
                    openapi_spec = policy.engine_config.get("openapi_spec")

        # Create assessment record
        assessment = Assessment(
            project_id=scheduled.project_id,
            asset_id=scheduled.asset_id,
            created_by_id=scheduled.created_by_id,
            assessment_type=scheduled.assessment_type,
            status="pending",
        )
        db.add(assessment)
        db.flush()

        # Link run to assessment
        run.assessment_id = assessment.id
        db.commit()

        # Execute assessment
        try:
            execute_assessment(
                assessment_id=assessment.id,
                openapi_spec=openapi_spec,
                session_factory=lambda: SessionLocal(),
            )

            # Refresh assessment
            db.refresh(assessment)

            # Update run
            run.status = "completed" if assessment.status == "completed" else "failed"
            run.completed_at = datetime.now(timezone.utc)
            if run.started_at:
                run.duration_seconds = (run.completed_at - run.started_at).total_seconds()

            if assessment.status != "completed":
                run.error_message = assessment.error_message or "Assessment failed"

            # Build findings summary
            findings = db.query(Finding).filter(Finding.assessment_id == assessment.id).all()
            severity_counts = {}
            for f in findings:
                severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
            run.findings_summary = {
                "total": len(findings),
                "by_severity": severity_counts,
            }

            # Update scheduled assessment tracking
            scheduled.last_run_at = run.completed_at
            scheduled.last_run_status = run.status
            scheduled.last_run_assessment_id = assessment.id
            scheduled.run_count += 1
            if run.status == "failed":
                scheduled.failure_count += 1

            # Calculate next run
            scheduled.next_run_at = _calculate_next_run(scheduled.cron_expression, scheduled.timezone)

        except Exception as e:
            run.status = "failed"
            run.error_message = str(e)
            run.completed_at = datetime.now(timezone.utc)
            if run.started_at:
                run.duration_seconds = (run.completed_at - run.started_at).total_seconds()

            scheduled.last_run_at = run.completed_at
            scheduled.last_run_status = "failed"
            scheduled.failure_count += 1
            scheduled.next_run_at = _calculate_next_run(scheduled.cron_expression, scheduled.timezone)

        db.commit()

    finally:
        db.close()


@router.get("/{scheduled_id}/runs", response_model=List[ScheduledAssessmentRunOut])
def list_scheduled_runs(
    scheduled_id: str,
    status: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[ScheduledAssessmentRunOut]:
    _owned_scheduled_or_404(db, scheduled_id, current_user.id)

    query = db.query(ScheduledAssessmentRun).filter(ScheduledAssessmentRun.scheduled_assessment_id == scheduled_id)
    if status:
        query = query.filter(ScheduledAssessmentRun.status == status)
    runs = query.order_by(ScheduledAssessmentRun.created_at.desc()).limit(limit).all()
    return [ScheduledAssessmentRunOut.model_validate(r) for r in runs]


@router.get("/{scheduled_id}/runs/{run_id}", response_model=ScheduledAssessmentRunOut)
def get_scheduled_run(
    scheduled_id: str,
    run_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ScheduledAssessmentRunOut:
    _owned_scheduled_or_404(db, scheduled_id, current_user.id)
    run = db.query(ScheduledAssessmentRun).filter(
        ScheduledAssessmentRun.id == run_id,
        ScheduledAssessmentRun.scheduled_assessment_id == scheduled_id,
    ).first()
    if not run:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found.")
    return ScheduledAssessmentRunOut.model_validate(run)


@router.post("/{scheduled_id}/runs/{run_id}/retry", response_model=ScheduledAssessmentRunOut)
def retry_scheduled_run(
    scheduled_id: str,
    run_id: str,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ScheduledAssessmentRunOut:
    """Retry a failed scheduled assessment run."""
    _owned_scheduled_or_404(db, scheduled_id, current_user.id)

    run = db.query(ScheduledAssessmentRun).filter(
        ScheduledAssessmentRun.id == run_id,
        ScheduledAssessmentRun.scheduled_assessment_id == scheduled_id,
    ).first()
    if not run:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found.")

    if run.status not in ("failed", "cancelled"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Can only retry failed or cancelled runs.")

    scheduled = db.query(ScheduledAssessment).filter(ScheduledAssessment.id == scheduled_id).first()
    if not scheduled:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scheduled assessment not found.")

    if run.retry_count >= scheduled.max_retries:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Maximum retries exceeded.")

    # Create new run as retry
    new_run = ScheduledAssessmentRun(
        scheduled_assessment_id=scheduled.id,
        status="pending",
        trigger_type="retry",
        retry_count=run.retry_count + 1,
    )
    db.add(new_run)
    record_audit_log(
        db,
        current_user.id,
        "scheduled_assessment.retry",
        "scheduled_assessment_run",
        new_run.id,
        {"original_run_id": run.id},
    )
    db.commit()
    db.refresh(new_run)

    background_tasks.add_task(_execute_scheduled_run, new_run.id, scheduled.id)

    return ScheduledAssessmentRunOut.model_validate(new_run)


@router.get("/upcoming", response_model=List[ScheduledAssessmentOut])
def list_upcoming_scheduled_assessments(
    hours: int = Query(default=24, ge=1, le=168),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[ScheduledAssessmentOut]:
    """List scheduled assessments with upcoming runs within the specified hours."""
    from datetime import timedelta

    cutoff = datetime.now(timezone.utc) + timedelta(hours=hours)
    scheduled = (
        db.query(ScheduledAssessment)
        .join(Project, ScheduledAssessment.project_id == Project.id)
        .filter(
            Project.owner_id == current_user.id,
            ScheduledAssessment.enabled == True,
            ScheduledAssessment.next_run_at != None,
            ScheduledAssessment.next_run_at <= cutoff,
        )
        .order_by(ScheduledAssessment.next_run_at.asc())
        .all()
    )
    return [ScheduledAssessmentOut.model_validate(s) for s in scheduled]