"""Report generation and export endpoints (/api/reports)."""

from __future__ import annotations

import base64
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy.orm import Session, joinedload

from app.database import get_db
from app.engines.reporter import render_report
from app.models import Assessment, Asset, Finding, Project, Report, User
from app.schemas import ReportOut, ReportRequest
from app.security import get_current_user, record_audit_log

router = APIRouter(prefix="/reports", tags=["reports"])


@router.get("", response_model=List[ReportOut])
def list_reports(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[ReportOut]:
    rows = (
        db.query(Report)
        .join(Assessment, Report.assessment_id == Assessment.id)
        .join(Project, Assessment.project_id == Project.id)
        .filter(Project.owner_id == current_user.id)
        .order_by(Report.created_at.desc())
        .all()
    )
    return [ReportOut.model_validate(r) for r in rows]


@router.post("", response_model=ReportOut, status_code=status.HTTP_201_CREATED)
def generate_report(
    payload: ReportRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ReportOut:
    assessment = (
        db.query(Assessment)
        .join(Project, Assessment.project_id == Project.id)
        .filter(Assessment.id == payload.assessment_id, Project.owner_id == current_user.id)
        .first()
    )
    if assessment is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found.")

    asset = db.get(Asset, assessment.asset_id)
    assert asset is not None
    findings = (
        db.query(Finding)
        .options(joinedload(Finding.evidence_items))
        .filter(Finding.assessment_id == assessment.id)
        .all()
    )

    content = render_report(assessment, asset, findings, payload.format)
    report = Report(assessment_id=assessment.id, format=payload.format, content=content)
    db.add(report)
    db.flush()
    record_audit_log(
        db,
        current_user.id,
        "report.generated",
        "report",
        report.id,
        {"assessment_id": assessment.id, "format": payload.format},
    )
    db.commit()
    db.refresh(report)
    return ReportOut.model_validate(report)


@router.get("/{report_id}/download")
def download_report(
    report_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    report = (
        db.query(Report)
        .join(Assessment, Report.assessment_id == Assessment.id)
        .join(Project, Assessment.project_id == Project.id)
        .filter(Report.id == report_id, Project.owner_id == current_user.id)
        .first()
    )
    if report is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")

    media_types = {
        "html": "text/html; charset=utf-8",
        "json": "application/json; charset=utf-8",
        "csv": "text/csv; charset=utf-8",
        "pdf": "application/pdf",
    }

    content = report.content
    # PDF content is stored as base64, decode it for download
    if report.format == "pdf":
        try:
            content = base64.b64decode(report.content)
        except Exception:
            pass  # If not valid base64, return as-is

    return Response(
        content=content,
        media_type=media_types.get(report.format, "text/plain"),
        headers={"Content-Disposition": f'attachment; filename="crack-report-{report.id}.{report.format}"'},
    )
