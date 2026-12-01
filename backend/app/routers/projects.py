"""Project management endpoints (/api/projects)."""

from __future__ import annotations

from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Asset, Finding, Project, User
from app.schemas import ProjectCreate, ProjectOut
from app.security import get_current_user, record_audit_log

router = APIRouter(prefix="/projects", tags=["projects"])


def _to_project_out(db: Session, project: Project) -> ProjectOut:
    asset_count = db.query(Asset).filter(Asset.project_id == project.id).count()
    open_findings = (
        db.query(Finding)
        .join(Asset, Finding.asset_id == Asset.id)
        .filter(Asset.project_id == project.id, Finding.remediation_status == "Open")
        .count()
    )
    return ProjectOut(
        id=project.id,
        name=project.name,
        description=project.description,
        environment=project.environment,
        created_at=project.created_at,
        asset_count=asset_count,
        open_findings=open_findings,
    )


@router.get("", response_model=List[ProjectOut])
def list_projects(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[ProjectOut]:
    projects = (
        db.query(Project)
        .filter(Project.owner_id == current_user.id)
        .order_by(Project.created_at.desc())
        .all()
    )
    return [_to_project_out(db, p) for p in projects]


@router.post("", response_model=ProjectOut, status_code=status.HTTP_201_CREATED)
def create_project(
    payload: ProjectCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ProjectOut:
    project = Project(
        owner_id=current_user.id,
        name=payload.name.strip(),
        description=payload.description.strip(),
        environment=payload.environment.strip(),
    )
    db.add(project)
    db.flush()
    record_audit_log(db, current_user.id, "project.created", "project", project.id, {"name": project.name})
    db.commit()
    db.refresh(project)
    return _to_project_out(db, project)


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_project(
    project_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> None:
    project = db.query(Project).filter(Project.id == project_id, Project.owner_id == current_user.id).first()
    if project is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")
    record_audit_log(db, current_user.id, "project.deleted", "project", project.id, {"name": project.name})
    db.delete(project)
    db.commit()
