"""Project management endpoints (/api/projects)."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Asset, Finding, OrganizationMember, Project, User
from app.rbac import Permission, require_permission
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
        organization_id=project.organization_id,
        owner_id=project.owner_id,
        name=project.name,
        description=project.description,
        environment=project.environment,
        created_at=project.created_at,
        asset_count=asset_count,
        open_findings=open_findings,
    )


def _check_project_access(db: Session, user: User, project: Project, permission: Permission) -> None:
    """Enforce org RBAC when project belongs to an organization, else owner check."""
    if project.organization_id:
        require_permission(db, user, project.organization_id, permission)
    elif project.owner_id != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")


@router.get("", response_model=List[ProjectOut])
def list_projects(
    organization_id: Optional[str] = Query(None, description="Filter by organization"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[ProjectOut]:
    """List projects the current user owns or has organization access to."""
    memberships = db.query(OrganizationMember).filter(OrganizationMember.user_id == current_user.id).all()
    org_ids = [m.organization_id for m in memberships]

    if organization_id:
        if organization_id not in org_ids:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not a member of this organization.")
        query = db.query(Project).filter(Project.organization_id == organization_id)
    elif org_ids:
        query = db.query(Project).filter(
            or_(Project.organization_id.in_(org_ids), Project.owner_id == current_user.id)
        )
    else:
        query = db.query(Project).filter(Project.owner_id == current_user.id)

    projects = query.order_by(Project.created_at.desc()).all()
    return [_to_project_out(db, p) for p in projects]


@router.post("", response_model=ProjectOut, status_code=status.HTTP_201_CREATED)
def create_project(
    payload: ProjectCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ProjectOut:
    """Create a new personal or organization-scoped project."""
    if payload.organization_id:
        require_permission(db, current_user, payload.organization_id, Permission.PROJECT_CREATE)

    project = Project(
        organization_id=payload.organization_id,
        owner_id=current_user.id,
        name=payload.name.strip(),
        description=payload.description.strip(),
        environment=payload.environment.strip(),
    )
    db.add(project)
    db.flush()
    record_audit_log(
        db,
        current_user.id,
        "project.created",
        "project",
        project.id,
        {"name": project.name, "organization_id": payload.organization_id},
    )
    db.commit()
    db.refresh(project)
    return _to_project_out(db, project)


@router.get("/{project_id}", response_model=ProjectOut)
def get_project(
    project_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ProjectOut:
    """Get project details."""
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")

    _check_project_access(db, current_user, project, Permission.PROJECT_VIEW)
    return _to_project_out(db, project)


@router.patch("/{project_id}", response_model=ProjectOut)
def update_project(
    project_id: str,
    payload: ProjectCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ProjectOut:
    """Update a project."""
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")

    _check_project_access(db, current_user, project, Permission.PROJECT_UPDATE)

    if payload.name:
        project.name = payload.name.strip()
    if payload.description is not None:
        project.description = payload.description.strip()
    if payload.environment:
        project.environment = payload.environment.strip()

    record_audit_log(db, current_user.id, "project.updated", "project", project.id, {"name": project.name})
    db.commit()
    db.refresh(project)
    return _to_project_out(db, project)


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_project(
    project_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> None:
    """Delete a project."""
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")

    _check_project_access(db, current_user, project, Permission.PROJECT_DELETE)

    record_audit_log(db, current_user.id, "project.deleted", "project", project.id, {"name": project.name})
    db.delete(project)
    db.commit()
