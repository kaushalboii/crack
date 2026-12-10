"""Team management endpoints (/api/teams)."""

from __future__ import annotations

from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Organization, OrganizationMember, Team, TeamMember, User
from app.rbac import Permission, require_permission
from app.schemas import (
    TeamCreate,
    TeamMemberAdd,
    TeamMemberOut,
    TeamMemberUpdate,
    TeamOut,
    TeamUpdate,
)
from app.security import get_current_user, record_audit_log

router = APIRouter(prefix="/teams", tags=["teams"])


def _to_team_out(db: Session, team: Team) -> TeamOut:
    member_count = db.query(TeamMember).filter(TeamMember.team_id == team.id).count()
    return TeamOut(
        id=team.id,
        organization_id=team.organization_id,
        name=team.name,
        description=team.description,
        role=team.role,
        permissions=team.permissions,
        created_at=team.created_at,
        updated_at=team.updated_at,
        member_count=member_count,
    )


def _to_team_member_out(db: Session, tm: TeamMember) -> TeamMemberOut:
    user = db.get(User, tm.user_id)
    return TeamMemberOut(
        id=tm.id,
        team_id=tm.team_id,
        user_id=tm.user_id,
        user_email=user.email if user else "",
        user_full_name=user.full_name if user else "",
        role=tm.role,
        added_by=tm.added_by,
        added_at=tm.added_at,
    )


def _check_org_access(db: Session, user: User, organization_id: str, permission: Permission) -> Organization:
    """Verify organization exists and user has permission."""
    org = db.get(Organization, organization_id)
    if not org:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found.")
    require_permission(db, user, organization_id, permission)
    return org


@router.get("/organization/{organization_id}", response_model=List[TeamOut])
def list_teams(
    organization_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[TeamOut]:
    """List all teams in an organization."""
    _check_org_access(db, current_user, organization_id, Permission.TEAM_VIEW)

    teams = db.query(Team).filter(Team.organization_id == organization_id).all()
    return [_to_team_out(db, t) for t in teams]


@router.post("/organization/{organization_id}", response_model=TeamOut, status_code=status.HTTP_201_CREATED)
def create_team(
    organization_id: str,
    payload: TeamCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> TeamOut:
    """Create a new team in an organization."""
    _check_org_access(db, current_user, organization_id, Permission.TEAM_CREATE)

    org = db.get(Organization, organization_id)
    if not org:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found.")

    # Check name uniqueness within org
    if db.query(Team).filter(Team.organization_id == organization_id, Team.name == payload.name.strip()).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Team name already exists in this organization.")

    team = Team(
        organization_id=organization_id,
        name=payload.name.strip(),
        description=payload.description.strip(),
        role=payload.role,
        permissions=payload.permissions,
    )
    db.add(team)
    db.flush()

    record_audit_log(db, current_user.id, "team.created", "team", team.id,
                     {"name": team.name, "organization_id": organization_id})
    db.commit()
    db.refresh(team)

    return _to_team_out(db, team)


@router.get("/{team_id}", response_model=TeamOut)
def get_team(
    team_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> TeamOut:
    """Get team details."""
    team = db.get(Team, team_id)
    if not team:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Team not found.")

    _check_org_access(db, current_user, team.organization_id, Permission.TEAM_VIEW)
    return _to_team_out(db, team)


@router.patch("/{team_id}", response_model=TeamOut)
def update_team(
    team_id: str,
    payload: TeamUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> TeamOut:
    """Update a team."""
    team = db.get(Team, team_id)
    if not team:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Team not found.")

    _check_org_access(db, current_user, team.organization_id, Permission.TEAM_UPDATE)

    update_data = payload.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        if field == "name" and value:
            # Check uniqueness
            if db.query(Team).filter(
                Team.organization_id == team.organization_id,
                Team.name == value.strip(),
                Team.id != team_id,
            ).first():
                raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Team name already exists.")
            value = value.strip()
        setattr(team, field, value)

    record_audit_log(db, current_user.id, "team.updated", "team", team.id, update_data)
    db.commit()
    db.refresh(team)

    return _to_team_out(db, team)


@router.delete("/{team_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_team(
    team_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> None:
    """Delete a team."""
    team = db.get(Team, team_id)
    if not team:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Team not found.")

    _check_org_access(db, current_user, team.organization_id, Permission.TEAM_DELETE)

    record_audit_log(db, current_user.id, "team.deleted", "team", team.id, {"name": team.name})
    db.delete(team)
    db.commit()


# --- Team Members ---

@router.get("/{team_id}/members", response_model=List[TeamMemberOut])
def list_team_members(
    team_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[TeamMemberOut]:
    """List all members of a team."""
    team = db.get(Team, team_id)
    if not team:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Team not found.")

    _check_org_access(db, current_user, team.organization_id, Permission.TEAM_VIEW)

    members = db.query(TeamMember).filter(TeamMember.team_id == team_id).all()
    return [_to_team_member_out(db, m) for m in members]


@router.post("/{team_id}/members", response_model=TeamMemberOut, status_code=status.HTTP_201_CREATED)
def add_team_member(
    team_id: str,
    payload: TeamMemberAdd,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> TeamMemberOut:
    """Add a user to a team."""
    team = db.get(Team, team_id)
    if not team:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Team not found.")

    _check_org_access(db, current_user, team.organization_id, Permission.TEAM_MANAGE_MEMBERS)

    # Verify user is a member of the organization
    org_member = db.query(OrganizationMember).filter(
        OrganizationMember.organization_id == team.organization_id,
        OrganizationMember.user_id == payload.user_id,
    ).first()
    if not org_member:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail="User must be a member of the organization before being added to a team.")

    # Check if already a member
    existing = db.query(TeamMember).filter(
        TeamMember.team_id == team_id,
        TeamMember.user_id == payload.user_id,
    ).first()
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="User is already a member of this team.")

    member = TeamMember(
        team_id=team_id,
        user_id=payload.user_id,
        role=payload.role,
        added_by=current_user.id,
    )
    db.add(member)
    db.flush()

    record_audit_log(db, current_user.id, "team.member_added", "team_member", member.id,
                     {"user_id": payload.user_id, "team_id": team_id, "role": payload.role})
    db.commit()
    db.refresh(member)

    return _to_team_member_out(db, member)


@router.patch("/{team_id}/members/{member_id}", response_model=TeamMemberOut)
def update_team_member(
    team_id: str,
    member_id: str,
    payload: TeamMemberUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> TeamMemberOut:
    """Update a team member's role."""
    team = db.get(Team, team_id)
    if not team:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Team not found.")

    _check_org_access(db, current_user, team.organization_id, Permission.TEAM_MANAGE_MEMBERS)

    member = db.query(TeamMember).filter(
        TeamMember.id == member_id,
        TeamMember.team_id == team_id,
    ).first()
    if not member:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Team member not found.")

    update_data = payload.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        setattr(member, field, value)

    record_audit_log(db, current_user.id, "team.member_updated", "team_member", member.id, update_data)
    db.commit()
    db.refresh(member)

    return _to_team_member_out(db, member)


@router.delete("/{team_id}/members/{member_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_team_member(
    team_id: str,
    member_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> None:
    """Remove a user from a team."""
    team = db.get(Team, team_id)
    if not team:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Team not found.")

    _check_org_access(db, current_user, team.organization_id, Permission.TEAM_MANAGE_MEMBERS)

    member = db.query(TeamMember).filter(
        TeamMember.id == member_id,
        TeamMember.team_id == team_id,
    ).first()
    if not member:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Team member not found.")

    record_audit_log(db, current_user.id, "team.member_removed", "team_member", member.id,
                     {"user_id": member.user_id, "team_id": team_id})
    db.delete(member)
    db.commit()