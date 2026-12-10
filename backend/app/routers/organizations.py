"""Organization management endpoints (/api/organizations)."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Organization, OrganizationMember, Project, User
from app.rbac import (
    Permission,
    compute_user_permissions,
    get_user_organization_role,
    has_permission,
    require_permission,
)
from app.schemas import (
    OrganizationCreate,
    OrganizationMemberInvite,
    OrganizationMemberOut,
    OrganizationMemberUpdate,
    OrganizationOut,
    OrganizationUpdate,
)
from app.security import get_current_user, record_audit_log

router = APIRouter(prefix="/organizations", tags=["organizations"])


def _to_org_out(db: Session, org: Organization) -> OrganizationOut:
    member_count = db.query(OrganizationMember).filter(OrganizationMember.organization_id == org.id).count()
    project_count = db.query(Project).filter(Project.organization_id == org.id).count()
    return OrganizationOut(
        id=org.id,
        name=org.name,
        slug=org.slug,
        description=org.description,
        domain=org.domain,
        settings=org.settings,
        is_active=org.is_active,
        created_at=org.created_at,
        updated_at=org.updated_at,
        member_count=member_count,
        project_count=project_count,
    )


def _to_member_out(db: Session, member: OrganizationMember) -> OrganizationMemberOut:
    user = db.get(User, member.user_id)
    return OrganizationMemberOut(
        id=member.id,
        organization_id=member.organization_id,
        user_id=member.user_id,
        user_email=user.email if user else "",
        user_full_name=user.full_name if user else "",
        role=member.role,
        permissions=member.permissions,
        invited_by=member.invited_by,
        joined_at=member.joined_at,
    )


@router.get("", response_model=List[OrganizationOut])
def list_organizations(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[OrganizationOut]:
    """List organizations the current user is a member of."""
    memberships = db.query(OrganizationMember).filter(OrganizationMember.user_id == current_user.id).all()
    org_ids = [m.organization_id for m in memberships]
    if not org_ids:
        return []
    orgs = db.query(Organization).filter(Organization.id.in_(org_ids), Organization.is_active == True).all()
    return [_to_org_out(db, org) for org in orgs]


@router.post("", response_model=OrganizationOut, status_code=status.HTTP_201_CREATED)
def create_organization(
    payload: OrganizationCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> OrganizationOut:
    """Create a new organization. The creator becomes the owner."""
    # Check slug uniqueness
    if db.query(Organization).filter(Organization.slug == payload.slug).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Organization slug already taken.")

    org = Organization(
        name=payload.name.strip(),
        slug=payload.slug.strip().lower(),
        description=payload.description.strip(),
        domain=payload.domain.strip().lower() if payload.domain else None,
        settings=payload.settings,
    )
    db.add(org)
    db.flush()

    # Add creator as owner
    member = OrganizationMember(
        organization_id=org.id,
        user_id=current_user.id,
        role="owner",
        permissions=[],
        invited_by=current_user.id,
    )
    db.add(member)
    db.flush()

    record_audit_log(db, current_user.id, "organization.created", "organization", org.id, {"name": org.name, "slug": org.slug})
    db.commit()
    db.refresh(org)

    return _to_org_out(db, org)


@router.get("/{organization_id}", response_model=OrganizationOut)
def get_organization(
    organization_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> OrganizationOut:
    """Get organization details."""
    org = db.get(Organization, organization_id)
    if not org:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found.")

    # Check membership
    membership = db.query(OrganizationMember).filter(
        OrganizationMember.organization_id == organization_id,
        OrganizationMember.user_id == current_user.id,
    ).first()
    if not membership:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not a member of this organization.")

    return _to_org_out(db, org)


@router.patch("/{organization_id}", response_model=OrganizationOut)
def update_organization(
    organization_id: str,
    payload: OrganizationUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> OrganizationOut:
    """Update organization settings."""
    require_permission(db, current_user, organization_id, Permission.ORG_UPDATE)

    org = db.get(Organization, organization_id)
    if not org:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found.")

    update_data = payload.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        setattr(org, field, value)

    record_audit_log(db, current_user.id, "organization.updated", "organization", org.id, update_data)
    db.commit()
    db.refresh(org)

    return _to_org_out(db, org)


@router.delete("/{organization_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_organization(
    organization_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> None:
    """Delete an organization (owner only)."""
    require_permission(db, current_user, organization_id, Permission.ORG_DELETE)

    org = db.get(Organization, organization_id)
    if not org:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found.")

    # Only owners can delete
    role = get_user_organization_role(db, current_user, organization_id)
    if role != "owner":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only organization owners can delete.")

    record_audit_log(db, current_user.id, "organization.deleted", "organization", org.id, {"name": org.name})
    db.delete(org)
    db.commit()


# --- Organization Members ---

@router.get("/{organization_id}/members", response_model=List[OrganizationMemberOut])
def list_organization_members(
    organization_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[OrganizationMemberOut]:
    """List all members of an organization."""
    require_permission(db, current_user, organization_id, Permission.ORG_VIEW)

    members = db.query(OrganizationMember).filter(OrganizationMember.organization_id == organization_id).all()
    return [_to_member_out(db, m) for m in members]


@router.post("/{organization_id}/members", response_model=OrganizationMemberOut, status_code=status.HTTP_201_CREATED)
def invite_organization_member(
    organization_id: str,
    payload: OrganizationMemberInvite,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> OrganizationMemberOut:
    """Invite a user to join the organization."""
    require_permission(db, current_user, organization_id, Permission.ORG_MANAGE_MEMBERS)

    org = db.get(Organization, organization_id)
    if not org:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found.")

    # Find user by email
    email_norm = payload.email.strip().lower()
    user = db.query(User).filter(User.email == email_norm).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found. They must register first.")

    # Check if already a member
    existing = db.query(OrganizationMember).filter(
        OrganizationMember.organization_id == organization_id,
        OrganizationMember.user_id == user.id,
    ).first()
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="User is already a member of this organization.")

    member = OrganizationMember(
        organization_id=organization_id,
        user_id=user.id,
        role=payload.role,
        permissions=payload.permissions,
        invited_by=current_user.id,
    )
    db.add(member)
    db.flush()

    record_audit_log(db, current_user.id, "organization.member_invited", "organization_member", member.id,
                     {"user_id": user.id, "role": payload.role})
    db.commit()
    db.refresh(member)

    return _to_member_out(db, member)


@router.patch("/{organization_id}/members/{member_id}", response_model=OrganizationMemberOut)
def update_organization_member(
    organization_id: str,
    member_id: str,
    payload: OrganizationMemberUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> OrganizationMemberOut:
    """Update a member's role or permissions."""
    require_permission(db, current_user, organization_id, Permission.ORG_MANAGE_MEMBERS)

    member = db.query(OrganizationMember).filter(
        OrganizationMember.id == member_id,
        OrganizationMember.organization_id == organization_id,
    ).first()
    if not member:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Member not found.")

    # Prevent self-demotion from owner
    if member.user_id == current_user.id and member.role == "owner":
        if payload.role and payload.role != "owner":
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot demote yourself from owner.")

    update_data = payload.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        setattr(member, field, value)

    record_audit_log(db, current_user.id, "organization.member_updated", "organization_member", member.id, update_data)
    db.commit()
    db.refresh(member)

    return _to_member_out(db, member)


@router.delete("/{organization_id}/members/{member_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_organization_member(
    organization_id: str,
    member_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> None:
    """Remove a member from the organization."""
    require_permission(db, current_user, organization_id, Permission.ORG_MANAGE_MEMBERS)

    member = db.query(OrganizationMember).filter(
        OrganizationMember.id == member_id,
        OrganizationMember.organization_id == organization_id,
    ).first()
    if not member:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Member not found.")

    # Prevent self-removal if owner
    if member.user_id == current_user.id:
        role = get_user_organization_role(db, current_user, organization_id)
        if role == "owner":
            # Check if there are other owners
            other_owners = db.query(OrganizationMember).filter(
                OrganizationMember.organization_id == organization_id,
                OrganizationMember.role == "owner",
                OrganizationMember.user_id != current_user.id,
            ).count()
            if other_owners == 0:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                                    detail="Cannot remove the last owner. Transfer ownership first.")

    record_audit_log(db, current_user.id, "organization.member_removed", "organization_member", member.id,
                     {"user_id": member.user_id})
    db.delete(member)
    db.commit()