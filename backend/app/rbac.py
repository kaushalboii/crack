"""RBAC (Role-Based Access Control) for CRACK Security Lab.

Defines permissions, roles, and access control logic for organizations, teams, and resources.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Dict, List, Optional, Set

from sqlalchemy.orm import Session

from app.models import Organization, OrganizationMember, Project, Team, TeamMember, User


class Permission(str, Enum):
    """Granular permissions for the platform."""

    # Organization permissions
    ORG_VIEW = "org:view"
    ORG_UPDATE = "org:update"
    ORG_DELETE = "org:delete"
    ORG_MANAGE_MEMBERS = "org:manage_members"
    ORG_MANAGE_TEAMS = "org:manage_teams"
    ORG_MANAGE_API_KEYS = "org:manage_api_keys"
    ORG_MANAGE_SSO = "org:manage_sso"
    ORG_VIEW_AUDIT_LOGS = "org:view_audit_logs"
    ORG_MANAGE_SETTINGS = "org:manage_settings"

    # Project permissions
    PROJECT_CREATE = "project:create"
    PROJECT_VIEW = "project:view"
    PROJECT_UPDATE = "project:update"
    PROJECT_DELETE = "project:delete"
    PROJECT_MANAGE_MEMBERS = "project:manage_members"

    # Asset permissions
    ASSET_CREATE = "asset:create"
    ASSET_VIEW = "asset:view"
    ASSET_UPDATE = "asset:update"
    ASSET_DELETE = "asset:delete"
    ASSET_AUTHORIZE = "asset:authorize"

    # Assessment permissions
    ASSESSMENT_CREATE = "assessment:create"
    ASSESSMENT_VIEW = "assessment:view"
    ASSESSMENT_CANCEL = "assessment:cancel"
    ASSESSMENT_RETRY = "assessment:retry"

    # Finding permissions
    FINDING_VIEW = "finding:view"
    FINDING_UPDATE = "finding:update"
    FINDING_MANAGE_REMEDIATION = "finding:manage_remediation"

    # Report permissions
    REPORT_GENERATE = "report:generate"
    REPORT_VIEW = "report:view"
    REPORT_DOWNLOAD = "report:download"

    # Team permissions
    TEAM_CREATE = "team:create"
    TEAM_VIEW = "team:view"
    TEAM_UPDATE = "team:update"
    TEAM_DELETE = "team:delete"
    TEAM_MANAGE_MEMBERS = "team:manage_members"

    # API Key permissions
    API_KEY_CREATE = "api_key:create"
    API_KEY_VIEW = "api_key:view"
    API_KEY_REVOKE = "api_key:revoke"

    # SSO permissions
    SSO_CONFIGURE = "sso:configure"
    SSO_VIEW = "sso:view"


# Default role permission mappings
ROLE_PERMISSIONS: Dict[str, List[Permission]] = {
    "owner": [
        # Organization - full access
        Permission.ORG_VIEW,
        Permission.ORG_UPDATE,
        Permission.ORG_DELETE,
        Permission.ORG_MANAGE_MEMBERS,
        Permission.ORG_MANAGE_TEAMS,
        Permission.ORG_MANAGE_API_KEYS,
        Permission.ORG_MANAGE_SSO,
        Permission.ORG_VIEW_AUDIT_LOGS,
        Permission.ORG_MANAGE_SETTINGS,
        # Projects - full access
        Permission.PROJECT_CREATE,
        Permission.PROJECT_VIEW,
        Permission.PROJECT_UPDATE,
        Permission.PROJECT_DELETE,
        Permission.PROJECT_MANAGE_MEMBERS,
        # Assets - full access
        Permission.ASSET_CREATE,
        Permission.ASSET_VIEW,
        Permission.ASSET_UPDATE,
        Permission.ASSET_DELETE,
        Permission.ASSET_AUTHORIZE,
        # Assessments - full access
        Permission.ASSESSMENT_CREATE,
        Permission.ASSESSMENT_VIEW,
        Permission.ASSESSMENT_CANCEL,
        Permission.ASSESSMENT_RETRY,
        # Findings - full access
        Permission.FINDING_VIEW,
        Permission.FINDING_UPDATE,
        Permission.FINDING_MANAGE_REMEDIATION,
        # Reports - full access
        Permission.REPORT_GENERATE,
        Permission.REPORT_VIEW,
        Permission.REPORT_DOWNLOAD,
        # Teams - full access
        Permission.TEAM_CREATE,
        Permission.TEAM_VIEW,
        Permission.TEAM_UPDATE,
        Permission.TEAM_DELETE,
        Permission.TEAM_MANAGE_MEMBERS,
        # API Keys - full access
        Permission.API_KEY_CREATE,
        Permission.API_KEY_VIEW,
        Permission.API_KEY_REVOKE,
        # SSO - full access
        Permission.SSO_CONFIGURE,
        Permission.SSO_VIEW,
    ],
    "admin": [
        Permission.ORG_VIEW,
        Permission.ORG_UPDATE,
        Permission.ORG_MANAGE_MEMBERS,
        Permission.ORG_MANAGE_TEAMS,
        Permission.ORG_MANAGE_API_KEYS,
        Permission.ORG_VIEW_AUDIT_LOGS,
        Permission.ORG_MANAGE_SETTINGS,
        Permission.PROJECT_CREATE,
        Permission.PROJECT_VIEW,
        Permission.PROJECT_UPDATE,
        Permission.PROJECT_DELETE,
        Permission.PROJECT_MANAGE_MEMBERS,
        Permission.ASSET_CREATE,
        Permission.ASSET_VIEW,
        Permission.ASSET_UPDATE,
        Permission.ASSET_DELETE,
        Permission.ASSET_AUTHORIZE,
        Permission.ASSESSMENT_CREATE,
        Permission.ASSESSMENT_VIEW,
        Permission.ASSESSMENT_CANCEL,
        Permission.ASSESSMENT_RETRY,
        Permission.FINDING_VIEW,
        Permission.FINDING_UPDATE,
        Permission.FINDING_MANAGE_REMEDIATION,
        Permission.REPORT_GENERATE,
        Permission.REPORT_VIEW,
        Permission.REPORT_DOWNLOAD,
        Permission.TEAM_CREATE,
        Permission.TEAM_VIEW,
        Permission.TEAM_UPDATE,
        Permission.TEAM_DELETE,
        Permission.TEAM_MANAGE_MEMBERS,
        Permission.API_KEY_CREATE,
        Permission.API_KEY_VIEW,
        Permission.API_KEY_REVOKE,
        Permission.SSO_VIEW,
    ],
    "member": [
        Permission.ORG_VIEW,
        Permission.PROJECT_CREATE,
        Permission.PROJECT_VIEW,
        Permission.PROJECT_UPDATE,
        Permission.ASSET_CREATE,
        Permission.ASSET_VIEW,
        Permission.ASSET_UPDATE,
        Permission.ASSET_AUTHORIZE,
        Permission.ASSESSMENT_CREATE,
        Permission.ASSESSMENT_VIEW,
        Permission.ASSESSMENT_CANCEL,
        Permission.FINDING_VIEW,
        Permission.FINDING_UPDATE,
        Permission.FINDING_MANAGE_REMEDIATION,
        Permission.REPORT_GENERATE,
        Permission.REPORT_VIEW,
        Permission.REPORT_DOWNLOAD,
        Permission.TEAM_VIEW,
        Permission.API_KEY_VIEW,
    ],
    "viewer": [
        Permission.ORG_VIEW,
        Permission.PROJECT_VIEW,
        Permission.ASSET_VIEW,
        Permission.ASSESSMENT_VIEW,
        Permission.FINDING_VIEW,
        Permission.REPORT_VIEW,
        Permission.TEAM_VIEW,
    ],
}


# Team role permissions (subset for team-level access)
TEAM_ROLE_PERMISSIONS: Dict[str, List[Permission]] = {
    "admin": [
        Permission.PROJECT_VIEW,
        Permission.PROJECT_UPDATE,
        Permission.ASSET_VIEW,
        Permission.ASSET_UPDATE,
        Permission.ASSET_AUTHORIZE,
        Permission.ASSESSMENT_CREATE,
        Permission.ASSESSMENT_VIEW,
        Permission.ASSESSMENT_CANCEL,
        Permission.FINDING_VIEW,
        Permission.FINDING_UPDATE,
        Permission.FINDING_MANAGE_REMEDIATION,
        Permission.REPORT_GENERATE,
        Permission.REPORT_VIEW,
        Permission.REPORT_DOWNLOAD,
        Permission.TEAM_MANAGE_MEMBERS,
    ],
    "member": [
        Permission.PROJECT_VIEW,
        Permission.ASSET_VIEW,
        Permission.ASSET_AUTHORIZE,
        Permission.ASSESSMENT_CREATE,
        Permission.ASSESSMENT_VIEW,
        Permission.FINDING_VIEW,
        Permission.REPORT_VIEW,
    ],
}


@dataclass
class UserPermissions:
    """Computed permissions for a user in an organization context."""
    user_id: str
    organization_id: str
    org_role: str
    team_roles: Dict[str, str]  # team_id -> role
    direct_permissions: Set[Permission]
    effective_permissions: Set[Permission]


def get_role_permissions(role: str) -> List[Permission]:
    """Get permissions for an organization role."""
    return ROLE_PERMISSIONS.get(role, [])


def get_team_role_permissions(role: str) -> List[Permission]:
    """Get permissions for a team role."""
    return TEAM_ROLE_PERMISSIONS.get(role, [])


def compute_user_permissions(
    db: Session,
    user: User,
    organization_id: str,
) -> UserPermissions:
    """Compute all effective permissions for a user in an organization."""
    # Get organization membership
    org_member = (
        db.query(OrganizationMember)
        .filter(
            OrganizationMember.organization_id == organization_id,
            OrganizationMember.user_id == user.id,
        )
        .first()
    )

    if not org_member:
        return UserPermissions(
            user_id=user.id,
            organization_id=organization_id,
            org_role="none",
            team_roles={},
            direct_permissions=set(),
            effective_permissions=set(),
        )

    # Get base permissions from org role
    org_permissions = set(get_role_permissions(org_member.role))

    # Add custom permissions from org membership
    org_permissions.update(Permission(p) for p in org_member.permissions if p in Permission.__members__.values())

    # Get team memberships and their permissions
    team_memberships = (
        db.query(TeamMember)
        .join(Team, TeamMember.team_id == Team.id)
        .filter(
            Team.organization_id == organization_id,
            TeamMember.user_id == user.id,
        )
        .all()
    )

    team_roles = {}
    team_permissions = set()
    for tm in team_memberships:
        team_roles[tm.team_id] = tm.role
        team_perms = get_team_role_permissions(tm.role)
        team_permissions.update(team_perms)

    # Combine all permissions
    effective_permissions = org_permissions | team_permissions

    return UserPermissions(
        user_id=user.id,
        organization_id=organization_id,
        org_role=org_member.role,
        team_roles=team_roles,
        direct_permissions=org_permissions,
        effective_permissions=effective_permissions,
    )


def has_permission(
    db: Session,
    user: User,
    organization_id: str,
    permission: Permission,
) -> bool:
    """Check if a user has a specific permission in an organization."""
    user_perms = compute_user_permissions(db, user, organization_id)
    return permission in user_perms.effective_permissions


def require_permission(
    db: Session,
    user: User,
    organization_id: str,
    permission: Permission,
) -> None:
    """Raise HTTPException if user lacks the required permission."""
    from fastapi import HTTPException, status

    if not has_permission(db, user, organization_id, permission):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Insufficient permissions: {permission.value} required",
        )


def get_user_organizations(db: Session, user: User) -> List[Organization]:
    """Get all organizations a user belongs to."""
    memberships = db.query(OrganizationMember).filter(OrganizationMember.user_id == user.id).all()
    org_ids = [m.organization_id for m in memberships]
    if not org_ids:
        return []
    return db.query(Organization).filter(Organization.id.in_(org_ids)).all()


def get_user_organization_role(db: Session, user: User, organization_id: str) -> Optional[str]:
    """Get a user's role in an organization."""
    membership = (
        db.query(OrganizationMember)
        .filter(
            OrganizationMember.organization_id == organization_id,
            OrganizationMember.user_id == user.id,
        )
        .first()
    )
    return membership.role if membership else None


def is_organization_owner(db: Session, user: User, organization_id: str) -> bool:
    """Check if user is an owner of the organization."""
    role = get_user_organization_role(db, user, organization_id)
    return role == "owner"


def is_organization_admin(db: Session, user: User, organization_id: str) -> bool:
    """Check if user is an admin or owner of the organization."""
    role = get_user_organization_role(db, user, organization_id)
    return role in ("owner", "admin")