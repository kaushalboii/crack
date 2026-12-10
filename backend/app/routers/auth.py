"""Authentication endpoints (/api/auth)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import OrganizationMember, User
from app.schemas import LoginRequest, RegisterRequest, TokenResponse, UserOut
from app.security import (
    create_access_token,
    get_current_user,
    hash_password,
    record_audit_log,
    verify_password,
)

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, db: Session = Depends(get_db)) -> TokenResponse:
    email_norm = payload.email.strip().lower()
    if db.query(User).filter(User.email == email_norm).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email is already registered.")

    user = User(
        email=email_norm,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role="owner",
    )
    db.add(user)
    db.flush()
    record_audit_log(db, user.id, "auth.register", "user", user.id, {"email": email_norm})
    db.commit()
    db.refresh(user)

    # Get user's primary organization (if any)
    org_member = db.query(OrganizationMember).filter(OrganizationMember.user_id == user.id).first()
    org_id = org_member.organization_id if org_member else None

    token = create_access_token(user.id, user.email, user.role, org_id)
    return TokenResponse(access_token=token, user=UserOut.model_validate(user))


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    email_norm = payload.email.strip().lower()
    user = db.query(User).filter(User.email == email_norm).first()
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password.")

    # Update last login
    from datetime import datetime, timezone
    user.last_login_at = datetime.now(timezone.utc)

    record_audit_log(db, user.id, "auth.login", "user", user.id, {"email": email_norm})
    db.commit()

    # Get user's primary organization (if any)
    org_member = db.query(OrganizationMember).filter(OrganizationMember.user_id == user.id).first()
    org_id = org_member.organization_id if org_member else None

    token = create_access_token(user.id, user.email, user.role, org_id)
    return TokenResponse(access_token=token, user=UserOut.model_validate(user))


@router.get("/me", response_model=UserOut)
def me(current_user: User = Depends(get_current_user)) -> UserOut:
    return UserOut.model_validate(current_user)


@router.get("/me/organizations")
def get_my_organizations(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Get all organizations the current user belongs to."""
    memberships = db.query(OrganizationMember).filter(OrganizationMember.user_id == current_user.id).all()
    return [
        {
            "organization_id": m.organization_id,
            "role": m.role,
            "permissions": m.permissions,
            "joined_at": m.joined_at,
        }
        for m in memberships
    ]