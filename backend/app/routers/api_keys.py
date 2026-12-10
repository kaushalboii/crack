"""API Key management endpoints (/api/api-keys)."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import ApiKey, Organization, User
from app.rbac import Permission, require_permission
from app.schemas import ApiKeyCreate, ApiKeyCreateResponse, ApiKeyOut, ApiKeyUpdate
from app.security import get_current_user, record_audit_log

router = APIRouter(prefix="/api-keys", tags=["api-keys"])


def _generate_api_key() -> str:
    """Generate a secure API key."""
    import secrets
    return f"ck_{secrets.token_urlsafe(32)}"


def _hash_api_key(api_key: str) -> str:
    """Hash an API key for storage."""
    import hashlib
    return hashlib.sha256(api_key.encode()).hexdigest()


def _to_api_key_out(api_key: ApiKey) -> ApiKeyOut:
    return ApiKeyOut(
        id=api_key.id,
        organization_id=api_key.organization_id,
        name=api_key.name,
        key_prefix=api_key.key_prefix,
        permissions=api_key.permissions,
        expires_at=api_key.expires_at,
        last_used_at=api_key.last_used_at,
        is_active=api_key.is_active,
        created_by=api_key.created_by,
        created_at=api_key.created_at,
    )


@router.get("/organization/{organization_id}", response_model=List[ApiKeyOut])
def list_api_keys(
    organization_id: str,
    include_inactive: bool = Query(False),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[ApiKeyOut]:
    """List all API keys for an organization."""
    require_permission(db, current_user, organization_id, Permission.API_KEY_VIEW)

    query = db.query(ApiKey).filter(ApiKey.organization_id == organization_id)
    if not include_inactive:
        query = query.filter(ApiKey.is_active == True)
    api_keys = query.order_by(ApiKey.created_at.desc()).all()
    return [_to_api_key_out(k) for k in api_keys]


@router.post("/organization/{organization_id}", response_model=ApiKeyCreateResponse, status_code=status.HTTP_201_CREATED)
def create_api_key(
    organization_id: str,
    payload: ApiKeyCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ApiKeyCreateResponse:
    """Create a new API key. The plain key is only returned once."""
    require_permission(db, current_user, organization_id, Permission.API_KEY_CREATE)

    org = db.get(Organization, organization_id)
    if not org:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found.")

    plain_key = _generate_api_key()
    key_hash = _hash_api_key(plain_key)
    key_prefix = plain_key[:12]  # ck_xxxxxxxx

    api_key = ApiKey(
        organization_id=organization_id,
        name=payload.name.strip(),
        key_hash=key_hash,
        key_prefix=key_prefix,
        permissions=payload.permissions,
        expires_at=payload.expires_at,
        created_by=current_user.id,
    )
    db.add(api_key)
    db.flush()

    record_audit_log(db, current_user.id, "api_key.created", "api_key", api_key.id,
                     {"name": api_key.name, "organization_id": organization_id})
    db.commit()
    db.refresh(api_key)

    return ApiKeyCreateResponse(api_key=_to_api_key_out(api_key), plain_key=plain_key)


@router.get("/organization/{organization_id}/{key_id}", response_model=ApiKeyOut)
def get_api_key(
    organization_id: str,
    key_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ApiKeyOut:
    """Get API key details (without the plain key)."""
    require_permission(db, current_user, organization_id, Permission.API_KEY_VIEW)

    api_key = db.query(ApiKey).filter(
        ApiKey.id == key_id,
        ApiKey.organization_id == organization_id,
    ).first()
    if not api_key:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API key not found.")

    return _to_api_key_out(api_key)


@router.patch("/organization/{organization_id}/{key_id}", response_model=ApiKeyOut)
def update_api_key(
    organization_id: str,
    key_id: str,
    payload: ApiKeyUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ApiKeyOut:
    """Update an API key."""
    require_permission(db, current_user, organization_id, Permission.API_KEY_CREATE)

    api_key = db.query(ApiKey).filter(
        ApiKey.id == key_id,
        ApiKey.organization_id == organization_id,
    ).first()
    if not api_key:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API key not found.")

    update_data = payload.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        if field == "name" and value:
            value = value.strip()
        setattr(api_key, field, value)

    record_audit_log(db, current_user.id, "api_key.updated", "api_key", api_key.id, update_data)
    db.commit()
    db.refresh(api_key)

    return _to_api_key_out(api_key)


@router.delete("/organization/{organization_id}/{key_id}", status_code=status.HTTP_204_NO_CONTENT)
def revoke_api_key(
    organization_id: str,
    key_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> None:
    """Revoke (delete) an API key."""
    require_permission(db, current_user, organization_id, Permission.API_KEY_REVOKE)

    api_key = db.query(ApiKey).filter(
        ApiKey.id == key_id,
        ApiKey.organization_id == organization_id,
    ).first()
    if not api_key:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API key not found.")

    record_audit_log(db, current_user.id, "api_key.revoked", "api_key", api_key.id,
                     {"name": api_key.name})
    db.delete(api_key)
    db.commit()


# --- API Key Authentication Helper ---

def verify_api_key(db: Session, api_key: str) -> Optional[ApiKey]:
    """Verify an API key and return the associated ApiKey object if valid."""
    key_hash = _hash_api_key(api_key)
    api_key_obj = db.query(ApiKey).filter(
        ApiKey.key_hash == key_hash,
        ApiKey.is_active == True,
    ).first()

    if not api_key_obj:
        return None

    # Check expiration
    from datetime import datetime, timezone
    if api_key_obj.expires_at and api_key_obj.expires_at < datetime.now(timezone.utc):
        return None

    return api_key_obj