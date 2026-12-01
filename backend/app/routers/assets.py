"""Authorized asset inventory and scope management endpoints (/api/assets)."""

from __future__ import annotations

from typing import List, Optional
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Asset, AssetScope, Project, User
from app.schemas import AssetAuthorizeRequest, AssetCreate, AssetOut, AssetScopeIn, AssetScopeOut
from app.security import get_current_user, record_audit_log

router = APIRouter(prefix="/assets", tags=["assets"])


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


@router.get("", response_model=List[AssetOut])
def list_assets(
    project_id: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[AssetOut]:
    query = (
        db.query(Asset)
        .join(Project, Asset.project_id == Project.id)
        .filter(Project.owner_id == current_user.id)
    )
    if project_id:
        query = query.filter(Asset.project_id == project_id)
    assets = query.order_by(Asset.created_at.desc()).all()
    return [AssetOut.model_validate(a) for a in assets]


@router.post("", response_model=AssetOut, status_code=status.HTTP_201_CREATED)
def create_asset(
    payload: AssetCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AssetOut:
    project = (
        db.query(Project)
        .filter(Project.id == payload.project_id, Project.owner_id == current_user.id)
        .first()
    )
    if project is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")

    target = payload.target.strip()
    asset = Asset(
        project_id=project.id,
        name=payload.name.strip(),
        asset_type=payload.asset_type,
        target=target,
        environment=payload.environment.strip(),
        authorization_confirmed=payload.authorization_confirmed,
        authorization_note=payload.authorization_note.strip(),
    )
    db.add(asset)
    db.flush()

    scope_in = payload.scope or AssetScopeIn()
    allowed_domains = list(scope_in.allowed_domains)
    if not allowed_domains and payload.asset_type in ("website", "api"):
        parsed = urlparse(target)
        if parsed.hostname:
            allowed_domains = [parsed.hostname.lower()]

    scope = AssetScope(
        asset_id=asset.id,
        allowed_domains=allowed_domains,
        allowed_paths=scope_in.allowed_paths or ["/"],
        excluded_paths=scope_in.excluded_paths or [],
        max_requests=scope_in.max_requests,
        timeout_seconds=scope_in.timeout_seconds,
        rate_limit_per_second=scope_in.rate_limit_per_second,
        allow_redirects_within_scope=scope_in.allow_redirects_within_scope,
    )
    db.add(scope)
    record_audit_log(
        db,
        current_user.id,
        "asset.created",
        "asset",
        asset.id,
        {"name": asset.name, "type": asset.asset_type, "authorized": asset.authorization_confirmed},
    )
    db.commit()
    db.refresh(asset)
    return AssetOut.model_validate(asset)


@router.post("/{asset_id}/authorize", response_model=AssetOut)
def authorize_asset(
    asset_id: str,
    payload: AssetAuthorizeRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AssetOut:
    asset = _owned_asset_or_404(db, asset_id, current_user.id)
    asset.authorization_confirmed = payload.authorization_confirmed
    asset.authorization_note = payload.authorization_note.strip()
    record_audit_log(
        db,
        current_user.id,
        "asset.authorization_updated",
        "asset",
        asset.id,
        {"authorized": asset.authorization_confirmed, "note": asset.authorization_note},
    )
    db.commit()
    db.refresh(asset)
    return AssetOut.model_validate(asset)


@router.put("/{asset_id}/scope", response_model=AssetScopeOut)
def update_scope(
    asset_id: str,
    payload: AssetScopeIn,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AssetScopeOut:
    asset = _owned_asset_or_404(db, asset_id, current_user.id)
    scope = asset.scope
    if scope is None:
        scope = AssetScope(asset_id=asset.id)
        db.add(scope)

    scope.allowed_domains = [d.lower().strip() for d in payload.allowed_domains if d.strip()]
    scope.allowed_paths = payload.allowed_paths or ["/"]
    scope.excluded_paths = payload.excluded_paths
    scope.max_requests = payload.max_requests
    scope.timeout_seconds = payload.timeout_seconds
    scope.rate_limit_per_second = payload.rate_limit_per_second
    scope.allow_redirects_within_scope = payload.allow_redirects_within_scope

    record_audit_log(db, current_user.id, "asset.scope_updated", "asset", asset.id, {"max_requests": scope.max_requests})
    db.commit()
    db.refresh(scope)
    return AssetScopeOut.model_validate(scope)
