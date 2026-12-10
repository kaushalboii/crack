"""Authorized asset inventory, scope management, and sync discovery endpoints (/api/assets)."""

from __future__ import annotations

from typing import List, Optional
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.database import get_db
from app.engines.asset_discovery import (
    DiscoverySource,
    discovery_engine,
    get_provider,
    list_providers,
)
from app.models import Asset, AssetScope, OrganizationMember, Project, User
from app.rbac import Permission, require_permission
from app.schemas import (
    AssetAuthorizeRequest,
    AssetCreate,
    AssetOut,
    AssetScopeIn,
    AssetScopeOut,
    EngineDiscoveredAssetOut,
    EngineDiscoveryJobCreate,
    EngineDiscoveryJobOut,
    EngineDiscoveryRunRequest,
    EngineDiscoveryRunResponse,
    EngineDiscoverySourceInfo,
)
from app.security import get_current_user, record_audit_log

router = APIRouter(prefix="/assets", tags=["assets"])


def _get_user_organizations(db: Session, user: User) -> List[str]:
    memberships = db.query(OrganizationMember).filter(OrganizationMember.user_id == user.id).all()
    return [m.organization_id for m in memberships]


def _check_project_access(db: Session, user: User, project: Project, permission: Permission) -> None:
    if project.organization_id:
        require_permission(db, user, project.organization_id, permission)
    elif project.owner_id != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")


def _check_asset_access(db: Session, user: User, asset: Asset, permission: Permission) -> None:
    if asset.project.organization_id:
        require_permission(db, user, asset.project.organization_id, permission)
    elif asset.project.owner_id != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found.")


@router.get("", response_model=List[AssetOut])
def list_assets(
    project_id: Optional[str] = Query(default=None),
    organization_id: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[AssetOut]:
    """List assets the current user has access to."""
    org_ids = _get_user_organizations(db, current_user)

    query = db.query(Asset).join(Project, Asset.project_id == Project.id)
    if organization_id:
        if organization_id not in org_ids:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not a member of this organization.")
        query = query.filter(Project.organization_id == organization_id)
    elif org_ids:
        query = query.filter(or_(Project.organization_id.in_(org_ids), Project.owner_id == current_user.id))
    else:
        query = query.filter(Project.owner_id == current_user.id)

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
    """Create a new asset in a project."""
    project = db.get(Project, payload.project_id)
    if project is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")

    _check_project_access(db, current_user, project, Permission.ASSET_CREATE)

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


@router.get("/{asset_id}", response_model=AssetOut)
def get_asset(
    asset_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AssetOut:
    """Get asset details."""
    asset = db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found.")

    _check_asset_access(db, current_user, asset, Permission.ASSET_VIEW)
    return AssetOut.model_validate(asset)


@router.patch("/{asset_id}", response_model=AssetOut)
def update_asset(
    asset_id: str,
    payload: AssetCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AssetOut:
    """Update an asset."""
    asset = db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found.")

    _check_asset_access(db, current_user, asset, Permission.ASSET_UPDATE)

    if payload.name:
        asset.name = payload.name.strip()
    if payload.asset_type:
        asset.asset_type = payload.asset_type
    if payload.target:
        asset.target = payload.target.strip()
    if payload.environment:
        asset.environment = payload.environment.strip()
    if payload.authorization_note is not None:
        asset.authorization_note = payload.authorization_note.strip()

    record_audit_log(db, current_user.id, "asset.updated", "asset", asset.id, {"name": asset.name})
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
    asset = db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found.")

    _check_asset_access(db, current_user, asset, Permission.ASSET_AUTHORIZE)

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
    asset = db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found.")

    _check_asset_access(db, current_user, asset, Permission.ASSET_UPDATE)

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


# --- Synchronous Asset Discovery Engine Endpoints (/api/assets/discovery/*) ---

@router.get("/discovery/sources", response_model=List[EngineDiscoverySourceInfo])
def list_discovery_sources(
    current_user: User = Depends(get_current_user),
) -> List[EngineDiscoverySourceInfo]:
    """List all available asset discovery sources."""
    providers = list_providers()
    return [EngineDiscoverySourceInfo(**p) for p in providers]


@router.post("/discovery/run", response_model=EngineDiscoveryRunResponse)
async def run_discovery(
    payload: EngineDiscoveryRunRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> EngineDiscoveryRunResponse:
    """Run asset discovery across multiple sources synchronously."""
    project = db.get(Project, payload.project_id)
    if project is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")
    _check_project_access(db, current_user, project, Permission.ASSET_CREATE)

    sources = [DiscoverySource(s) for s in payload.sources]
    configs = {DiscoverySource(k): v for k, v in payload.configs.items()}

    for source in sources:
        provider = get_provider(source)
        if not provider:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unknown discovery source: {source.value}",
            )
        config = configs.get(source, {})
        if not provider.validate_config(config):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid configuration for source: {source.value}",
            )

    assets = await discovery_engine.run_discovery(
        project_id=payload.project_id,
        sources=sources,
        configs=configs,
    )

    discovered_out = [
        EngineDiscoveredAssetOut(
            name=a.name,
            asset_type=a.asset_type.value,
            target=a.target,
            source=a.source.value,
            environment=a.environment,
            confidence=a.confidence,
            metadata=a.metadata,
            tags=a.tags,
            discovered_at=a.discovered_at,
        )
        for a in assets
    ]

    record_audit_log(
        db,
        current_user.id,
        "asset.discovery.run",
        "project",
        payload.project_id,
        {"sources": [s.value for s in sources], "assets_found": len(assets)},
    )
    db.commit()

    return EngineDiscoveryRunResponse(
        discovered_assets=discovered_out,
        total_found=len(assets),
        sources_queried=[s.value for s in sources],
        errors=[],
    )


@router.post("/discovery/jobs", response_model=EngineDiscoveryJobOut, status_code=status.HTTP_201_CREATED)
async def create_discovery_job(
    payload: EngineDiscoveryJobCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> EngineDiscoveryJobOut:
    """Create and run an asset discovery job."""
    project = db.get(Project, payload.project_id)
    if project is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")
    _check_project_access(db, current_user, project, Permission.ASSET_CREATE)

    sources = [DiscoverySource(s) for s in payload.sources]
    configs = {DiscoverySource(k): v for k, v in payload.configs.items()}

    for source in sources:
        provider = get_provider(source)
        if not provider:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unknown discovery source: {source.value}",
            )
        config = configs.get(source, {})
        if not provider.validate_config(config):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid configuration for source: {source.value}",
            )

    job = discovery_engine.create_job(
        project_id=payload.project_id,
        name=payload.name,
        sources=sources,
        configs=configs,
    )
    completed_job = await discovery_engine.run_job(job.id)

    discovered_out = [
        EngineDiscoveredAssetOut(
            name=a.name,
            asset_type=a.asset_type.value,
            target=a.target,
            source=a.source.value,
            environment=a.environment,
            confidence=a.confidence,
            metadata=a.metadata,
            tags=a.tags,
            discovered_at=a.discovered_at,
        )
        for a in completed_job.discovered_assets
    ]

    record_audit_log(
        db,
        current_user.id,
        "asset.discovery.job_created",
        "project",
        payload.project_id,
        {"job_id": job.id, "name": payload.name, "sources": [s.value for s in sources]},
    )
    db.commit()

    return EngineDiscoveryJobOut(
        id=completed_job.id,
        project_id=completed_job.project_id,
        name=completed_job.name,
        sources=[s.value for s in completed_job.sources],
        status=completed_job.status,
        discovered_assets=discovered_out,
        errors=completed_job.errors,
        created_at=completed_job.created_at,
        started_at=completed_job.started_at,
        completed_at=completed_job.completed_at,
    )


@router.get("/discovery/jobs", response_model=List[EngineDiscoveryJobOut])
def list_discovery_jobs(
    project_id: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[EngineDiscoveryJobOut]:
    """List discovery jobs for the current user's accessible projects."""
    org_ids = _get_user_organizations(db, current_user)
    if org_ids:
        user_projects = db.query(Project.id).filter(
            or_(Project.organization_id.in_(org_ids), Project.owner_id == current_user.id)
        ).all()
    else:
        user_projects = db.query(Project.id).filter(Project.owner_id == current_user.id).all()
    project_ids = {p[0] for p in user_projects}

    if project_id:
        if project_id not in project_ids:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied to project.")
        jobs = discovery_engine.list_jobs(project_id)
    else:
        jobs = []
        for pid in project_ids:
            jobs.extend(discovery_engine.list_jobs(pid))

    return [
        EngineDiscoveryJobOut(
            id=j.id,
            project_id=j.project_id,
            name=j.name,
            sources=[s.value for s in j.sources],
            status=j.status,
            discovered_assets=[
                EngineDiscoveredAssetOut(
                    name=a.name,
                    asset_type=a.asset_type.value,
                    target=a.target,
                    source=a.source.value,
                    environment=a.environment,
                    confidence=a.confidence,
                    metadata=a.metadata,
                    tags=a.tags,
                    discovered_at=a.discovered_at,
                )
                for a in j.discovered_assets
            ],
            errors=j.errors,
            created_at=j.created_at,
            started_at=j.started_at,
            completed_at=j.completed_at,
        )
        for j in jobs
    ]


@router.get("/discovery/jobs/{job_id}", response_model=EngineDiscoveryJobOut)
def get_discovery_job(
    job_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> EngineDiscoveryJobOut:
    """Get a specific discovery job by ID."""
    job = discovery_engine.get_job(job_id)
    if not job:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Discovery job not found.")

    project = db.get(Project, job.project_id)
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")
    _check_project_access(db, current_user, project, Permission.ASSET_VIEW)

    return EngineDiscoveryJobOut(
        id=job.id,
        project_id=job.project_id,
        name=job.name,
        sources=[s.value for s in job.sources],
        status=job.status,
        discovered_assets=[
            EngineDiscoveredAssetOut(
                name=a.name,
                asset_type=a.asset_type.value,
                target=a.target,
                source=a.source.value,
                environment=a.environment,
                confidence=a.confidence,
                metadata=a.metadata,
                tags=a.tags,
                discovered_at=a.discovered_at,
            )
            for a in job.discovered_assets
        ],
        errors=job.errors,
        created_at=job.created_at,
        started_at=job.started_at,
        completed_at=job.completed_at,
    )


@router.post("/discovery/jobs/{job_id}/import", response_model=List[AssetOut])
async def import_discovered_assets(
    job_id: str,
    asset_indices: List[int],
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[AssetOut]:
    """Import selected discovered assets from a job into the asset inventory."""
    job = discovery_engine.get_job(job_id)
    if not job:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Discovery job not found.")

    project = db.get(Project, job.project_id)
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")
    _check_project_access(db, current_user, project, Permission.ASSET_CREATE)

    imported_assets: List[Asset] = []

    for idx in asset_indices:
        if idx < 0 or idx >= len(job.discovered_assets):
            continue

        discovered = job.discovered_assets[idx]
        asset_data = discovered.to_asset_create_dict(job.project_id)
        asset = Asset(
            project_id=asset_data["project_id"],
            name=asset_data["name"],
            asset_type=asset_data["asset_type"],
            target=asset_data["target"],
            environment=asset_data["environment"],
            authorization_confirmed=asset_data["authorization_confirmed"],
            authorization_note=asset_data["authorization_note"],
        )
        db.add(asset)
        db.flush()

        parsed = urlparse(discovered.target)
        allowed_domains = [parsed.hostname.lower()] if parsed.hostname else []

        scope = AssetScope(
            asset_id=asset.id,
            allowed_domains=allowed_domains,
            allowed_paths=["/"],
            excluded_paths=[],
            max_requests=30,
            timeout_seconds=10.0,
            rate_limit_per_second=5.0,
            allow_redirects_within_scope=True,
        )
        db.add(scope)

        record_audit_log(
            db,
            current_user.id,
            "asset.discovery.imported",
            "asset",
            asset.id,
            {
                "source": discovered.source.value,
                "confidence": discovered.confidence,
                "original_target": discovered.target,
            },
        )
        imported_assets.append(asset)

    db.commit()
    for asset in imported_assets:
        db.refresh(asset)

    return [AssetOut.model_validate(a) for a in imported_assets]
