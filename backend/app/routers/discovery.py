"""Asset auto-discovery endpoints (/api/discovery)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Asset, AssetScope, DiscoveredAsset, DiscoveryJob, Project, User
from app.schemas import (
    AssetOut,
    AssetScopeIn,
    DiscoveredAssetImport,
    DiscoveredAssetOut,
    DiscoveryJobCreate,
    DiscoveryJobOut,
    DiscoveryJobRunRequest,
    DiscoveryJobUpdate,
    DiscoveryStatsOut,
)
from app.security import get_current_user, record_audit_log

router = APIRouter(prefix="/discovery", tags=["discovery"])

# Discovery source handlers
DISCOVERY_SOURCES = {
    "dns": "DNS Subdomain Enumeration",
    "subdomain_enum": "Subdomain Enumeration",
    "cloud_aws": "AWS Cloud Discovery",
    "cloud_gcp": "GCP Cloud Discovery",
    "cloud_azure": "Azure Cloud Discovery",
    "github": "GitHub Repository Discovery",
    "gitlab": "GitLab Repository Discovery",
    "shodan": "Shodan Internet Scanner",
    "censys": "Censys Internet Scanner",
    "manual": "Manual Entry",
}


def _owned_job_or_404(db: Session, job_id: str, user_id: str) -> DiscoveryJob:
    job = (
        db.query(DiscoveryJob)
        .join(Project, DiscoveryJob.project_id == Project.id)
        .filter(DiscoveryJob.id == job_id, Project.owner_id == user_id)
        .first()
    )
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Discovery job not found.")
    return job


def _owned_discovered_or_404(db: Session, asset_id: str, user_id: str) -> DiscoveredAsset:
    asset = (
        db.query(DiscoveredAsset)
        .join(Project, DiscoveredAsset.project_id == Project.id)
        .filter(DiscoveredAsset.id == asset_id, Project.owner_id == user_id)
        .first()
    )
    if asset is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Discovered asset not found.")
    return asset


def _owned_project_or_404(db: Session, project_id: str, user_id: str) -> Project:
    project = db.query(Project).filter(Project.id == project_id, Project.owner_id == user_id).first()
    if project is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")
    return project


@router.get("/sources", response_model=List[dict])
def list_discovery_sources(
    current_user: User = Depends(get_current_user),
) -> List[dict]:
    """List available discovery sources."""
    return [
        {"id": key, "name": name, "description": f"{name} discovery source"}
        for key, name in DISCOVERY_SOURCES.items()
    ]


@router.get("/jobs", response_model=List[DiscoveryJobOut])
def list_discovery_jobs(
    project_id: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    enabled: Optional[bool] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[DiscoveryJobOut]:
    query = (
        db.query(DiscoveryJob)
        .join(Project, DiscoveryJob.project_id == Project.id)
        .filter(Project.owner_id == current_user.id)
    )
    if project_id:
        query = query.filter(DiscoveryJob.project_id == project_id)
    if status:
        query = query.filter(DiscoveryJob.status == status)
    if enabled is not None:
        query = query.filter(DiscoveryJob.enabled == enabled)
    jobs = query.order_by(DiscoveryJob.created_at.desc()).all()
    return [DiscoveryJobOut.model_validate(j) for j in jobs]


@router.post("/jobs", response_model=DiscoveryJobOut, status_code=status.HTTP_201_CREATED)
def create_discovery_job(
    payload: DiscoveryJobCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> DiscoveryJobOut:
    _owned_project_or_404(db, payload.project_id, current_user.id)

    # Validate discovery sources
    invalid_sources = [s for s in payload.discovery_sources if s not in DISCOVERY_SOURCES]
    if invalid_sources:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid discovery sources: {', '.join(invalid_sources)}",
        )

    # Validate cron expression if provided
    if payload.cron_expression:
        try:
            from croniter import croniter
            croniter(payload.cron_expression)
        except Exception:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid cron expression.")

    # Calculate next run if cron provided
    next_run = None
    if payload.cron_expression and payload.enabled:
        try:
            from croniter import croniter
            cron = croniter(payload.cron_expression, datetime.now(timezone.utc))
            next_run = cron.get_next(datetime)
        except Exception:
            pass

    job = DiscoveryJob(
        project_id=payload.project_id,
        created_by_id=current_user.id,
        name=payload.name.strip(),
        description=payload.description.strip(),
        discovery_sources=payload.discovery_sources,
        source_config=payload.source_config,
        cron_expression=payload.cron_expression.strip() if payload.cron_expression else None,
        timezone=payload.timezone.strip(),
        enabled=payload.enabled,
        max_assets_per_run=payload.max_assets_per_run,
        timeout_minutes=payload.timeout_minutes,
        min_confidence=payload.min_confidence,
        asset_types_filter=payload.asset_types_filter,
        next_run_at=next_run,
    )
    db.add(job)
    db.flush()
    record_audit_log(
        db,
        current_user.id,
        "discovery_job.created",
        "discovery_job",
        job.id,
        {"name": job.name, "sources": job.discovery_sources, "project_id": job.project_id},
    )
    db.commit()
    db.refresh(job)
    return DiscoveryJobOut.model_validate(job)


@router.get("/jobs/{job_id}", response_model=DiscoveryJobOut)
def get_discovery_job(
    job_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> DiscoveryJobOut:
    job = _owned_job_or_404(db, job_id, current_user.id)
    return DiscoveryJobOut.model_validate(job)


@router.put("/jobs/{job_id}", response_model=DiscoveryJobOut)
def update_discovery_job(
    job_id: str,
    payload: DiscoveryJobUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> DiscoveryJobOut:
    job = _owned_job_or_404(db, job_id, current_user.id)

    update_data = payload.model_dump(exclude_unset=True)

    # Validate discovery sources if provided
    if "discovery_sources" in update_data:
        invalid_sources = [s for s in update_data["discovery_sources"] if s not in DISCOVERY_SOURCES]
        if invalid_sources:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid discovery sources: {', '.join(invalid_sources)}",
            )

    # Validate cron expression if provided
    if "cron_expression" in update_data and update_data["cron_expression"]:
        try:
            from croniter import croniter
            croniter(update_data["cron_expression"])
        except Exception:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid cron expression.")

    # Recalculate next run if cron or enabled changed
    if ("cron_expression" in update_data or "enabled" in update_data) and update_data.get("enabled", job.enabled):
        cron_expr = update_data.get("cron_expression", job.cron_expression)
        if cron_expr:
            try:
                from croniter import croniter
                tz = update_data.get("timezone", job.timezone)
                cron = croniter(cron_expr, datetime.now(timezone.utc))
                update_data["next_run_at"] = cron.get_next(datetime)
            except Exception:
                update_data["next_run_at"] = None
        else:
            update_data["next_run_at"] = None
    elif "enabled" in update_data and not update_data["enabled"]:
        update_data["next_run_at"] = None

    for field, value in update_data.items():
        if isinstance(value, str):
            setattr(job, field, value.strip())
        else:
            setattr(job, field, value)

    record_audit_log(db, current_user.id, "discovery_job.updated", "discovery_job", job.id, update_data)
    db.commit()
    db.refresh(job)
    return DiscoveryJobOut.model_validate(job)


@router.delete("/jobs/{job_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_discovery_job(
    job_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> None:
    job = _owned_job_or_404(db, job_id, current_user.id)
    record_audit_log(db, current_user.id, "discovery_job.deleted", "discovery_job", job.id, {"name": job.name})
    db.delete(job)
    db.commit()


@router.post("/jobs/{job_id}/run", response_model=DiscoveryJobOut)
def run_discovery_job(
    job_id: str,
    payload: DiscoveryJobRunRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> DiscoveryJobOut:
    """Trigger a discovery job run."""
    job = _owned_job_or_404(db, job_id, current_user.id)

    if job.status == "running" and not payload.force:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Job is already running. Use force=true to override.")

    job.status = "running"
    job.last_run_at = datetime.now(timezone.utc)
    record_audit_log(db, current_user.id, "discovery_job.triggered", "discovery_job", job.id, {"force": payload.force})
    db.commit()

    background_tasks.add_task(_execute_discovery_job, job.id)

    db.refresh(job)
    return DiscoveryJobOut.model_validate(job)


def _execute_discovery_job(job_id: str) -> None:
    """Background task to execute a discovery job."""
    from app.database import SessionLocal

    db = SessionLocal()
    try:
        job = db.query(DiscoveryJob).filter(DiscoveryJob.id == job_id).first()
        if not job:
            return

        start_time = datetime.now(timezone.utc)
        total_discovered = 0

        try:
            for source in job.discovery_sources:
                if source == "dns" or source == "subdomain_enum":
                    discovered = _run_dns_discovery(db, job, source)
                elif source == "cloud_aws":
                    discovered = _run_aws_discovery(db, job)
                elif source == "cloud_gcp":
                    discovered = _run_gcp_discovery(db, job)
                elif source == "cloud_azure":
                    discovered = _run_azure_discovery(db, job)
                elif source == "github":
                    discovered = _run_github_discovery(db, job)
                elif source == "gitlab":
                    discovered = _run_gitlab_discovery(db, job)
                elif source == "shodan":
                    discovered = _run_shodan_discovery(db, job)
                elif source == "censys":
                    discovered = _run_censys_discovery(db, job)
                else:
                    discovered = 0

                total_discovered += discovered

                if total_discovered >= job.max_assets_per_run:
                    break

            job.status = "completed"
            job.last_run_status = "completed"
            job.assets_discovered_last_run = total_discovered
            job.run_count += 1

        except Exception as e:
            job.status = "failed"
            job.last_run_status = "failed"
            job.failure_count += 1
            # Log error
            import logging
            logging.error(f"Discovery job {job_id} failed: {e}")

        end_time = datetime.now(timezone.utc)
        job.last_run_duration_seconds = (end_time - start_time).total_seconds()

        # Calculate next run if cron enabled
        if job.cron_expression and job.enabled:
            try:
                from croniter import croniter
                cron = croniter(job.cron_expression, end_time)
                job.next_run_at = cron.get_next(datetime)
            except Exception:
                job.next_run_at = None
        else:
            job.next_run_at = None

        db.commit()

    finally:
        db.close()


def _run_dns_discovery(db: Session, job: DiscoveryJob, source: str) -> int:
    """Run DNS/subdomain discovery."""
    import socket
    import dns.resolver
    import dns.exception

    config = job.source_config
    domains = config.get("domains", [])
    wordlist = config.get("wordlist", "subdomains-top1000.txt")
    recursive = config.get("recursive", False)
    record_types = config.get("record_types", ["A", "AAAA", "CNAME"])

    if not domains:
        return 0

    # Load wordlist (use built-in common subdomains if file not found)
    subdomains = _load_subdomain_wordlist(wordlist)
    count = 0

    for domain in domains:
        domain = domain.strip().lower()
        for subdomain in subdomains:
            if count >= job.max_assets_per_run:
                break

            fqdn = f"{subdomain}.{domain}"
            try:
                # Check if subdomain exists
                records = {}
                for rtype in record_types:
                    try:
                        answers = dns.resolver.resolve(fqdn, rtype, lifetime=2.0)
                        records[rtype] = [str(r) for r in answers]
                    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.Timeout):
                        pass

                if records:
                    # Calculate confidence based on record types found
                    confidence = 0.7
                    if "A" in records or "AAAA" in records:
                        confidence = 0.9
                    elif "CNAME" in records:
                        confidence = 0.8

                    if confidence >= job.min_confidence:
                        discovered = DiscoveredAsset(
                            project_id=job.project_id,
                            created_by_id=job.created_by_id,
                            discovery_source=source,
                            discovery_job_id=job.id,
                            name=fqdn,
                            asset_type="website",
                            target=f"https://{fqdn}",
                            discovery_metadata={
                                "subdomain": subdomain,
                                "domain": domain,
                                "records": records,
                            },
                            confidence=confidence,
                            verified=False,
                        )
                        db.add(discovered)
                        count += 1

            except Exception:
                pass

    db.flush()
    return count


def _load_subdomain_wordlist(wordlist: str) -> List[str]:
    """Load subdomain wordlist."""
    # Built-in common subdomains
    common = [
        "www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "ns2",
        "ns3", "ns4", "dns1", "dns2", "dns3", "dns4", "mx1", "mx2", "mx3",
        "admin", "administrator", "api", "app", "beta", "dev", "development",
        "staging", "stage", "test", "testing", "qa", "demo", "preview", "sandbox",
        "portal", "dashboard", "panel", "cp", "cpanel", "whm", "plesk", "webmin",
        "blog", "shop", "store", "support", "help", "docs", "documentation",
        "wiki", "forum", "community", "status", "monitor", "metrics", "grafana",
        "kibana", "jenkins", "ci", "cd", "git", "gitlab", "github", "bitbucket",
        "jira", "confluence", "vpn", "remote", "rdp", "ssh", "ftp", "sftp",
        "db", "database", "sql", "mysql", "postgres", "mongo", "redis", "memcached",
        "elastic", "elasticsearch", "kibana", "logstash", "prometheus", "alertmanager",
        "vault", "consul", "nomad", "rancher", "kubernetes", "k8s", "docker",
        "registry", "harbor", "nexus", "artifactory", "sonarqube", "jenkins",
        "teamcity", "bamboo", "circleci", "travis", "gitlab-ci", "github-actions",
        "argocd", "flux", "helm", "istio", "linkerd", "envoy", "nginx", "apache",
        "varnish", "haproxy", "traefik", "caddy", "cloudflare", "akamai", "fastly",
        "cdn", "static", "assets", "media", "images", "img", "js", "css", "fonts",
        "api", "api-v1", "api-v2", "v1", "v2", "v3", "graphql", "rest", "grpc",
        "ws", "wss", "socket", "realtime", "push", "notifications", "webhooks",
        "auth", "oauth", "sso", "login", "signin", "signup", "register", "password",
        "reset", "verify", "confirm", "activate", "account", "profile", "settings",
        "billing", "payments", "subscription", "invoice", "orders", "checkout",
        "cart", "product", "catalog", "search", "analytics", "tracking", "events",
        "webhook", "callback", "integration", "partner", "affiliate", "referral",
    ]

    # Try to load from file
    try:
        import os
        wordlist_path = os.path.join(os.path.dirname(__file__), "..", "..", "data", wordlist)
        if os.path.exists(wordlist_path):
            with open(wordlist_path, "r") as f:
                return [line.strip() for line in f if line.strip() and not line.startswith("#")]
    except Exception:
        pass

    return common


def _run_aws_discovery(db: Session, job: DiscoveryJob) -> int:
    """Run AWS cloud discovery."""
    # Placeholder - would use boto3 to discover resources
    # For now, return 0
    config = job.source_config
    # Example: config = {"regions": ["us-east-1"], "services": ["ec2", "lambda", "apigateway"]}
    return 0


def _run_gcp_discovery(db: Session, job: DiscoveryJob) -> int:
    """Run GCP cloud discovery."""
    # Placeholder - would use google-cloud-* libraries
    return 0


def _run_azure_discovery(db: Session, job: DiscoveryJob) -> int:
    """Run Azure cloud discovery."""
    # Placeholder - would use azure-mgmt-* libraries
    return 0


def _run_github_discovery(db: Session, job: DiscoveryJob) -> int:
    """Run GitHub repository discovery."""
    # Placeholder - would use PyGithub
    config = job.source_config
    # Example: config = {"organizations": ["myorg"], "include_forks": false, "token": "ghp_..."}
    return 0


def _run_gitlab_discovery(db: Session, job: DiscoveryJob) -> int:
    """Run GitLab repository discovery."""
    # Placeholder - would use python-gitlab
    return 0


def _run_shodan_discovery(db: Session, job: DiscoveryJob) -> int:
    """Run Shodan internet scanner discovery."""
    # Placeholder - would use shodan library
    return 0


def _run_censys_discovery(db: Session, job: DiscoveryJob) -> int:
    """Run Censys internet scanner discovery."""
    # Placeholder - would use censys library
    return 0


@router.get("/jobs/{job_id}/assets", response_model=List[DiscoveredAssetOut])
def list_discovered_assets(
    job_id: str,
    status: Optional[str] = Query(default=None),
    source: Optional[str] = Query(default=None),
    min_confidence: Optional[float] = Query(default=None, ge=0.0, le=1.0),
    asset_type: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[DiscoveredAssetOut]:
    _owned_job_or_404(db, job_id, current_user.id)

    query = db.query(DiscoveredAsset).filter(DiscoveredAsset.discovery_job_id == job_id)
    if status:
        query = query.filter(DiscoveredAsset.status == status)
    if source:
        query = query.filter(DiscoveredAsset.discovery_source == source)
    if min_confidence is not None:
        query = query.filter(DiscoveredAsset.confidence >= min_confidence)
    if asset_type:
        query = query.filter(DiscoveredAsset.asset_type == asset_type)

    assets = query.order_by(DiscoveredAsset.confidence.desc(), DiscoveredAsset.discovered_at.desc()).limit(limit).all()
    return [DiscoveredAssetOut.model_validate(a) for a in assets]


@router.get("/assets", response_model=List[DiscoveredAssetOut])
def list_all_discovered_assets(
    project_id: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    source: Optional[str] = Query(default=None),
    min_confidence: Optional[float] = Query(default=None, ge=0.0, le=1.0),
    asset_type: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[DiscoveredAssetOut]:
    query = db.query(DiscoveredAsset).join(Project).filter(Project.owner_id == current_user.id)
    if project_id:
        query = query.filter(DiscoveredAsset.project_id == project_id)
    if status:
        query = query.filter(DiscoveredAsset.status == status)
    if source:
        query = query.filter(DiscoveredAsset.discovery_source == source)
    if min_confidence is not None:
        query = query.filter(DiscoveredAsset.confidence >= min_confidence)
    if asset_type:
        query = query.filter(DiscoveredAsset.asset_type == asset_type)

    assets = query.order_by(DiscoveredAsset.confidence.desc(), DiscoveredAsset.discovered_at.desc()).limit(limit).all()
    return [DiscoveredAssetOut.model_validate(a) for a in assets]


@router.get("/assets/{asset_id}", response_model=DiscoveredAssetOut)
def get_discovered_asset(
    asset_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> DiscoveredAssetOut:
    asset = _owned_discovered_or_404(db, asset_id, current_user.id)
    return DiscoveredAssetOut.model_validate(asset)


@router.post("/assets/{asset_id}/verify", response_model=DiscoveredAssetOut)
def verify_discovered_asset(
    asset_id: str,
    verification_notes: str = "",
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> DiscoveredAssetOut:
    """Mark a discovered asset as verified."""
    asset = _owned_discovered_or_404(db, asset_id, current_user.id)
    asset.verified = True
    asset.verification_notes = verification_notes.strip()
    asset.updated_at = datetime.now(timezone.utc)
    record_audit_log(db, current_user.id, "discovered_asset.verified", "discovered_asset", asset.id, {})
    db.commit()
    db.refresh(asset)
    return DiscoveredAssetOut.model_validate(asset)


@router.post("/assets/{asset_id}/ignore", response_model=DiscoveredAssetOut)
def ignore_discovered_asset(
    asset_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> DiscoveredAssetOut:
    """Mark a discovered asset as ignored."""
    asset = _owned_discovered_or_404(db, asset_id, current_user.id)
    asset.status = "ignored"
    asset.updated_at = datetime.now(timezone.utc)
    record_audit_log(db, current_user.id, "discovered_asset.ignored", "discovered_asset", asset.id, {})
    db.commit()
    db.refresh(asset)
    return DiscoveredAssetOut.model_validate(asset)


@router.post("/assets/{asset_id}/import", response_model=AssetOut)
def import_discovered_asset(
    asset_id: str,
    payload: DiscoveredAssetImport,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AssetOut:
    """Import a discovered asset as a managed asset."""
    from app.schemas import AssetOut

    discovered = _owned_discovered_or_404(db, asset_id, current_user.id)

    if discovered.status == "imported":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Asset already imported.")

    # Use discovered asset data as defaults, override with payload
    name = payload.name or discovered.name
    asset_type = payload.asset_type or discovered.asset_type
    target = payload.target or discovered.target

    # Create the asset
    asset = Asset(
        project_id=discovered.project_id,
        name=name.strip(),
        asset_type=asset_type,
        target=target.strip(),
        environment=payload.environment.strip(),
        authorization_confirmed=payload.authorization_confirmed,
        authorization_note=payload.authorization_note.strip(),
    )
    db.add(asset)
    db.flush()

    # Create scope
    scope_in = payload.scope or AssetScopeIn()
    allowed_domains = list(scope_in.allowed_domains)
    if not allowed_domains and asset_type in ("website", "api"):
        from urllib.parse import urlparse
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

    # Update discovered asset
    discovered.status = "imported"
    discovered.imported_asset_id = asset.id
    discovered.updated_at = datetime.now(timezone.utc)

    record_audit_log(
        db,
        current_user.id,
        "discovered_asset.imported",
        "discovered_asset",
        discovered.id,
        {"imported_asset_id": asset.id, "name": asset.name},
    )
    db.commit()
    db.refresh(asset)

    return AssetOut.model_validate(asset)


@router.get("/stats", response_model=DiscoveryStatsOut)
def get_discovery_stats(
    project_id: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> DiscoveryStatsOut:
    """Get discovery statistics."""
    query = db.query(DiscoveredAsset).join(Project).filter(Project.owner_id == current_user.id)
    if project_id:
        query = query.filter(DiscoveredAsset.project_id == project_id)

    all_assets = query.all()

    by_source = {}
    by_type = {}
    by_status = {}
    high_confidence = 0
    pending_import = 0

    for asset in all_assets:
        by_source[asset.discovery_source] = by_source.get(asset.discovery_source, 0) + 1
        by_type[asset.asset_type] = by_type.get(asset.asset_type, 0) + 1
        by_status[asset.status] = by_status.get(asset.status, 0) + 1
        if asset.confidence >= 0.7:
            high_confidence += 1
        if asset.status == "discovered":
            pending_import += 1

    return DiscoveryStatsOut(
        total_discovered=len(all_assets),
        by_source=by_source,
        by_type=by_type,
        by_status=by_status,
        pending_import=pending_import,
        high_confidence=high_confidence,
    )


@router.post("/bulk-import", response_model=List[AssetOut])
def bulk_import_discovered_assets(
    asset_ids: List[str],
    default_environment: str = "staging",
    default_authorization: bool = False,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[AssetOut]:
    """Bulk import multiple discovered assets."""
    from app.schemas import AssetOut

    discovered_assets = (
        db.query(DiscoveredAsset)
        .join(Project)
        .filter(
            DiscoveredAsset.id.in_(asset_ids),
            Project.owner_id == current_user.id,
            DiscoveredAsset.status == "discovered",
        )
        .all()
    )

    imported = []
    for discovered in discovered_assets:
        asset = Asset(
            project_id=discovered.project_id,
            name=discovered.name,
            asset_type=discovered.asset_type,
            target=discovered.target,
            environment=default_environment,
            authorization_confirmed=default_authorization,
            authorization_note="Imported from discovery",
        )
        db.add(asset)
        db.flush()

        # Create basic scope
        from urllib.parse import urlparse
        allowed_domains = []
        if discovered.asset_type in ("website", "api"):
            parsed = urlparse(discovered.target)
            if parsed.hostname:
                allowed_domains = [parsed.hostname.lower()]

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

        discovered.status = "imported"
        discovered.imported_asset_id = asset.id
        discovered.updated_at = datetime.now(timezone.utc)
        imported.append(asset)

    record_audit_log(
        db,
        current_user.id,
        "discovered_assets.bulk_imported",
        "discovered_asset",
        "",
        {"count": len(imported)},
    )
    db.commit()

    return [AssetOut.model_validate(a) for a in imported]