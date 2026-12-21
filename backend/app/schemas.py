"""Pydantic v2 schemas for CRACK Security Lab API."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field

AssetType = Literal["website", "api", "repository", "mobile", "infra"]
ValidationStatus = Literal[
    "Confirmed",
    "High confidence",
    "Potential",
    "Informational",
    "False positive",
    "Not validated",
]
RemediationStatus = Literal[
    "Open",
    "In progress",
    "Fixed",
    "Verified",
    "Accepted risk",
    "False positive",
]
OrgRole = Literal["owner", "admin", "member", "viewer"]
TeamRole = Literal["admin", "member"]
SSOProvider = Literal["oidc", "saml"]
EngineDiscoverySource = Literal[
    "dns",
    "cloud_aws",
    "cloud_gcp",
    "cloud_azure",
    "registry_dockerhub",
    "registry_ecr",
    "registry_gcr",
    "registry_ghcr",
    "repo_github",
    "repo_gitlab",
    "repo_bitbucket",
]


# --- Auth ---
class RegisterRequest(BaseModel):
    email: str = Field(min_length=5, max_length=255)
    full_name: str = Field(min_length=1, max_length=255)
    password: str = Field(min_length=8, max_length=128)


class LoginRequest(BaseModel):
    email: str
    password: str


class UserOut(BaseModel):
    id: str
    email: str
    full_name: str
    role: str
    organization_id: Optional[str] = None
    is_sso_user: bool = False
    sso_provider: Optional[str] = None
    last_login_at: Optional[datetime] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


# --- Organizations ---
class OrganizationCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    slug: str = Field(min_length=1, max_length=100, pattern=r"^[a-z0-9-]+$")
    description: str = ""
    domain: Optional[str] = Field(default=None, max_length=255)
    settings: Dict[str, Any] = Field(default_factory=dict)


class OrganizationUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=255)
    description: Optional[str] = None
    domain: Optional[str] = Field(default=None, max_length=255)
    settings: Optional[Dict[str, Any]] = None
    is_active: Optional[bool] = None


class OrganizationOut(BaseModel):
    id: str
    name: str
    slug: str
    description: str
    domain: Optional[str]
    settings: Dict[str, Any]
    is_active: bool
    created_at: datetime
    updated_at: datetime
    member_count: int = 0
    project_count: int = 0

    model_config = {"from_attributes": True}


class OrganizationMemberOut(BaseModel):
    id: str
    organization_id: str
    user_id: str
    user_email: str
    user_full_name: str
    role: OrgRole
    permissions: List[str]
    invited_by: Optional[str]
    joined_at: datetime

    model_config = {"from_attributes": True}


class OrganizationMemberInvite(BaseModel):
    email: str = Field(min_length=5, max_length=255)
    role: OrgRole = "member"
    permissions: List[str] = Field(default_factory=list)


class OrganizationMemberUpdate(BaseModel):
    role: Optional[OrgRole] = None
    permissions: Optional[List[str]] = None


# --- Teams ---
class TeamCreate(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    description: str = ""
    role: TeamRole = "member"
    permissions: List[str] = Field(default_factory=list)


class TeamUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=160)
    description: Optional[str] = None
    role: Optional[TeamRole] = None
    permissions: Optional[List[str]] = None


class TeamOut(BaseModel):
    id: str
    organization_id: str
    name: str
    description: str
    role: TeamRole
    permissions: List[str]
    created_at: datetime
    updated_at: datetime
    member_count: int = 0

    model_config = {"from_attributes": True}


class TeamMemberOut(BaseModel):
    id: str
    team_id: str
    user_id: str
    user_email: str
    user_full_name: str
    role: TeamRole
    added_by: Optional[str]
    added_at: datetime

    model_config = {"from_attributes": True}


class TeamMemberAdd(BaseModel):
    user_id: str
    role: TeamRole = "member"


class TeamMemberUpdate(BaseModel):
    role: Optional[TeamRole] = None


# --- API Keys ---
class ApiKeyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    permissions: List[str] = Field(default_factory=list)
    expires_at: Optional[datetime] = None


class ApiKeyOut(BaseModel):
    id: str
    organization_id: str
    name: str
    key_prefix: str
    permissions: List[str]
    expires_at: Optional[datetime]
    last_used_at: Optional[datetime]
    is_active: bool
    created_by: str
    created_at: datetime

    model_config = {"from_attributes": True}


class ApiKeyCreateResponse(BaseModel):
    api_key: ApiKeyOut
    plain_key: str


class ApiKeyUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=160)
    permissions: Optional[List[str]] = None
    is_active: Optional[bool] = None


# --- SSO ---
class SSOConfigurationCreate(BaseModel):
    provider: SSOProvider
    config: Dict[str, Any] = Field(default_factory=dict)
    is_enabled: bool = False
    attribute_mapping: Dict[str, str] = Field(default_factory=dict)


class SSOConfigurationUpdate(BaseModel):
    config: Optional[Dict[str, Any]] = None
    is_enabled: Optional[bool] = None
    attribute_mapping: Optional[Dict[str, str]] = None


class SSOConfigurationOut(BaseModel):
    id: str
    organization_id: str
    provider: SSOProvider
    config: Dict[str, Any]
    is_enabled: bool
    attribute_mapping: Dict[str, str]
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class SSOLoginInitiate(BaseModel):
    provider: SSOProvider
    redirect_url: Optional[str] = None


class SSOLoginCallback(BaseModel):
    provider: SSOProvider
    code: str
    state: str


# --- Projects ---
class ProjectCreate(BaseModel):
    organization_id: Optional[str] = None
    name: str = Field(min_length=1, max_length=160)
    description: str = ""
    environment: str = Field(default="development", max_length=64)


class ProjectOut(BaseModel):
    id: str
    organization_id: Optional[str] = None
    owner_id: str
    name: str
    description: str
    environment: str
    created_at: datetime
    asset_count: int = 0
    open_findings: int = 0

    model_config = {"from_attributes": True}


# --- Assets & Scopes ---
class AssetScopeIn(BaseModel):
    allowed_domains: List[str] = Field(default_factory=list)
    allowed_paths: List[str] = Field(default_factory=lambda: ["/"])
    excluded_paths: List[str] = Field(default_factory=list)
    max_requests: int = Field(default=30, ge=1, le=200)
    timeout_seconds: float = Field(default=10.0, ge=1.0, le=30.0)
    rate_limit_per_second: float = Field(default=5.0, ge=0.5, le=25.0)
    allow_redirects_within_scope: bool = True


class AssetScopeOut(AssetScopeIn):
    id: str
    model_config = {"from_attributes": True}


class AssetCreate(BaseModel):
    project_id: str
    name: str = Field(min_length=1, max_length=160)
    asset_type: AssetType
    target: str = Field(min_length=1, max_length=512)
    environment: str = Field(default="staging", max_length=64)
    authorization_confirmed: bool = False
    authorization_note: str = ""
    scope: Optional[AssetScopeIn] = None


class AssetAuthorizeRequest(BaseModel):
    authorization_confirmed: bool
    authorization_note: str = Field(min_length=3, max_length=500)


class AssetOut(BaseModel):
    id: str
    project_id: str
    name: str
    asset_type: str
    target: str
    environment: str
    authorization_confirmed: bool
    authorization_note: str
    security_score: Optional[int]
    risk_level: str
    last_assessed_at: Optional[datetime]
    created_at: datetime
    scope: Optional[AssetScopeOut] = None

    model_config = {"from_attributes": True}


# --- Assessments ---
class AssessmentCreate(BaseModel):
    asset_id: str
    assessment_type: Literal["website", "api", "repository"] = "website"
    run_async: bool = True
    openapi_spec: Optional[Dict[str, Any]] = None


class EvidenceOut(BaseModel):
    id: str
    evidence_type: str
    label: str
    data: Dict[str, Any]
    created_at: datetime

    model_config = {"from_attributes": True}


class FindingOut(BaseModel):
    id: str
    assessment_id: str
    asset_id: str
    title: str
    category: str
    severity: str
    confidence: str
    validation_status: str
    remediation_status: str
    affected_component: str
    cwe: Optional[str]
    technical_explanation: str
    reproducible_observation: str
    potential_impact: str
    remediation_instructions: str
    owasp_asvs: List[str] = Field(default_factory=list)
    nist_800_53: List[str] = Field(default_factory=list)
    pci_dss: List[str] = Field(default_factory=list)
    created_at: datetime
    evidence_items: List[EvidenceOut] = Field(default_factory=list)

    model_config = {"from_attributes": True}


class FindingUpdate(BaseModel):
    validation_status: Optional[ValidationStatus] = None
    remediation_status: Optional[RemediationStatus] = None


class AssessmentOut(BaseModel):
    id: str
    project_id: str
    asset_id: str
    assessment_type: str
    status: str
    progress_pct: int
    total_requests: int
    cancel_requested: bool
    summary: Dict[str, Any]
    error_message: Optional[str]
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    created_at: datetime

    model_config = {"from_attributes": True}


class ReportRequest(BaseModel):
    assessment_id: str
    format: Literal["html", "json", "csv", "pdf"] = "html"


class ReportOut(BaseModel):
    id: str
    assessment_id: str
    format: str
    content: str
    created_at: datetime

    model_config = {"from_attributes": True}


class AuditLogOut(BaseModel):
    id: str
    user_id: Optional[str]
    action: str
    resource_type: str
    resource_id: str
    details: Dict[str, Any]
    created_at: datetime

    model_config = {"from_attributes": True}


# --- Scan Policies ---
class ScanPolicyBase(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    description: str = ""
    assessment_type: Literal["website", "api", "repository"] = "website"
    engine_config: Dict[str, Any] = Field(default_factory=dict)
    scope_overrides: Dict[str, Any] = Field(default_factory=dict)
    max_requests: int = Field(default=30, ge=1, le=500)
    timeout_seconds: float = Field(default=10.0, ge=1.0, le=60.0)
    rate_limit_per_second: float = Field(default=5.0, ge=0.5, le=50.0)
    min_severity: Literal["critical", "high", "medium", "low", "info"] = "info"
    fail_on_severity: Optional[Literal["critical", "high", "medium", "low", "info"]] = None
    notify_on_completion: bool = False
    notify_on_findings: bool = True
    notification_channels: List[str] = Field(default_factory=list)
    is_default: bool = False


class ScanPolicyCreate(ScanPolicyBase):
    project_id: str


class ScanPolicyUpdate(ScanPolicyBase):
    pass


class ScanPolicyOut(ScanPolicyBase):
    id: str
    project_id: str
    created_by_id: str
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


# --- Scheduled Assessments ---
class ScheduledAssessmentBase(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    description: str = ""
    cron_expression: str = Field(min_length=1, max_length=100)
    timezone: str = Field(default="UTC", max_length=64)
    asset_id: Optional[str] = None
    scan_policy_id: Optional[str] = None
    assessment_type: Literal["website", "api", "repository"] = "website"
    engine_config: Dict[str, Any] = Field(default_factory=dict)
    scope_overrides: Dict[str, Any] = Field(default_factory=dict)
    openapi_spec: Optional[Dict[str, Any]] = None
    enabled: bool = True
    max_concurrent_runs: int = Field(default=1, ge=1, le=10)
    timeout_minutes: int = Field(default=60, ge=5, le=480)
    retry_on_failure: bool = False
    max_retries: int = Field(default=3, ge=0, le=10)
    retry_delay_minutes: int = Field(default=15, ge=1, le=1440)
    notify_on_success: bool = False
    notify_on_failure: bool = True
    notification_channels: List[str] = Field(default_factory=list)


class ScheduledAssessmentCreate(ScheduledAssessmentBase):
    project_id: str


class ScheduledAssessmentUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=160)
    description: Optional[str] = None
    cron_expression: Optional[str] = Field(default=None, min_length=1, max_length=100)
    timezone: Optional[str] = Field(default=None, max_length=64)
    asset_id: Optional[str] = None
    scan_policy_id: Optional[str] = None
    assessment_type: Optional[Literal["website", "api", "repository"]] = None
    engine_config: Optional[Dict[str, Any]] = None
    scope_overrides: Optional[Dict[str, Any]] = None
    openapi_spec: Optional[Dict[str, Any]] = None
    enabled: Optional[bool] = None
    max_concurrent_runs: Optional[int] = Field(default=None, ge=1, le=10)
    timeout_minutes: Optional[int] = Field(default=None, ge=5, le=480)
    retry_on_failure: Optional[bool] = None
    max_retries: Optional[int] = Field(default=None, ge=0, le=10)
    retry_delay_minutes: Optional[int] = Field(default=None, ge=1, le=1440)
    notify_on_success: Optional[bool] = None
    notify_on_failure: Optional[bool] = None
    notification_channels: Optional[List[str]] = None


class ScheduledAssessmentOut(ScheduledAssessmentBase):
    id: str
    project_id: str
    created_by_id: str
    last_run_at: Optional[datetime]
    last_run_status: Optional[str]
    last_run_assessment_id: Optional[str]
    next_run_at: Optional[datetime]
    run_count: int
    failure_count: int
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class ScheduledAssessmentRunOut(BaseModel):
    id: str
    scheduled_assessment_id: str
    assessment_id: Optional[str]
    status: str
    trigger_type: str
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    duration_seconds: Optional[float]
    error_message: Optional[str]
    retry_count: int
    findings_summary: Dict[str, Any]
    created_at: datetime

    model_config = {"from_attributes": True}


# --- Asset Discovery ---
class DiscoveredAssetOut(BaseModel):
    id: str
    project_id: str
    created_by_id: str
    discovery_source: str
    discovery_job_id: Optional[str]
    name: str
    asset_type: str
    target: str
    metadata: Dict[str, Any] = Field(validation_alias="discovery_metadata")
    confidence: float
    verified: bool
    verification_notes: str
    status: str
    imported_asset_id: Optional[str]
    discovered_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class DiscoveredAssetImport(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=160)
    asset_type: Optional[Literal["website", "api", "repository", "mobile", "infra"]] = None
    target: Optional[str] = Field(default=None, min_length=1, max_length=512)
    environment: str = "staging"
    authorization_confirmed: bool = False
    authorization_note: str = ""
    scope: Optional[AssetScopeIn] = None


class DiscoveryJobBase(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    description: str = ""
    discovery_sources: List[str] = Field(default_factory=list)
    source_config: Dict[str, Any] = Field(default_factory=dict)
    cron_expression: Optional[str] = Field(default=None, min_length=1, max_length=100)
    timezone: str = Field(default="UTC", max_length=64)
    enabled: bool = True
    max_assets_per_run: int = Field(default=1000, ge=1, le=10000)
    timeout_minutes: int = Field(default=30, ge=5, le=480)
    min_confidence: float = Field(default=0.3, ge=0.0, le=1.0)
    asset_types_filter: List[str] = Field(default_factory=list)


class DiscoveryJobCreate(DiscoveryJobBase):
    project_id: str


class DiscoveryJobUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=160)
    description: Optional[str] = None
    discovery_sources: Optional[List[str]] = None
    source_config: Optional[Dict[str, Any]] = None
    cron_expression: Optional[str] = Field(default=None, min_length=1, max_length=100)
    timezone: Optional[str] = Field(default=None, max_length=64)
    enabled: Optional[bool] = None
    max_assets_per_run: Optional[int] = Field(default=None, ge=1, le=10000)
    timeout_minutes: Optional[int] = Field(default=None, ge=5, le=480)
    min_confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    asset_types_filter: Optional[List[str]] = None


class DiscoveryJobOut(DiscoveryJobBase):
    id: str
    project_id: str
    created_by_id: str
    status: str
    last_run_at: Optional[datetime]
    last_run_status: Optional[str]
    last_run_duration_seconds: Optional[float]
    assets_discovered_last_run: int
    next_run_at: Optional[datetime]
    run_count: int
    failure_count: int
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class DiscoveryJobRunRequest(BaseModel):
    force: bool = False


class DiscoveryStatsOut(BaseModel):
    total_discovered: int
    by_source: Dict[str, int]
    by_type: Dict[str, int]
    by_status: Dict[str, int]
    pending_import: int
    high_confidence: int


# --- Synchronous Asset Discovery Engine (/api/assets/discovery/*) ---
class EngineDiscoverySourceInfo(BaseModel):
    source: EngineDiscoverySource
    name: str
    description: str


class EngineDiscoveryConfig(BaseModel):
    source: EngineDiscoverySource
    config: Dict[str, Any] = Field(default_factory=dict)


class EngineDiscoveryJobCreate(BaseModel):
    project_id: str
    name: str = Field(min_length=1, max_length=160)
    sources: List[EngineDiscoverySource] = Field(default_factory=list)
    configs: Dict[EngineDiscoverySource, Dict[str, Any]] = Field(default_factory=dict)


class EngineDiscoveredAssetOut(BaseModel):
    name: str
    asset_type: str
    target: str
    source: EngineDiscoverySource
    environment: str
    confidence: float
    metadata: Dict[str, Any] = Field(default_factory=dict)
    tags: List[str] = Field(default_factory=list)
    discovered_at: datetime


class EngineDiscoveryJobOut(BaseModel):
    id: str
    project_id: str
    name: str
    sources: List[EngineDiscoverySource]
    status: str
    discovered_assets: List[EngineDiscoveredAssetOut] = Field(default_factory=list)
    errors: List[str] = Field(default_factory=list)
    created_at: datetime
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None


class EngineDiscoveryRunRequest(BaseModel):
    project_id: str
    sources: List[EngineDiscoverySource]
    configs: Dict[EngineDiscoverySource, Dict[str, Any]] = Field(default_factory=dict)


class EngineDiscoveryRunResponse(BaseModel):
    discovered_assets: List[EngineDiscoveredAssetOut]
    total_found: int
    sources_queried: List[EngineDiscoverySource]
    errors: List[str] = Field(default_factory=list)
