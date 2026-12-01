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
    created_at: datetime

    model_config = {"from_attributes": True}


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


# --- Projects ---
class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    description: str = ""
    environment: str = Field(default="development", max_length=64)


class ProjectOut(BaseModel):
    id: str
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
    format: Literal["html", "json", "csv"] = "html"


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
