"""Normalized SQLAlchemy ORM models for CRACK Security Lab."""

from __future__ import annotations

import hashlib
import secrets
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def _uuid() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _generate_api_key() -> str:
    """Generate a secure API key."""
    return f"ck_{secrets.token_urlsafe(32)}"


def _generate_api_key_hash(api_key: str) -> str:
    """Hash an API key for storage."""
    return hashlib.sha256(api_key.encode()).hexdigest()


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    slug: Mapped[str] = mapped_column(String(100), unique=True, nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    domain: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    settings: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False)

    members: Mapped[List["OrganizationMember"]] = relationship(back_populates="organization", cascade="all, delete-orphan")
    teams: Mapped[List["Team"]] = relationship(back_populates="organization", cascade="all, delete-orphan")
    projects: Mapped[List["Project"]] = relationship(back_populates="organization", cascade="all, delete-orphan")
    api_keys: Mapped[List["ApiKey"]] = relationship(back_populates="organization", cascade="all, delete-orphan")
    sso_config: Mapped[Optional["SSOConfiguration"]] = relationship(back_populates="organization", uselist=False, cascade="all, delete-orphan")


class OrganizationMember(Base):
    __tablename__ = "organization_members"
    __table_args__ = (
        UniqueConstraint("organization_id", "user_id", name="uq_org_member"),
        Index("ix_org_members_org_user", "organization_id", "user_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    role: Mapped[str] = mapped_column(String(32), default="member", nullable=False)
    permissions: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    invited_by: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    joined_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    organization: Mapped["Organization"] = relationship(back_populates="members")
    user: Mapped["User"] = relationship(back_populates="organization_memberships", foreign_keys=[user_id])


class Team(Base):
    __tablename__ = "teams"
    __table_args__ = (
        UniqueConstraint("organization_id", "name", name="uq_org_team_name"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="member", nullable=False)
    permissions: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False)

    organization: Mapped["Organization"] = relationship(back_populates="teams")
    members: Mapped[List["TeamMember"]] = relationship(back_populates="team", cascade="all, delete-orphan")


class TeamMember(Base):
    __tablename__ = "team_members"
    __table_args__ = (
        UniqueConstraint("team_id", "user_id", name="uq_team_member"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    team_id: Mapped[str] = mapped_column(ForeignKey("teams.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    role: Mapped[str] = mapped_column(String(32), default="member", nullable=False)
    added_by: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    added_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    team: Mapped["Team"] = relationship(back_populates="members")
    user: Mapped["User"] = relationship(back_populates="team_memberships", foreign_keys=[user_id])


class ApiKey(Base):
    __tablename__ = "api_keys"
    __table_args__ = (
        Index("ix_api_keys_prefix", "key_prefix"),
        Index("ix_api_keys_hash", "key_hash", unique=True),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    key_prefix: Mapped[str] = mapped_column(String(12), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    permissions: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    organization: Mapped["Organization"] = relationship(back_populates="api_keys")


class SSOConfiguration(Base):
    __tablename__ = "sso_configurations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), unique=True, nullable=False, index=True)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    config: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    attribute_mapping: Mapped[Dict[str, str]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False)

    organization: Mapped["Organization"] = relationship(back_populates="sso_config")


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(255), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="owner", nullable=False)
    organization_id: Mapped[Optional[str]] = mapped_column(ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True, index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_sso_user: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    sso_provider: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    sso_subject: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    projects: Mapped[List["Project"]] = relationship(back_populates="owner", cascade="all, delete-orphan")
    organization_memberships: Mapped[List["OrganizationMember"]] = relationship(back_populates="user", foreign_keys=[OrganizationMember.user_id])
    team_memberships: Mapped[List["TeamMember"]] = relationship(back_populates="user", foreign_keys=[TeamMember.user_id])


class Project(Base):
    __tablename__ = "projects"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[Optional[str]] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=True, index=True)
    owner_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    environment: Mapped[str] = mapped_column(String(64), default="development", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    organization: Mapped[Optional["Organization"]] = relationship(back_populates="projects")
    owner: Mapped["User"] = relationship(back_populates="projects")
    assets: Mapped[List["Asset"]] = relationship(back_populates="project", cascade="all, delete-orphan")
    assessments: Mapped[List["Assessment"]] = relationship(back_populates="project", cascade="all, delete-orphan")
    credentials: Mapped[List["CredentialReference"]] = relationship(back_populates="project", cascade="all, delete-orphan")


class Asset(Base):
    __tablename__ = "assets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    asset_type: Mapped[str] = mapped_column(String(48), nullable=False)  # website, api, repository, mobile, infra
    target: Mapped[str] = mapped_column(String(512), nullable=False)
    environment: Mapped[str] = mapped_column(String(64), default="staging", nullable=False)
    authorization_confirmed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    authorization_note: Mapped[str] = mapped_column(Text, default="", nullable=False)
    security_score: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    risk_level: Mapped[str] = mapped_column(String(32), default="unassessed", nullable=False)
    last_assessed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    project: Mapped["Project"] = relationship(back_populates="assets")
    scope: Mapped[Optional["AssetScope"]] = relationship(
        back_populates="asset", uselist=False, cascade="all, delete-orphan"
    )
    assessments: Mapped[List["Assessment"]] = relationship(back_populates="asset", cascade="all, delete-orphan")


class AssetScope(Base):
    __tablename__ = "asset_scopes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    asset_id: Mapped[str] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    allowed_domains: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    allowed_paths: Mapped[List[str]] = mapped_column(JSON, default=lambda: ["/"], nullable=False)
    excluded_paths: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    max_requests: Mapped[int] = mapped_column(Integer, default=30, nullable=False)
    timeout_seconds: Mapped[float] = mapped_column(Float, default=10.0, nullable=False)
    rate_limit_per_second: Mapped[float] = mapped_column(Float, default=5.0, nullable=False)
    allow_redirects_within_scope: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    asset: Mapped["Asset"] = relationship(back_populates="scope")


class Assessment(Base):
    __tablename__ = "assessments"
    __table_args__ = (Index("ix_assessments_asset_status", "asset_id", "status"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True)
    created_by_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    assessment_type: Mapped[str] = mapped_column(String(48), nullable=False)  # website, api, repository
    status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)
    progress_pct: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_requests: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    summary: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    project: Mapped["Project"] = relationship(back_populates="assessments")
    asset: Mapped["Asset"] = relationship(back_populates="assessments")
    findings: Mapped[List["Finding"]] = relationship(back_populates="assessment", cascade="all, delete-orphan")
    reports: Mapped[List["Report"]] = relationship(back_populates="assessment", cascade="all, delete-orphan")


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (Index("ix_findings_assessment_severity", "assessment_id", "severity"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(96), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False)  # critical, high, medium, low, info
    confidence: Mapped[str] = mapped_column(String(24), default="high", nullable=False)
    validation_status: Mapped[str] = mapped_column(String(32), default="Confirmed", nullable=False)
    remediation_status: Mapped[str] = mapped_column(String(32), default="Open", nullable=False)
    affected_component: Mapped[str] = mapped_column(String(512), nullable=False)
    cwe: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    technical_explanation: Mapped[str] = mapped_column(Text, nullable=False)
    reproducible_observation: Mapped[str] = mapped_column(Text, nullable=False)
    potential_impact: Mapped[str] = mapped_column(Text, nullable=False)
    remediation_instructions: Mapped[str] = mapped_column(Text, nullable=False)
    # Compliance framework mappings
    owasp_asvs: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    nist_800_53: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    pci_dss: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    assessment: Mapped["Assessment"] = relationship(back_populates="findings")
    evidence_items: Mapped[List["Evidence"]] = relationship(back_populates="finding", cascade="all, delete-orphan")


class Evidence(Base):
    __tablename__ = "evidence"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    evidence_type: Mapped[str] = mapped_column(String(64), nullable=False)  # http_response, tls_cert, header, code_snippet
    label: Mapped[str] = mapped_column(String(160), nullable=False)
    data: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    finding: Mapped["Finding"] = relationship(back_populates="evidence_items")


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    assessment_id: Mapped[str] = mapped_column(
        ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    format: Mapped[str] = mapped_column(String(16), nullable=False)  # html, json, csv
    content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    assessment: Mapped["Assessment"] = relationship(back_populates="reports")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    action: Mapped[str] = mapped_column(String(96), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(64), nullable=False)
    details: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class ScanPolicy(Base):
    """Reusable scan configuration policies."""
    __tablename__ = "scan_policies"
    __table_args__ = (Index("ix_scan_policies_project", "project_id"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    assessment_type: Mapped[str] = mapped_column(String(48), nullable=False)  # website, api, repository

    # Engine configuration
    engine_config: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    # Scope overrides
    scope_overrides: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    # Rate limiting
    max_requests: Mapped[int] = mapped_column(Integer, default=30, nullable=False)
    timeout_seconds: Mapped[float] = mapped_column(Float, default=10.0, nullable=False)
    rate_limit_per_second: Mapped[float] = mapped_column(Float, default=5.0, nullable=False)

    # Severity thresholds
    min_severity: Mapped[str] = mapped_column(String(24), default="info", nullable=False)
    fail_on_severity: Mapped[Optional[str]] = mapped_column(String(24), nullable=True)

    # Notification settings
    notify_on_completion: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    notify_on_findings: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    notification_channels: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)  # email, webhook, slack

    is_default: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_by_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False)

    project: Mapped["Project"] = relationship()
    created_by: Mapped["User"] = relationship()
    scheduled_assessments: Mapped[List["ScheduledAssessment"]] = relationship(back_populates="scan_policy", cascade="all, delete-orphan")


class ScheduledAssessment(Base):
    """Cron-like scheduled assessment configurations."""
    __tablename__ = "scheduled_assessments"
    __table_args__ = (
        Index("ix_scheduled_assessments_project", "project_id"),
        Index("ix_scheduled_assessments_next_run", "next_run_at"),
        Index("ix_scheduled_assessments_enabled", "enabled"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_id: Mapped[Optional[str]] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), nullable=True, index=True)
    scan_policy_id: Mapped[Optional[str]] = mapped_column(ForeignKey("scan_policies.id", ondelete="SET NULL"), nullable=True, index=True)
    created_by_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)

    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)

    # Cron expression (standard 5-field: minute hour day month weekday)
    cron_expression: Mapped[str] = mapped_column(String(100), nullable=False)
    # Timezone for cron evaluation
    timezone: Mapped[str] = mapped_column(String(64), default="UTC", nullable=False)

    # Assessment configuration (can override scan policy)
    assessment_type: Mapped[str] = mapped_column(String(48), nullable=False)
    engine_config: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    scope_overrides: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    openapi_spec: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)

    # Execution control
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    max_concurrent_runs: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    timeout_minutes: Mapped[int] = mapped_column(Integer, default=60, nullable=False)

    # Retry configuration
    retry_on_failure: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    max_retries: Mapped[int] = mapped_column(Integer, default=3, nullable=False)
    retry_delay_minutes: Mapped[int] = mapped_column(Integer, default=15, nullable=False)

    # Notification settings
    notify_on_success: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    notify_on_failure: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    notification_channels: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)

    # Tracking
    last_run_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_run_status: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    last_run_assessment_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    next_run_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    run_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    failure_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False)

    project: Mapped["Project"] = relationship()
    asset: Mapped[Optional["Asset"]] = relationship()
    scan_policy: Mapped[Optional["ScanPolicy"]] = relationship(back_populates="scheduled_assessments")
    created_by: Mapped["User"] = relationship()
    runs: Mapped[List["ScheduledAssessmentRun"]] = relationship(back_populates="scheduled_assessment", cascade="all, delete-orphan")


class ScheduledAssessmentRun(Base):
    """Individual execution records for scheduled assessments."""
    __tablename__ = "scheduled_assessment_runs"
    __table_args__ = (
        Index("ix_scheduled_runs_scheduled_status", "scheduled_assessment_id", "status"),
        Index("ix_scheduled_runs_started", "started_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scheduled_assessment_id: Mapped[str] = mapped_column(ForeignKey("scheduled_assessments.id", ondelete="CASCADE"), nullable=False, index=True)
    assessment_id: Mapped[Optional[str]] = mapped_column(ForeignKey("assessments.id", ondelete="SET NULL"), nullable=True, index=True)

    status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)  # pending, running, completed, failed, cancelled
    trigger_type: Mapped[str] = mapped_column(String(32), default="cron", nullable=False)  # cron, manual, retry

    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_seconds: Mapped[Optional[float]] = mapped_column(Float, nullable=True)

    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    retry_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    # Summary of findings
    findings_summary: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    scheduled_assessment: Mapped["ScheduledAssessment"] = relationship(back_populates="runs")
    assessment: Mapped[Optional["Assessment"]] = relationship()


class DiscoveredAsset(Base):
    """Assets discovered through auto-discovery sources."""
    __tablename__ = "discovered_assets"
    __table_args__ = (
        Index("ix_discovered_assets_project", "project_id"),
        Index("ix_discovered_assets_source", "discovery_source"),
        Index("ix_discovered_assets_status", "status"),
        Index("ix_discovered_assets_target", "target"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    created_by_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)

    # Discovery metadata
    discovery_source: Mapped[str] = mapped_column(String(64), nullable=False)  # dns, subdomain_enum, cloud_aws, cloud_gcp, cloud_azure, github, gitlab, manual
    discovery_job_id: Mapped[Optional[str]] = mapped_column(ForeignKey("discovery_jobs.id", ondelete="SET NULL"), nullable=True, index=True)

    # Asset identification
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    asset_type: Mapped[str] = mapped_column(String(48), nullable=False)  # website, api, repository, mobile, infra
    target: Mapped[str] = mapped_column(String(512), nullable=False)  # URL, IP, domain, repo URL

    # Additional metadata from discovery (column kept as "metadata" to preserve DB schema)
    discovery_metadata: Mapped[Dict[str, Any]] = mapped_column("metadata", JSON, default=dict, nullable=False)
    # e.g., for DNS: {"subdomain": "api.example.com", "ip": "1.2.3.4", "record_type": "A"}
    # e.g., for cloud: {"provider": "aws", "region": "us-east-1", "service": "ec2", "instance_id": "i-123"}
    # e.g., for git: {"provider": "github", "org": "myorg", "repo": "myrepo", "default_branch": "main"}

    # Confidence and verification
    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)  # 0.0 to 1.0
    verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    verification_notes: Mapped[str] = mapped_column(Text, default="", nullable=False)

    # Status: discovered, imported, ignored, failed_import
    status: Mapped[str] = mapped_column(String(32), default="discovered", nullable=False)

    # Link to imported asset
    imported_asset_id: Mapped[Optional[str]] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True)

    discovered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False)

    project: Mapped["Project"] = relationship()
    created_by: Mapped["User"] = relationship()
    imported_asset: Mapped[Optional["Asset"]] = relationship()


class DiscoveryJob(Base):
    """Auto-discovery job configurations and execution records."""
    __tablename__ = "discovery_jobs"
    __table_args__ = (
        Index("ix_discovery_jobs_project", "project_id"),
        Index("ix_discovery_jobs_status", "status"),
        Index("ix_discovery_jobs_schedule", "enabled", "next_run_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    created_by_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)

    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)

    # Source configuration
    discovery_sources: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)  # list of source types
    source_config: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    # e.g., for DNS: {"domains": ["example.com"], "wordlist": "subdomains-top1000.txt", "recursive": true}
    # e.g., for cloud: {"provider": "aws", "regions": ["us-east-1"], "services": ["ec2", "lambda", "apigateway"]}
    # e.g., for git: {"provider": "github", "organizations": ["myorg"], "include_forks": false}

    # Cron scheduling (optional)
    cron_expression: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    timezone: Mapped[str] = mapped_column(String(64), default="UTC", nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    # Execution control
    max_assets_per_run: Mapped[int] = mapped_column(Integer, default=1000, nullable=False)
    timeout_minutes: Mapped[int] = mapped_column(Integer, default=30, nullable=False)

    # Filtering
    min_confidence: Mapped[float] = mapped_column(Float, default=0.3, nullable=False)
    asset_types_filter: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)  # empty = all

    # Tracking
    status: Mapped[str] = mapped_column(String(32), default="idle", nullable=False)  # idle, running, completed, failed
    last_run_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_run_status: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    last_run_duration_seconds: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    assets_discovered_last_run: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    next_run_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    run_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    failure_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False)

    project: Mapped["Project"] = relationship()
    created_by: Mapped["User"] = relationship()
    discovered_assets: Mapped[List["DiscoveredAsset"]] = relationship(backref="discovery_job", cascade="all, delete-orphan")


class NotificationConfig(Base):
    """User-defined notification configuration."""
    __tablename__ = "notification_configs"
    __table_args__ = (
        Index("ix_notification_configs_user_channel", "user_id", "channel"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    channel: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    config: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    events: Mapped[List[str]] = mapped_column(JSON, default=list, nullable=False)
    min_severity: Mapped[str] = mapped_column(String(24), default="info", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False)

    user: Mapped["User"] = relationship(backref="notification_configs")


class NotificationLog(Base):
    """Log of sent notifications for audit and debugging."""
    __tablename__ = "notification_logs"
    __table_args__ = (
        Index("ix_notification_logs_user_created", "user_id", "created_at"),
        Index("ix_notification_logs_event_status", "event", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[Optional[str]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    config_id: Mapped[Optional[str]] = mapped_column(ForeignKey("notification_configs.id", ondelete="SET NULL"), nullable=True, index=True)
    channel: Mapped[str] = mapped_column(String(32), nullable=False)
    event: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(24), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    payload: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    response: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class CredentialReference(Base):
    """Reference to a secret stored in external secret management system."""
    __tablename__ = "credential_references"
    __table_args__ = (
        Index("ix_credential_references_project_name", "project_id", "name", unique=True),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    secret_provider: Mapped[str] = mapped_column(String(48), nullable=False)
    secret_name: Mapped[str] = mapped_column(String(256), nullable=False)
    secret_version: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    secret_type: Mapped[str] = mapped_column(String(48), default="generic", nullable=False)
    tags: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow, nullable=False)
    last_resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_resolve_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    project: Mapped["Project"] = relationship(back_populates="credentials")
