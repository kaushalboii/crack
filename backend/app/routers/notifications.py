"""Notification configuration management endpoints (/api/notifications)."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field, HttpUrl
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User
from app.notifications import (
    NotificationChannel,
    NotificationConfig,
    NotificationEvent,
    NotificationLog,
    NotificationSeverity,
    EmailConfig,
    SlackConfig,
    WebhookConfig,
    PagerDutyConfig,
)
from app.security import get_current_user

router = APIRouter(prefix="/notifications", tags=["notifications"])


# --- Request/Response Schemas ---

class NotificationConfigBase(BaseModel):
    channel: NotificationChannel
    name: str = Field(min_length=1, max_length=160)
    config: dict
    events: List[NotificationEvent] = Field(default_factory=list)
    min_severity: NotificationSeverity = NotificationSeverity.INFO
    enabled: bool = True


class NotificationConfigCreate(NotificationConfigBase):
    pass


class NotificationConfigUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=160)
    config: Optional[dict] = None
    events: Optional[List[NotificationEvent]] = None
    min_severity: Optional[NotificationSeverity] = None
    enabled: Optional[bool] = None


class NotificationConfigOut(NotificationConfigBase):
    id: str
    user_id: str
    created_at: str
    updated_at: str

    model_config = {"from_attributes": True}


class NotificationLogOut(BaseModel):
    id: str
    user_id: Optional[str]
    config_id: Optional[str]
    channel: str
    event: str
    severity: str
    status: str
    payload: dict
    response: Optional[str]
    error_message: Optional[str]
    created_at: str

    model_config = {"from_attributes": True}


class TestNotificationRequest(BaseModel):
    channel: NotificationChannel
    config: dict
    event: NotificationEvent = NotificationEvent.ASSESSMENT_COMPLETED
    severity: NotificationSeverity = NotificationSeverity.INFO
    title: str = "Test Notification"
    message: str = "This is a test notification from CRACK Security Lab"
    assessment_id: Optional[str] = None
    project_id: Optional[str] = None
    asset_id: Optional[str] = None
    finding_id: Optional[str] = None
    details: dict = Field(default_factory=dict)
    links: dict = Field(default_factory=dict)


class TestNotificationResponse(BaseModel):
    success: bool
    response: Optional[str] = None
    error: Optional[str] = None


# --- Channel Config Validation Schemas ---

class ChannelConfigSchema(BaseModel):
    channel: NotificationChannel
    config_schema: dict
    example: dict


CHANNEL_CONFIG_SCHEMAS = {
    NotificationChannel.SLACK: ChannelConfigSchema(
        channel=NotificationChannel.SLACK,
        config_schema=SlackConfig.model_json_schema(),
        example={
            "webhook_url": "https://hooks.slack.com/services/XXX/YYY/ZZZ",
            "channel": "#security-alerts",
            "username": "CRACK Security Lab",
            "icon_emoji": ":shield:",
        },
    ),
    NotificationChannel.EMAIL: ChannelConfigSchema(
        channel=NotificationChannel.EMAIL,
        config_schema=EmailConfig.model_json_schema(),
        example={
            "smtp_host": "smtp.gmail.com",
            "smtp_port": 587,
            "smtp_user": "alerts@example.com",
            "smtp_password": "app-password",
            "from_email": "alerts@example.com",
            "from_name": "CRACK Security Lab",
            "use_tls": True,
            "to_emails": ["security@example.com", "devops@example.com"],
        },
    ),
    NotificationChannel.WEBHOOK: ChannelConfigSchema(
        channel=NotificationChannel.WEBHOOK,
        config_schema=WebhookConfig.model_json_schema(),
        example={
            "url": "https://example.com/webhook/crack",
            "headers": {"Authorization": "Bearer token"},
            "secret": "webhook-secret-key",
            "timeout_seconds": 10,
        },
    ),
    NotificationChannel.PAGERDUTY: ChannelConfigSchema(
        channel=NotificationChannel.PAGERDUTY,
        config_schema=PagerDutyConfig.model_json_schema(),
        example={
            "integration_key": "xxx...xxx",
            "source": "CRACK Security Lab",
            "severity": "critical",
            "component": "web-app",
            "group": "security",
            "class_": "vulnerability",
        },
    ),
}


# --- Endpoints ---

@router.get("/channels", response_model=List[ChannelConfigSchema])
def list_channel_schemas() -> List[ChannelConfigSchema]:
    """Get configuration schemas for all supported notification channels."""
    return list(CHANNEL_CONFIG_SCHEMAS.values())


@router.get("/channels/{channel}", response_model=ChannelConfigSchema)
def get_channel_schema(channel: NotificationChannel) -> ChannelConfigSchema:
    """Get configuration schema for a specific notification channel."""
    if channel not in CHANNEL_CONFIG_SCHEMAS:
        raise HTTPException(status_code=404, detail=f"Unknown channel: {channel}")
    return CHANNEL_CONFIG_SCHEMAS[channel]


@router.get("/events", response_model=List[NotificationEvent])
def list_events() -> List[NotificationEvent]:
    """Get all supported notification events."""
    return list(NotificationEvent)


@router.get("/severities", response_model=List[NotificationSeverity])
def list_severities() -> List[NotificationSeverity]:
    """Get all notification severity levels."""
    return list(NotificationSeverity)


@router.post("", response_model=NotificationConfigOut, status_code=status.HTTP_201_CREATED)
def create_notification_config(
    payload: NotificationConfigCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> NotificationConfigOut:
    """Create a new notification configuration."""
    # Validate channel-specific config
    _validate_channel_config(payload.channel, payload.config)

    config = NotificationConfig(
        user_id=current_user.id,
        channel=payload.channel.value,
        name=payload.name,
        config=payload.config,
        events=[e.value for e in payload.events],
        min_severity=payload.min_severity.value,
        enabled=payload.enabled,
    )
    db.add(config)
    db.commit()
    db.refresh(config)
    return NotificationConfigOut.model_validate(config)


@router.get("", response_model=List[NotificationConfigOut])
def list_notification_configs(
    channel: Optional[NotificationChannel] = Query(default=None),
    enabled: Optional[bool] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[NotificationConfigOut]:
    """List user's notification configurations."""
    query = db.query(NotificationConfig).filter(NotificationConfig.user_id == current_user.id)
    if channel:
        query = query.filter(NotificationConfig.channel == channel.value)
    if enabled is not None:
        query = query.filter(NotificationConfig.enabled == enabled)
    configs = query.order_by(NotificationConfig.created_at.desc()).all()
    return [NotificationConfigOut.model_validate(c) for c in configs]


@router.get("/{config_id}", response_model=NotificationConfigOut)
def get_notification_config(
    config_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> NotificationConfigOut:
    """Get a specific notification configuration."""
    config = db.query(NotificationConfig).filter(
        NotificationConfig.id == config_id,
        NotificationConfig.user_id == current_user.id,
    ).first()
    if not config:
        raise HTTPException(status_code=404, detail="Notification configuration not found")
    return NotificationConfigOut.model_validate(config)


@router.patch("/{config_id}", response_model=NotificationConfigOut)
def update_notification_config(
    config_id: str,
    payload: NotificationConfigUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> NotificationConfigOut:
    """Update a notification configuration."""
    config = db.query(NotificationConfig).filter(
        NotificationConfig.id == config_id,
        NotificationConfig.user_id == current_user.id,
    ).first()
    if not config:
        raise HTTPException(status_code=404, detail="Notification configuration not found")

    if payload.name is not None:
        config.name = payload.name
    if payload.config is not None:
        _validate_channel_config(NotificationChannel(config.channel), payload.config)
        config.config = payload.config
    if payload.events is not None:
        config.events = [e.value for e in payload.events]
    if payload.min_severity is not None:
        config.min_severity = payload.min_severity.value
    if payload.enabled is not None:
        config.enabled = payload.enabled

    db.commit()
    db.refresh(config)
    return NotificationConfigOut.model_validate(config)


@router.delete("/{config_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_notification_config(
    config_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> None:
    """Delete a notification configuration."""
    config = db.query(NotificationConfig).filter(
        NotificationConfig.id == config_id,
        NotificationConfig.user_id == current_user.id,
    ).first()
    if not config:
        raise HTTPException(status_code=404, detail="Notification configuration not found")
    db.delete(config)
    db.commit()


@router.get("/{config_id}/logs", response_model=List[NotificationLogOut])
def list_notification_logs(
    config_id: str,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> List[NotificationLogOut]:
    """Get notification delivery logs for a configuration."""
    # Verify config ownership
    config = db.query(NotificationConfig).filter(
        NotificationConfig.id == config_id,
        NotificationConfig.user_id == current_user.id,
    ).first()
    if not config:
        raise HTTPException(status_code=404, detail="Notification configuration not found")

    logs = db.query(NotificationLog).filter(
        NotificationLog.config_id == config_id
    ).order_by(NotificationLog.created_at.desc()).offset(offset).limit(limit).all()
    return [NotificationLogOut.model_validate(log) for log in logs]


@router.post("/test", response_model=TestNotificationResponse)
async def test_notification(
    payload: TestNotificationRequest,
    current_user: User = Depends(get_current_user),
) -> TestNotificationResponse:
    """Send a test notification to verify configuration."""
    from app.notifications import (
        HANDLERS,
        NotificationPayload,
        send_notification,
    )
    from app.database import SessionLocal

    handler = HANDLERS.get(payload.channel)
    if not handler:
        return TestNotificationResponse(success=False, error=f"No handler for channel: {payload.channel}")

    notification_payload = NotificationPayload(
        event=payload.event,
        severity=payload.severity,
        title=payload.title,
        message=payload.message,
        assessment_id=payload.assessment_id,
        project_id=payload.project_id,
        asset_id=payload.asset_id,
        finding_id=payload.finding_id,
        details=payload.details,
        links=payload.links,
    )

    # For test, we don't need a real config_id, just send directly
    success, response, error = await handler.send(payload.config, notification_payload)

    return TestNotificationResponse(success=success, response=response, error=error)


def _validate_channel_config(channel: NotificationChannel, config: dict) -> None:
    """Validate channel-specific configuration."""
    try:
        if channel == NotificationChannel.SLACK:
            SlackConfig(**config)
        elif channel == NotificationChannel.EMAIL:
            EmailConfig(**config)
        elif channel == NotificationChannel.WEBHOOK:
            WebhookConfig(**config)
        elif channel == NotificationChannel.PAGERDUTY:
            PagerDutyConfig(**config)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid {channel.value} config: {e}")