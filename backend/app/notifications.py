"""Notification system for CRACK Security Lab - Slack, Email, Webhooks, PagerDuty."""

from __future__ import annotations

import json
import smtplib
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from enum import Enum
from typing import Any, Dict, List, Optional

import httpx
from pydantic import BaseModel, Field, HttpUrl, field_validator

from app.config import get_settings
from app.models import Assessment, Finding, NotificationConfig, NotificationLog
from app.security import record_audit_log


class NotificationChannel(str, Enum):
    """Supported notification channels."""
    SLACK = "slack"
    EMAIL = "email"
    WEBHOOK = "webhook"
    PAGERDUTY = "pagerduty"


class NotificationEvent(str, Enum):
    """Events that trigger notifications."""
    ASSESSMENT_COMPLETED = "assessment.completed"
    ASSESSMENT_FAILED = "assessment.failed"
    ASSESSMENT_CANCELLED = "assessment.cancelled"
    CRITICAL_FINDING = "finding.critical"
    HIGH_FINDING = "finding.high"
    SCAN_STARTED = "assessment.started"


class NotificationSeverity(str, Enum):
    """Notification severity levels."""
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


# Pydantic schemas for notification configs
class SlackConfig(BaseModel):
    webhook_url: HttpUrl
    channel: Optional[str] = None
    username: str = "CRACK Security Lab"
    icon_emoji: str = ":shield:"

    @field_validator("webhook_url")
    @classmethod
    def validate_webhook(cls, v):
        if not str(v).startswith("https://hooks.slack.com/"):
            raise ValueError("Invalid Slack webhook URL")
        return v


class EmailConfig(BaseModel):
    smtp_host: str
    smtp_port: int = 587
    smtp_user: str
    smtp_password: str
    from_email: str
    from_name: str = "CRACK Security Lab"
    use_tls: bool = True
    to_emails: List[str] = Field(default_factory=list)


class WebhookConfig(BaseModel):
    url: HttpUrl
    headers: Dict[str, str] = Field(default_factory=dict)
    secret: Optional[str] = None
    timeout_seconds: int = 10


class PagerDutyConfig(BaseModel):
    integration_key: str
    source: str = "CRACK Security Lab"
    severity: str = "critical"  # critical, error, warning, info
    component: Optional[str] = None
    group: Optional[str] = None
    class_: Optional[str] = None

    @field_validator("severity")
    @classmethod
    def validate_severity(cls, v):
        allowed = {"critical", "error", "warning", "info"}
        if v not in allowed:
            raise ValueError(f"Severity must be one of: {allowed}")
        return v


class NotificationPayload(BaseModel):
    """Standardized notification payload."""
    event: NotificationEvent
    severity: NotificationSeverity
    title: str
    message: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    assessment_id: Optional[str] = None
    project_id: Optional[str] = None
    asset_id: Optional[str] = None
    finding_id: Optional[str] = None
    details: Dict[str, Any] = Field(default_factory=dict)
    links: Dict[str, str] = Field(default_factory=dict)


# Abstract notification handler
class NotificationHandler(ABC):
    """Base class for notification handlers."""

    @property
    @abstractmethod
    def channel(self) -> NotificationChannel:
        pass

    @abstractmethod
    async def send(self, config: Dict[str, Any], payload: NotificationPayload) -> tuple[bool, Optional[str], Optional[str]]:
        """
        Send a notification.
        Returns: (success, response_text, error_message)
        """
        pass


class SlackHandler(NotificationHandler):
    """Slack webhook notification handler."""

    @property
    def channel(self) -> NotificationChannel:
        return NotificationChannel.SLACK

    async def send(self, config: Dict[str, Any], payload: NotificationPayload) -> tuple[bool, Optional[str], Optional[str]]:
        try:
            slack_config = SlackConfig(**config)
        except Exception as e:
            return False, None, f"Invalid Slack config: {e}"

        severity_colors = {
            NotificationSeverity.INFO: "#36a64f",
            NotificationSeverity.WARNING: "#ffaa00",
            NotificationSeverity.CRITICAL: "#ff0000",
        }

        severity_emoji = {
            NotificationSeverity.INFO: ":information_source:",
            NotificationSeverity.WARNING: ":warning:",
            NotificationSeverity.CRITICAL: ":rotating_light:",
        }

        color = severity_colors.get(payload.severity, "#36a64f")
        emoji = severity_emoji.get(payload.severity, ":information_source:")

        fields = [
            {"title": "Event", "value": payload.event.value, "short": True},
            {"title": "Severity", "value": payload.severity.value.upper(), "short": True},
        ]

        if payload.assessment_id:
            fields.append({"title": "Assessment ID", "value": payload.assessment_id[:8], "short": True})
        if payload.asset_id:
            fields.append({"title": "Asset ID", "value": payload.asset_id[:8], "short": True})
        if payload.finding_id:
            fields.append({"title": "Finding ID", "value": payload.finding_id[:8], "short": True})

        for key, value in payload.details.items():
            if isinstance(value, (str, int, float)):
                fields.append({"title": key.replace("_", " ").title(), "value": str(value), "short": True})

        attachment = {
            "color": color,
            "title": f"{emoji} {payload.title}",
            "text": payload.message,
            "fields": fields,
            "ts": int(payload.timestamp.timestamp()),
            "footer": "CRACK Security Lab",
        }

        if payload.links:
            attachment["actions"] = [
                {"type": "button", "text": k.replace("_", " ").title(), "url": v, "style": "primary"}
                for k, v in payload.links.items()
            ]

        message = {
            "username": slack_config.username,
            "icon_emoji": slack_config.icon_emoji,
            "attachments": [attachment],
        }

        if slack_config.channel:
            message["channel"] = slack_config.channel

        async with httpx.AsyncClient(timeout=10.0) as client:
            try:
                response = await client.post(str(slack_config.webhook_url), json=message)
                response.raise_for_status()
                return True, response.text, None
            except httpx.HTTPError as e:
                return False, None, f"Slack webhook error: {e}"
            except Exception as e:
                return False, None, f"Slack send error: {e}"


class EmailHandler(NotificationHandler):
    """Email notification handler."""

    @property
    def channel(self) -> NotificationChannel:
        return NotificationChannel.EMAIL

    async def send(self, config: Dict[str, Any], payload: NotificationPayload) -> tuple[bool, Optional[str], Optional[str]]:
        try:
            email_config = EmailConfig(**config)
        except Exception as e:
            return False, None, f"Invalid Email config: {e}"

        if not email_config.to_emails:
            return False, None, "No recipient emails configured"

        severity_labels = {
            NotificationSeverity.INFO: "Info",
            NotificationSeverity.WARNING: "Warning",
            NotificationSeverity.CRITICAL: "CRITICAL",
        }

        severity_label = severity_labels.get(payload.severity, "Info")

        subject = f"[CRACK] {severity_label}: {payload.title}"

        html_body = f"""
        <html>
        <body style="font-family: Arial, sans-serif; line-height: 1.6; color: #333;">
            <div style="max-width: 600px; margin: 0 auto; padding: 20px;">
                <div style="background: #1a1a2e; color: white; padding: 20px; border-radius: 8px 8px 0 0;">
                    <h1 style="margin: 0; font-size: 24px;">{payload.title}</h1>
                    <p style="margin: 10px 0 0; opacity: 0.8;">CRACK Security Lab</p>
                </div>
                <div style="background: #f8f9fa; padding: 20px; border-radius: 0 0 8px 8px; border: 1px solid #dee2e6; border-top: none;">
                    <p style="font-size: 16px;">{payload.message}</p>

                    <table style="width: 100%; border-collapse: collapse; margin-top: 20px;">
                        <tr>
                            <td style="padding: 8px; background: #e9ecef; font-weight: bold; width: 30%;">Event</td>
                            <td style="padding: 8px;">{payload.event.value}</td>
                        </tr>
                        <tr>
                            <td style="padding: 8px; background: #e9ecef; font-weight: bold;">Severity</td>
                            <td style="padding: 8px;"><strong style="color: {'#dc3545' if payload.severity == NotificationSeverity.CRITICAL else '#ffc107' if payload.severity == NotificationSeverity.WARNING else '#28a745'};">{payload.severity.value.upper()}</strong></td>
                        </tr>
                        <tr>
                            <td style="padding: 8px; background: #e9ecef; font-weight: bold;">Timestamp</td>
                            <td style="padding: 8px;">{payload.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC')}</td>
                        </tr>
        """

        if payload.assessment_id:
            html_body += f"""
                        <tr>
                            <td style="padding: 8px; background: #e9ecef; font-weight: bold;">Assessment ID</td>
                            <td style="padding: 8px; font-family: monospace;">{payload.assessment_id}</td>
                        </tr>
            """
        if payload.asset_id:
            html_body += f"""
                        <tr>
                            <td style="padding: 8px; background: #e9ecef; font-weight: bold;">Asset ID</td>
                            <td style="padding: 8px; font-family: monospace;">{payload.asset_id}</td>
                        </tr>
            """
        if payload.finding_id:
            html_body += f"""
                        <tr>
                            <td style="padding: 8px; background: #e9ecef; font-weight: bold;">Finding ID</td>
                            <td style="padding: 8px; font-family: monospace;">{payload.finding_id}</td>
                        </tr>
            """

        for key, value in payload.details.items():
            if isinstance(value, (str, int, float, bool)):
                html_body += f"""
                        <tr>
                            <td style="padding: 8px; background: #e9ecef; font-weight: bold;">{key.replace('_', ' ').title()}</td>
                            <td style="padding: 8px;">{value}</td>
                        </tr>
                """

        html_body += """
                    </table>
        """

        if payload.links:
            html_body += '<div style="margin-top: 20px;">'
            for key, url in payload.links.items():
                html_body += f'<a href="{url}" style="display: inline-block; margin-right: 10px; padding: 10px 20px; background: #007bff; color: white; text-decoration: none; border-radius: 4px;">{key.replace("_", " ").title()}</a>'
            html_body += '</div>'

        html_body += """
                </div>
            </div>
        </body>
        </html>
        """

        text_body = f"""
{payload.title}
{'=' * len(payload.title)}

{payload.message}

Event: {payload.event.value}
Severity: {payload.severity.value.upper()}
Timestamp: {payload.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC')}
"""

        if payload.assessment_id:
            text_body += f"Assessment ID: {payload.assessment_id}\n"
        if payload.asset_id:
            text_body += f"Asset ID: {payload.asset_id}\n"
        if payload.finding_id:
            text_body += f"Finding ID: {payload.finding_id}\n"

        for key, value in payload.details.items():
            if isinstance(value, (str, int, float, bool)):
                text_body += f"{key.replace('_', ' ').title()}: {value}\n"

        if payload.links:
            text_body += "\nLinks:\n"
            for key, url in payload.links.items():
                text_body += f"  {key.replace('_', ' ').title()}: {url}\n"

        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = f"{email_config.from_name} <{email_config.from_email}>"
        msg["To"] = ", ".join(email_config.to_emails)

        msg.attach(MIMEText(text_body, "plain"))
        msg.attach(MIMEText(html_body, "html"))

        try:
            if email_config.use_tls:
                server = smtplib.SMTP(email_config.smtp_host, email_config.smtp_port)
                server.starttls()
            else:
                server = smtplib.SMTP_SSL(email_config.smtp_host, email_config.smtp_port)

            server.login(email_config.smtp_user, email_config.smtp_password)
            server.send_message(msg)
            server.quit()
            return True, "Email sent successfully", None
        except smtplib.SMTPException as e:
            return False, None, f"SMTP error: {e}"
        except Exception as e:
            return False, None, f"Email send error: {e}"


class WebhookHandler(NotificationHandler):
    """Generic webhook notification handler."""

    @property
    def channel(self) -> NotificationChannel:
        return NotificationChannel.WEBHOOK

    async def send(self, config: Dict[str, Any], payload: NotificationPayload) -> tuple[bool, Optional[str], Optional[str]]:
        try:
            webhook_config = WebhookConfig(**config)
        except Exception as e:
            return False, None, f"Invalid Webhook config: {e}"

        webhook_payload = {
            "event": payload.event.value,
            "severity": payload.severity.value,
            "title": payload.title,
            "message": payload.message,
            "timestamp": payload.timestamp.isoformat(),
            "assessment_id": payload.assessment_id,
            "project_id": payload.project_id,
            "asset_id": payload.asset_id,
            "finding_id": payload.finding_id,
            "details": payload.details,
            "links": payload.links,
        }

        headers = {
            "Content-Type": "application/json",
            "User-Agent": "CRACK-Security-Lab/1.0",
            **webhook_config.headers,
        }

        if webhook_config.secret:
            import hmac
            import hashlib
            signature = hmac.new(
                webhook_config.secret.encode(),
                json.dumps(webhook_payload).encode(),
                hashlib.sha256
            ).hexdigest()
            headers["X-CRACK-Signature"] = f"sha256={signature}"

        async with httpx.AsyncClient(timeout=webhook_config.timeout_seconds) as client:
            try:
                response = await client.post(str(webhook_config.url), json=webhook_payload, headers=headers)
                response.raise_for_status()
                return True, response.text, None
            except httpx.HTTPError as e:
                return False, None, f"Webhook error: {e}"
            except Exception as e:
                return False, None, f"Webhook send error: {e}"


class PagerDutyHandler(NotificationHandler):
    """PagerDuty Events API v2 notification handler."""

    @property
    def channel(self) -> NotificationChannel:
        return NotificationChannel.PAGERDUTY

    async def send(self, config: Dict[str, Any], payload: NotificationPayload) -> tuple[bool, Optional[str], Optional[str]]:
        try:
            pd_config = PagerDutyConfig(**config)
        except Exception as e:
            return False, None, f"Invalid PagerDuty config: {e}"

        # Map our severity to PagerDuty severity
        severity_map = {
            NotificationSeverity.INFO: "info",
            NotificationSeverity.WARNING: "warning",
            NotificationSeverity.CRITICAL: "critical",
        }

        pd_severity = severity_map.get(payload.severity, pd_config.severity)

        # Create a unique dedup key for this event
        dedup_key = f"crack-{payload.event.value}-{payload.assessment_id or payload.finding_id or 'unknown'}"

        event_payload = {
            "routing_key": pd_config.integration_key,
            "event_action": "trigger",
            "dedup_key": dedup_key,
            "payload": {
                "summary": payload.title,
                "source": pd_config.source,
                "severity": pd_severity,
                "timestamp": payload.timestamp.isoformat(),
                "custom_details": {
                    "message": payload.message,
                    "event": payload.event.value,
                    "assessment_id": payload.assessment_id,
                    "project_id": payload.project_id,
                    "asset_id": payload.asset_id,
                    "finding_id": payload.finding_id,
                    **payload.details,
                },
            },
        }

        if pd_config.component:
            event_payload["payload"]["component"] = pd_config.component
        if pd_config.group:
            event_payload["payload"]["group"] = pd_config.group
        if pd_config.class_:
            event_payload["payload"]["class"] = pd_config.class_

        if payload.links:
            event_payload["payload"]["custom_details"]["links"] = payload.links

        async with httpx.AsyncClient(timeout=10.0) as client:
            try:
                response = await client.post(
                    "https://events.pagerduty.com/v2/enqueue",
                    json=event_payload,
                    headers={"Content-Type": "application/json"},
                )
                response.raise_for_status()
                return True, response.text, None
            except httpx.HTTPError as e:
                return False, None, f"PagerDuty error: {e}"
            except Exception as e:
                return False, None, f"PagerDuty send error: {e}"


# Handler registry
HANDLERS = {
    NotificationChannel.SLACK: SlackHandler(),
    NotificationChannel.EMAIL: EmailHandler(),
    NotificationChannel.WEBHOOK: WebhookHandler(),
    NotificationChannel.PAGERDUTY: PagerDutyHandler(),
}


async def send_notification(
    db_session,
    user_id: str,
    config: NotificationConfig,
    payload: NotificationPayload,
) -> None:
    """Send a notification using the configured handler and log the result."""
    handler = HANDLERS.get(NotificationChannel(config.channel))
    if not handler:
        log = NotificationLog(
            user_id=user_id,
            config_id=config.id,
            channel=config.channel,
            event=payload.event.value,
            severity=payload.severity.value,
            status="skipped",
            payload=payload.dict(),
            error_message=f"No handler for channel: {config.channel}",
        )
        db_session.add(log)
        db_session.commit()
        return

    success, response, error = await handler.send(config.config, payload)

    log = NotificationLog(
        user_id=user_id,
        config_id=config.id,
        channel=config.channel,
        event=payload.event.value,
        severity=payload.severity.value,
        status="sent" if success else "failed",
        payload=payload.dict(),
        response=response,
        error_message=error,
    )
    db_session.add(log)
    db_session.commit()


async def notify_assessment_completed(
    db_session,
    assessment: Assessment,
    findings: List[Finding],
) -> None:
    """Send notifications for completed assessment."""
    from app.models import User, Asset, Project

    asset = db_session.get(Asset, assessment.asset_id)
    if not asset:
        return

    project = db_session.get(Project, asset.project_id)
    if not project:
        return

    user = db_session.get(User, project.owner_id)
    if not user:
        return

    # Get user's notification configs for this event (portable across SQLite & PostgreSQL)
    configs = [
        c
        for c in db_session.query(NotificationConfig).filter(
            NotificationConfig.user_id == user.id,
            NotificationConfig.enabled == True,  # noqa: E712
        ).all()
        if NotificationEvent.ASSESSMENT_COMPLETED.value in (c.events or [])
    ]

    critical_findings = [f for f in findings if f.severity == "critical"]
    high_findings = [f for f in findings if f.severity == "high"]
    total_findings = len(findings)

    severity = NotificationSeverity.INFO
    if critical_findings:
        severity = NotificationSeverity.CRITICAL
    elif high_findings:
        severity = NotificationSeverity.WARNING

    payload = NotificationPayload(
        event=NotificationEvent.ASSESSMENT_COMPLETED,
        severity=severity,
        title=f"Assessment Completed: {asset.name}",
        message=f"Security assessment for {asset.name} ({asset.target}) has completed with {total_findings} findings ({len(critical_findings)} critical, {len(high_findings)} high).",
        assessment_id=assessment.id,
        project_id=project.id,
        asset_id=asset.id,
        details={
            "total_findings": total_findings,
            "critical_count": len(critical_findings),
            "high_count": len(high_findings),
            "medium_count": len([f for f in findings if f.severity == "medium"]),
            "low_count": len([f for f in findings if f.severity == "low"]),
            "info_count": len([f for f in findings if f.severity == "info"]),
            "security_score": assessment.summary.get("security_score", 0),
            "risk_level": asset.risk_level,
        },
        links={
            "view_assessment": f"/assessments/{assessment.id}",
            "view_report": f"/assessments/{assessment.id}/report",
        },
    )

    for config in configs:
        # Check minimum severity filter
        min_sev = NotificationSeverity(config.min_severity)
        severity_order = [NotificationSeverity.INFO, NotificationSeverity.WARNING, NotificationSeverity.CRITICAL]
        if severity_order.index(payload.severity) < severity_order.index(min_sev):
            continue
        await send_notification(db_session, user.id, config, payload)


async def notify_assessment_failed(
    db_session,
    assessment: Assessment,
    error: str,
) -> None:
    """Send notifications for failed assessment."""
    from app.models import User, Asset, Project

    asset = db_session.get(Asset, assessment.asset_id)
    if not asset:
        return

    project = db_session.get(Project, asset.project_id)
    if not project:
        return

    user = db_session.get(User, project.owner_id)
    if not user:
        return

    configs = db_session.query(NotificationConfig).filter(
        NotificationConfig.user_id == user.id,
        NotificationConfig.enabled == True,
        NotificationConfig.events.contains([NotificationEvent.ASSESSMENT_FAILED.value]),
    ).all()

    payload = NotificationPayload(
        event=NotificationEvent.ASSESSMENT_FAILED,
        severity=NotificationSeverity.CRITICAL,
        title=f"Assessment Failed: {asset.name}",
        message=f"Security assessment for {asset.name} ({asset.target}) has failed: {error}",
        assessment_id=assessment.id,
        project_id=project.id,
        asset_id=asset.id,
        details={"error": error},
        links={
            "view_assessment": f"/assessments/{assessment.id}",
        },
    )

    for config in configs:
        await send_notification(db_session, user.id, config, payload)


async def notify_critical_finding(
    db_session,
    finding: Finding,
) -> None:
    """Send immediate notification for critical/high severity findings."""
    from app.models import User, Asset, Project, Assessment

    assessment = db_session.get(Assessment, finding.assessment_id)
    if not assessment:
        return

    asset = db_session.get(Asset, finding.asset_id)
    if not asset:
        return

    project = db_session.get(Project, asset.project_id)
    if not project:
        return

    user = db_session.get(User, project.owner_id)
    if not user:
        return

    # Determine event type based on severity
    if finding.severity == "critical":
        event = NotificationEvent.CRITICAL_FINDING
        severity = NotificationSeverity.CRITICAL
    elif finding.severity == "high":
        event = NotificationEvent.HIGH_FINDING
        severity = NotificationSeverity.WARNING
    else:
        return  # Only notify on critical/high

    configs = [
        c
        for c in db_session.query(NotificationConfig).filter(
            NotificationConfig.user_id == user.id,
            NotificationConfig.enabled == True,  # noqa: E712
        ).all()
        if event.value in (c.events or [])
    ]

    payload = NotificationPayload(
        event=event,
        severity=severity,
        title=f"{finding.severity.upper()} Finding: {finding.title}",
        message=f"A {finding.severity} severity finding was detected in {asset.name}: {finding.technical_explanation[:200]}...",
        assessment_id=assessment.id,
        project_id=project.id,
        asset_id=asset.id,
        finding_id=finding.id,
        details={
            "category": finding.category,
            "confidence": finding.confidence,
            "affected_component": finding.affected_component,
            "cwe": finding.cwe,
            "potential_impact": finding.potential_impact[:500] if finding.potential_impact else "",
        },
        links={
            "view_finding": f"/findings/{finding.id}",
            "view_assessment": f"/assessments/{assessment.id}",
        },
    )

    for config in configs:
        min_sev = NotificationSeverity(config.min_severity)
        severity_order = [NotificationSeverity.INFO, NotificationSeverity.WARNING, NotificationSeverity.CRITICAL]
        if severity_order.index(payload.severity) < severity_order.index(min_sev):
            continue
        await send_notification(db_session, user.id, config, payload)


async def notify_scan_started(
    db_session,
    assessment: Assessment,
) -> None:
    """Send notification when scan starts."""
    from app.models import User, Asset, Project

    asset = db_session.get(Asset, assessment.asset_id)
    if not asset:
        return

    project = db_session.get(Project, asset.project_id)
    if not project:
        return

    user = db_session.get(User, project.owner_id)
    if not user:
        return

    configs = [
        c
        for c in db_session.query(NotificationConfig).filter(
            NotificationConfig.user_id == user.id,
            NotificationConfig.enabled == True,  # noqa: E712
        ).all()
        if NotificationEvent.SCAN_STARTED.value in (c.events or [])
    ]

    payload = NotificationPayload(
        event=NotificationEvent.SCAN_STARTED,
        severity=NotificationSeverity.INFO,
        title=f"Scan Started: {asset.name}",
        message=f"Security assessment for {asset.name} ({asset.target}) has started.",
        assessment_id=assessment.id,
        project_id=project.id,
        asset_id=asset.id,
        details={
            "assessment_type": assessment.assessment_type,
        },
        links={
            "view_assessment": f"/assessments/{assessment.id}",
        },
    )

    for config in configs:
        await send_notification(db_session, user.id, config, payload)
