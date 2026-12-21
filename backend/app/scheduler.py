"""Background scheduler for scheduled assessments and discovery jobs."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import Optional

from fastapi import FastAPI
from sqlalchemy.orm import Session

from app.models import DiscoveredAsset, DiscoveryJob

logger = logging.getLogger(__name__)

_scheduler_task: Optional[asyncio.Task] = None
_scheduler_running = False


async def _scheduler_loop(app: FastAPI) -> None:
    """Main scheduler loop that runs every minute."""
    global _scheduler_running
    _scheduler_running = True

    logger.info("Scheduler started")

    try:
        while _scheduler_running:
            try:
                await _check_scheduled_assessments(app)
                await _check_discovery_jobs(app)
            except Exception as e:
                logger.error(f"Scheduler error: {e}", exc_info=True)

            # Wait 60 seconds before next check
            await asyncio.sleep(60)
    except asyncio.CancelledError:
        logger.info("Scheduler cancelled")
    finally:
        _scheduler_running = False
        logger.info("Scheduler stopped")


async def _check_scheduled_assessments(app: FastAPI) -> None:
    """Check for scheduled assessments that need to run."""
    from app.database import SessionLocal
    from app.models import ScheduledAssessment, ScheduledAssessmentRun, Asset
    from app.runner import execute_assessment

    db = SessionLocal()
    try:
        now = datetime.now(timezone.utc)

        # Find scheduled assessments that are due
        due_assessments = (
            db.query(ScheduledAssessment)
            .filter(
                ScheduledAssessment.enabled == True,
                ScheduledAssessment.next_run_at != None,
                ScheduledAssessment.next_run_at <= now,
            )
            .all()
        )

        for scheduled in due_assessments:
            try:
                # Check concurrent runs
                running_count = (
                    db.query(ScheduledAssessmentRun)
                    .filter(
                        ScheduledAssessmentRun.scheduled_assessment_id == scheduled.id,
                        ScheduledAssessmentRun.status.in_(["pending", "running"]),
                    )
                    .count()
                )
                if running_count >= scheduled.max_concurrent_runs:
                    logger.warning(
                        f"Scheduled assessment {scheduled.id} skipped: max concurrent runs reached"
                    )
                    # Still update next run time
                    scheduled.next_run_at = _calculate_next_run(scheduled.cron_expression, scheduled.timezone, now)
                    db.commit()
                    continue

                # Check asset authorization
                if scheduled.asset_id:
                    asset = db.query(Asset).filter(Asset.id == scheduled.asset_id).first()
                    if not asset or not asset.authorization_confirmed:
                        logger.warning(f"Scheduled assessment {scheduled.id} skipped: asset not authorized")
                        scheduled.next_run_at = _calculate_next_run(scheduled.cron_expression, scheduled.timezone, now)
                        scheduled.last_run_at = now
                        scheduled.last_run_status = "skipped"
                        db.commit()
                        continue

                # Create run record
                run = ScheduledAssessmentRun(
                    scheduled_assessment_id=scheduled.id,
                    status="pending",
                    trigger_type="cron",
                )
                db.add(run)
                db.flush()

                # Build assessment configuration
                engine_config = dict(scheduled.engine_config)
                scope_overrides = dict(scheduled.scope_overrides)
                openapi_spec = scheduled.openapi_spec

                if scheduled.scan_policy_id:
                    from app.models import ScanPolicy
                    policy = db.query(ScanPolicy).filter(ScanPolicy.id == scheduled.scan_policy_id).first()
                    if policy:
                        engine_config = {**policy.engine_config, **engine_config}
                        scope_overrides = {**policy.scope_overrides, **scope_overrides}
                        if not openapi_spec:
                            openapi_spec = policy.engine_config.get("openapi_spec")

                # Create assessment record
                from app.models import Assessment
                assessment = Assessment(
                    project_id=scheduled.project_id,
                    asset_id=scheduled.asset_id,
                    created_by_id=scheduled.created_by_id,
                    assessment_type=scheduled.assessment_type,
                    status="pending",
                )
                db.add(assessment)
                db.flush()

                # Link run to assessment
                run.assessment_id = assessment.id
                run.status = "running"
                run.started_at = datetime.now(timezone.utc)

                # Update scheduled tracking
                scheduled.last_run_at = run.started_at
                scheduled.run_count += 1

                db.commit()

                # Execute assessment in background
                asyncio.create_task(_execute_assessment_async(assessment.id, openapi_spec, run.id, scheduled.id))

                logger.info(f"Triggered scheduled assessment {scheduled.id} -> assessment {assessment.id}")

            except Exception as e:
                logger.error(f"Error triggering scheduled assessment {scheduled.id}: {e}", exc_info=True)
                db.rollback()

    finally:
        db.close()


async def _execute_assessment_async(assessment_id: str, openapi_spec, run_id: str, scheduled_id: str) -> None:
    """Execute assessment asynchronously and update run record."""
    from app.database import SessionLocal
    from app.models import ScheduledAssessmentRun, ScheduledAssessment, Assessment, Finding
    from app.runner import execute_assessment

    db = SessionLocal()
    try:
        run = db.query(ScheduledAssessmentRun).filter(ScheduledAssessmentRun.id == run_id).first()
        scheduled = db.query(ScheduledAssessment).filter(ScheduledAssessment.id == scheduled_id).first()
        assessment = db.query(Assessment).filter(Assessment.id == assessment_id).first()

        if not run or not scheduled or not assessment:
            return

        try:
            # Execute the assessment
            execute_assessment(
                assessment_id=assessment_id,
                openapi_spec=openapi_spec,
                session_factory=lambda: SessionLocal(),
            )

            # Refresh assessment
            db.refresh(assessment)

            # Update run
            run.completed_at = datetime.now(timezone.utc)
            if run.started_at:
                run.duration_seconds = (run.completed_at - run.started_at).total_seconds()

            if assessment.status == "completed":
                run.status = "completed"
                scheduled.last_run_status = "completed"
            else:
                run.status = "failed"
                run.error_message = assessment.error_message or "Assessment failed"
                scheduled.last_run_status = "failed"
                scheduled.failure_count += 1

            # Build findings summary
            findings = db.query(Finding).filter(Finding.assessment_id == assessment_id).all()
            severity_counts = {}
            for f in findings:
                severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
            run.findings_summary = {
                "total": len(findings),
                "by_severity": severity_counts,
            }

        except Exception as e:
            run.status = "failed"
            run.error_message = str(e)
            run.completed_at = datetime.now(timezone.utc)
            if run.started_at:
                run.duration_seconds = (run.completed_at - run.started_at).total_seconds()

            scheduled.last_run_status = "failed"
            scheduled.failure_count += 1

        # Calculate next run
        scheduled.next_run_at = _calculate_next_run(scheduled.cron_expression, scheduled.timezone, run.completed_at or datetime.now(timezone.utc))
        scheduled.last_run_assessment_id = assessment_id

        db.commit()

        # Handle notifications
        await _send_notifications(scheduled, run, assessment)

    finally:
        db.close()


async def _send_notifications(scheduled, run, assessment) -> None:
    """Send notifications for completed scheduled assessment runs."""
    # This would integrate with email, webhook, Slack, etc.
    # For now, just log
    channels = scheduled.notification_channels or []
    if not channels:
        return

    should_notify = (
        (run.status == "completed" and scheduled.notify_on_success) or
        (run.status == "failed" and scheduled.notify_on_failure)
    )

    if should_notify:
        logger.info(f"Notification would be sent for run {run.id} via {channels}")
        # TODO: Implement actual notification sending


async def _check_discovery_jobs(app: FastAPI) -> None:
    """Check for discovery jobs that need to run."""
    from app.database import SessionLocal
    from app.models import DiscoveryJob

    db = SessionLocal()
    try:
        now = datetime.now(timezone.utc)

        # Find discovery jobs that are due
        due_jobs = (
            db.query(DiscoveryJob)
            .filter(
                DiscoveryJob.enabled == True,
                DiscoveryJob.status != "running",
                DiscoveryJob.next_run_at != None,
                DiscoveryJob.next_run_at <= now,
            )
            .all()
        )

        for job in due_jobs:
            try:
                job.status = "running"
                job.last_run_at = now
                db.commit()

                # Run discovery in background
                asyncio.create_task(_execute_discovery_job_async(job.id))

                logger.info(f"Triggered discovery job {job.id}")

            except Exception as e:
                logger.error(f"Error triggering discovery job {job.id}: {e}", exc_info=True)
                db.rollback()

    finally:
        db.close()


async def _execute_discovery_job_async(job_id: str) -> None:
    """Execute discovery job asynchronously."""
    from app.database import SessionLocal
    from app.models import DiscoveryJob, DiscoveredAsset
    from datetime import datetime, timezone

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
                    discovered = await _run_dns_discovery_async(db, job, source)
                elif source == "cloud_aws":
                    discovered = await _run_aws_discovery_async(db, job)
                elif source == "cloud_gcp":
                    discovered = await _run_gcp_discovery_async(db, job)
                elif source == "cloud_azure":
                    discovered = await _run_azure_discovery_async(db, job)
                elif source == "github":
                    discovered = await _run_github_discovery_async(db, job)
                elif source == "gitlab":
                    discovered = await _run_gitlab_discovery_async(db, job)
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
            logger.error(f"Discovery job {job_id} failed: {e}", exc_info=True)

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


async def _run_dns_discovery_async(db: Session, job: DiscoveryJob, source: str) -> int:
    """Run DNS/subdomain discovery asynchronously."""
    import socket
    import dns.resolver
    import dns.exception

    config = job.source_config
    domains = config.get("domains", [])
    wordlist = config.get("wordlist", "subdomains-top1000.txt")
    record_types = config.get("record_types", ["A", "AAAA", "CNAME"])

    if not domains:
        return 0

    subdomains = _load_subdomain_wordlist(wordlist)
    count = 0

    for domain in domains:
        domain = domain.strip().lower()
        for subdomain in subdomains:
            if count >= job.max_assets_per_run:
                break

            fqdn = f"{subdomain}.{domain}"
            try:
                records = {}
                for rtype in record_types:
                    try:
                        answers = dns.resolver.resolve(fqdn, rtype, lifetime=2.0)
                        records[rtype] = [str(r) for r in answers]
                    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.Timeout):
                        pass

                if records:
                    confidence = 0.7
                    if "A" in records or "AAAA" in records:
                        confidence = 0.9
                    elif "CNAME" in records:
                        confidence = 0.8

                    if confidence >= job.min_confidence:
                        # Check if already exists
                        existing = (
                            db.query(DiscoveredAsset)
                            .filter(
                                DiscoveredAsset.project_id == job.project_id,
                                DiscoveredAsset.target == f"https://{fqdn}",
                            )
                            .first()
                        )
                        if not existing:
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


async def _run_aws_discovery_async(db: Session, job: DiscoveryJob) -> int:
    """Run AWS cloud discovery asynchronously."""
    # Placeholder - would use boto3
    return 0


async def _run_gcp_discovery_async(db: Session, job: DiscoveryJob) -> int:
    """Run GCP cloud discovery asynchronously."""
    return 0


async def _run_azure_discovery_async(db: Session, job: DiscoveryJob) -> int:
    """Run Azure cloud discovery asynchronously."""
    return 0


async def _run_github_discovery_async(db: Session, job: DiscoveryJob) -> int:
    """Run GitHub repository discovery asynchronously."""
    return 0


async def _run_gitlab_discovery_async(db: Session, job: DiscoveryJob) -> int:
    """Run GitLab repository discovery asynchronously."""
    return 0


def _load_subdomain_wordlist(wordlist: str) -> list:
    """Load subdomain wordlist."""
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
        "registry", "harbor", "nexus", "artifactory", "sonarqube",
    ]

    try:
        import os
        wordlist_path = os.path.join(os.path.dirname(__file__), "..", "..", "data", wordlist)
        if os.path.exists(wordlist_path):
            with open(wordlist_path, "r") as f:
                return [line.strip() for line in f if line.strip() and not line.startswith("#")]
    except Exception:
        pass

    return common


def _calculate_next_run(cron_expr: str, timezone_str: str, from_time: datetime) -> Optional[datetime]:
    """Calculate the next run time for a cron expression."""
    try:
        from croniter import croniter
        cron = croniter(cron_expr, from_time)
        return cron.get_next(datetime)
    except Exception:
        return None


def start_scheduler(app: FastAPI) -> asyncio.Task:
    """Start the background scheduler."""
    global _scheduler_task
    if _scheduler_task is None or _scheduler_task.done():
        _scheduler_task = asyncio.create_task(_scheduler_loop(app))
    return _scheduler_task


def stop_scheduler() -> None:
    """Stop the background scheduler."""
    global _scheduler_task, _scheduler_running
    _scheduler_running = False
    if _scheduler_task and not _scheduler_task.done():
        _scheduler_task.cancel()


def is_scheduler_running() -> bool:
    """Check if scheduler is running."""
    return _scheduler_running