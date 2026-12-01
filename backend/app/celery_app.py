"""Optional Celery worker configuration for Redis-backed distributed background jobs."""

from __future__ import annotations

from celery import Celery

from app.config import get_settings
from app.runner import execute_assessment

settings = get_settings()
celery_app = Celery("crack_worker", broker=settings.redis_url, backend=settings.redis_url)


@celery_app.task(name="crack.run_assessment")
def run_assessment_task(assessment_id: str, openapi_spec=None) -> None:
    execute_assessment(assessment_id=assessment_id, openapi_spec=openapi_spec)
