"""Runtime configuration for CRACK Security Lab backend."""

from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    app_name: str = "CRACK Security Lab"
    api_prefix: str = "/api"
    database_url: str = os.getenv(
        "CRACK_DATABASE_URL",
        f"sqlite:///{Path(__file__).resolve().parent.parent / 'crack_local.db'}",
    )
    jwt_secret: str = os.getenv("CRACK_JWT_SECRET", "crack-dev-only-change-in-production-secret-key")
    jwt_exp_minutes: int = int(os.getenv("CRACK_JWT_EXP_MINUTES", "720"))
    redis_url: str = os.getenv("CRACK_REDIS_URL", "redis://localhost:6379/0")
    cors_origins: tuple = (
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
    )
    allow_loopback_targets: bool = os.getenv("CRACK_ALLOW_LOOPBACK", "true").lower() == "true"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
