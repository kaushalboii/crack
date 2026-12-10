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

    # Secret Management
    secret_provider: str = os.getenv("CRACK_SECRET_PROVIDER", "env")
    secret_fallback_providers: str = os.getenv("CRACK_SECRET_FALLBACK_PROVIDERS", "env")
    secret_cache_ttl_seconds: int = int(os.getenv("CRACK_SECRET_CACHE_TTL", "300"))

    # HashiCorp Vault
    vault_addr: str = os.getenv("VAULT_ADDR", "http://localhost:8200")
    vault_mount_point: str = os.getenv("VAULT_MOUNT_POINT", "secret")
    vault_auth_method: str = os.getenv("VAULT_AUTH_METHOD", "token")
    vault_token: str = os.getenv("VAULT_TOKEN", "")
    vault_role_id: str = os.getenv("VAULT_ROLE_ID", "")
    vault_secret_id: str = os.getenv("VAULT_SECRET_ID", "")
    vault_k8s_jwt_path: str = os.getenv("VAULT_K8S_JWT_PATH", "/var/run/secrets/kubernetes.io/serviceaccount/token")
    vault_k8s_role: str = os.getenv("VAULT_K8S_ROLE", "crack-backend")

    # AWS Secrets Manager
    aws_region: str = os.getenv("AWS_REGION", "us-east-1")
    aws_access_key_id: str = os.getenv("AWS_ACCESS_KEY_ID", "")
    aws_secret_access_key: str = os.getenv("AWS_SECRET_ACCESS_KEY", "")

    # Azure Key Vault
    azure_key_vault_url: str = os.getenv("AZURE_KEY_VAULT_URL", "")
    azure_client_id: str = os.getenv("AZURE_CLIENT_ID", "")
    azure_client_secret: str = os.getenv("AZURE_CLIENT_SECRET", "")
    azure_tenant_id: str = os.getenv("AZURE_TENANT_ID", "")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
