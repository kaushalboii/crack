"""Unified Secret Management for CRACK Security Lab.

Supports HashiCorp Vault, AWS Secrets Manager, and Azure Key Vault
with a provider-agnostic interface for storing and retrieving credentials.
"""

from __future__ import annotations

import abc
import base64
import json
import os
import time
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Protocol, Type
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel, Field, SecretStr

from app.config import get_settings


class SecretProvider(str, Enum):
    """Supported secret management providers."""
    VAULT = "vault"
    AWS_SECRETS_MANAGER = "aws_secrets_manager"
    AZURE_KEY_VAULT = "azure_key_vault"
    ENV = "env"  # Fallback to environment variables


class SecretType(str, Enum):
    """Types of secrets stored."""
    API_KEY = "api_key"
    OAUTH_TOKEN = "oauth_token"
    DATABASE_PASSWORD = "database_password"
    SSH_KEY = "ssh_key"
    TLS_CERT = "tls_cert"
    GENERIC = "generic"


@dataclass
class SecretMetadata:
    """Metadata about a stored secret."""
    name: str
    provider: SecretProvider
    secret_type: SecretType
    version: Optional[str] = None
    created_at: Optional[float] = None
    updated_at: Optional[float] = None
    tags: Dict[str, str] = None
    description: str = ""

    def __post_init__(self):
        if self.tags is None:
            self.tags = {}


class SecretProviderBase(abc.ABC):
    """Abstract base class for secret providers."""

    @abc.abstractmethod
    async def initialize(self) -> None:
        """Initialize the provider connection."""
        pass

    @abc.abstractmethod
    async def close(self) -> None:
        """Close the provider connection."""
        pass

    @abc.abstractmethod
    async def get_secret(self, name: str, version: Optional[str] = None) -> Optional[str]:
        """Retrieve a secret value by name."""
        pass

    @abc.abstractmethod
    async def set_secret(
        self,
        name: str,
        value: str,
        secret_type: SecretType = SecretType.GENERIC,
        tags: Optional[Dict[str, str]] = None,
        description: str = "",
    ) -> SecretMetadata:
        """Store a secret value."""
        pass

    @abc.abstractmethod
    async def delete_secret(self, name: str) -> bool:
        """Delete a secret."""
        pass

    @abc.abstractmethod
    async def list_secrets(self, prefix: str = "") -> List[SecretMetadata]:
        """List secrets with optional prefix filter."""
        pass

    @abc.abstractmethod
    async def get_metadata(self, name: str) -> Optional[SecretMetadata]:
        """Get secret metadata without the value."""
        pass

    @abc.abstractmethod
    async def health_check(self) -> bool:
        """Check if the provider is healthy and accessible."""
        pass


class VaultProvider(SecretProviderBase):
    """HashiCorp Vault secret provider using AppRole or Token auth."""

    def __init__(self):
        self._client: Optional[httpx.AsyncClient] = None
        self._token: Optional[str] = None
        self._token_expiry: float = 0
        self._mount_point: str = "secret"

    async def initialize(self) -> None:
        settings = get_settings()
        vault_addr = os.getenv("VAULT_ADDR", "http://localhost:8200")
        self._mount_point = os.getenv("VAULT_MOUNT_POINT", "secret")

        # Support multiple auth methods
        auth_method = os.getenv("VAULT_AUTH_METHOD", "token")

        if auth_method == "token":
            self._token = os.getenv("VAULT_TOKEN")
            if not self._token:
                raise ValueError("VAULT_TOKEN required for token auth")
        elif auth_method == "approle":
            role_id = os.getenv("VAULT_ROLE_ID")
            secret_id = os.getenv("VAULT_SECRET_ID")
            if not role_id or not secret_id:
                raise ValueError("VAULT_ROLE_ID and VAULT_SECRET_ID required for AppRole auth")
            await self._login_approle(vault_addr, role_id, secret_id)
        elif auth_method == "kubernetes":
            jwt_path = os.getenv("VAULT_K8S_JWT_PATH", "/var/run/secrets/kubernetes.io/serviceaccount/token")
            role = os.getenv("VAULT_K8S_ROLE", "crack-backend")
            await self._login_kubernetes(vault_addr, jwt_path, role)
        else:
            raise ValueError(f"Unsupported VAULT_AUTH_METHOD: {auth_method}")

        self._client = httpx.AsyncClient(
            base_url=vault_addr.rstrip("/"),
            headers={"X-Vault-Token": self._token},
            timeout=30.0,
        )

    async def _login_approle(self, vault_addr: str, role_id: str, secret_id: str) -> None:
        async with httpx.AsyncClient(base_url=vault_addr.rstrip("/"), timeout=30.0) as client:
            resp = await client.post(
                "/v1/auth/approle/login",
                json={"role_id": role_id, "secret_id": secret_id},
            )
            resp.raise_for_status()
            data = resp.json()
            self._token = data["auth"]["client_token"]
            self._token_expiry = time.time() + data["auth"]["lease_duration"]

    async def _login_kubernetes(self, vault_addr: str, jwt_path: str, role: str) -> None:
        with open(jwt_path, "r") as f:
            jwt = f.read().strip()
        async with httpx.AsyncClient(base_url=vault_addr.rstrip("/"), timeout=30.0) as client:
            resp = await client.post(
                "/v1/auth/kubernetes/login",
                json={"jwt": jwt, "role": role},
            )
            resp.raise_for_status()
            data = resp.json()
            self._token = data["auth"]["client_token"]
            self._token_expiry = time.time() + data["auth"]["lease_duration"]

    async def _ensure_token_valid(self) -> None:
        if self._token_expiry and time.time() > self._token_expiry - 60:
            # Token near expiry - would need re-auth in production
            # For now, we'll just use existing token
            pass

    async def close(self) -> None:
        if self._client:
            await self._client.aclose()
            self._client = None

    async def get_secret(self, name: str, version: Optional[str] = None) -> Optional[str]:
        await self._ensure_token_valid()
        path = f"/v1/{self._mount_point}/data/{name}"
        if version:
            path += f"?version={version}"

        resp = await self._client.get(path)
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        data = resp.json()
        return data.get("data", {}).get("data", {}).get("value")

    async def set_secret(
        self,
        name: str,
        value: str,
        secret_type: SecretType = SecretType.GENERIC,
        tags: Optional[Dict[str, str]] = None,
        description: str = "",
    ) -> SecretMetadata:
        await self._ensure_token_valid()
        payload = {
            "data": {
                "value": value,
                "type": secret_type.value,
                "description": description,
                "tags": json.dumps(tags or {}),
            }
        }
        resp = await self._client.post(f"/v1/{self._mount_point}/data/{name}", json=payload)
        resp.raise_for_status()
        data = resp.json()
        return SecretMetadata(
            name=name,
            provider=SecretProvider.VAULT,
            secret_type=secret_type,
            version=str(data.get("data", {}).get("version", 1)),
            created_at=time.time(),
            updated_at=time.time(),
            tags=tags or {},
            description=description,
        )

    async def delete_secret(self, name: str) -> bool:
        await self._ensure_token_valid()
        # Soft delete (Vault KV v2)
        resp = await self._client.delete(f"/v1/{self._mount_point}/data/{name}")
        if resp.status_code == 404:
            return False
        resp.raise_for_status()
        return True

    async def list_secrets(self, prefix: str = "") -> List[SecretMetadata]:
        await self._ensure_token_valid()
        path = f"/v1/{self._mount_point}/metadata/{prefix}?list=true"
        resp = await self._client.get(path)
        if resp.status_code == 404:
            return []
        resp.raise_for_status()
        data = resp.json()
        keys = data.get("data", {}).get("keys", [])
        results = []
        for key in keys:
            meta = await self.get_metadata(f"{prefix}{key}".rstrip("/"))
            if meta:
                results.append(meta)
        return results

    async def get_metadata(self, name: str) -> Optional[SecretMetadata]:
        await self._ensure_token_valid()
        resp = await self._client.get(f"/v1/{self._mount_point}/metadata/{name}")
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        data = resp.json()
        meta = data.get("data", {})
        custom = meta.get("custom_metadata", {})
        return SecretMetadata(
            name=name,
            provider=SecretProvider.VAULT,
            secret_type=SecretType(custom.get("type", "generic")),
            version=str(meta.get("version", 1)),
            created_at=meta.get("created_time"),
            updated_at=meta.get("deletion_time") or meta.get("updated_time"),
            tags=json.loads(custom.get("tags", "{}")),
            description=custom.get("description", ""),
        )

    async def health_check(self) -> bool:
        try:
            await self._ensure_token_valid()
            resp = await self._client.get("/v1/sys/health")
            return resp.status_code in (200, 429)  # 429 = sealed but reachable
        except Exception:
            return False


class AWSSecretsManagerProvider(SecretProviderBase):
    """AWS Secrets Manager provider."""

    def __init__(self):
        self._client = None
        self._session = None

    async def initialize(self) -> None:
        try:
            import boto3
            from botocore.config import Config
        except ImportError:
            raise ImportError("boto3 required for AWS Secrets Manager. Install with: pip install boto3")

        region = os.getenv("AWS_REGION", "us-east-1")
        self._session = boto3.Session()
        self._client = self._session.client(
            "secretsmanager",
            region_name=region,
            config=Config(retries={"max_attempts": 3}),
        )

    async def close(self) -> None:
        if self._client:
            self._client.close()
            self._client = None

    async def get_secret(self, name: str, version: Optional[str] = None) -> Optional[str]:
        try:
            kwargs = {"SecretId": name}
            if version:
                kwargs["VersionStage"] = version
            resp = self._client.get_secret_value(**kwargs)
            return resp.get("SecretString")
        except self._client.exceptions.ResourceNotFoundException:
            return None
        except Exception as e:
            raise RuntimeError(f"Failed to get secret {name}: {e}")

    async def set_secret(
        self,
        name: str,
        value: str,
        secret_type: SecretType = SecretType.GENERIC,
        tags: Optional[Dict[str, str]] = None,
        description: str = "",
    ) -> SecretMetadata:
        try:
            # Try to create first
            try:
                self._client.create_secret(
                    Name=name,
                    SecretString=value,
                    Description=description,
                    Tags=[{"Key": k, "Value": v} for k, v in (tags or {}).items()] + [
                        {"Key": "crack_type", "Value": secret_type.value}
                    ],
                )
            except self._client.exceptions.ResourceExistsException:
                # Update existing
                self._client.put_secret_value(
                    SecretId=name,
                    SecretString=value,
                    VersionStages=["AWSCURRENT"],
                )
                if description:
                    self._client.update_secret_version_stage(
                        SecretId=name,
                        VersionStage="AWSCURRENT",
                    )
            # Get metadata
            meta = self._client.describe_secret(SecretId=name)
            return SecretMetadata(
                name=name,
                provider=SecretProvider.AWS_SECRETS_MANAGER,
                secret_type=secret_type,
                version=meta.get("VersionIdsToStages", {}).get("AWSCURRENT", ["1"])[0],
                created_at=meta.get("CreatedDate", time.time()).timestamp() if hasattr(meta.get("CreatedDate"), "timestamp") else time.time(),
                updated_at=meta.get("LastChangedDate", time.time()).timestamp() if hasattr(meta.get("LastChangedDate"), "timestamp") else time.time(),
                tags=tags or {},
                description=description,
            )
        except Exception as e:
            raise RuntimeError(f"Failed to set secret {name}: {e}")

    async def delete_secret(self, name: str) -> bool:
        try:
            self._client.delete_secret(SecretId=name, ForceDeleteWithoutRecovery=True)
            return True
        except self._client.exceptions.ResourceNotFoundException:
            return False
        except Exception as e:
            raise RuntimeError(f"Failed to delete secret {name}: {e}")

    async def list_secrets(self, prefix: str = "") -> List[SecretMetadata]:
        try:
            results = []
            paginator = self._client.get_paginator("list_secrets")
            for page in paginator.paginate(Filters=[{"Key": "name-begins-with", "Values": [prefix]}] if prefix else []):
                for secret in page.get("SecretList", []):
                    name = secret["Name"]
                    meta = await self.get_metadata(name)
                    if meta:
                        results.append(meta)
            return results
        except Exception as e:
            raise RuntimeError(f"Failed to list secrets: {e}")

    async def get_metadata(self, name: str) -> Optional[SecretMetadata]:
        try:
            meta = self._client.describe_secret(SecretId=name)
            tags = {t["Key"]: t["Value"] for t in meta.get("Tags", [])}
            secret_type = SecretType(tags.pop("crack_type", "generic"))
            return SecretMetadata(
                name=name,
                provider=SecretProvider.AWS_SECRETS_MANAGER,
                secret_type=secret_type,
                version=meta.get("VersionIdsToStages", {}).get("AWSCURRENT", ["1"])[0],
                created_at=meta.get("CreatedDate", time.time()).timestamp() if hasattr(meta.get("CreatedDate"), "timestamp") else time.time(),
                updated_at=meta.get("LastChangedDate", time.time()).timestamp() if hasattr(meta.get("LastChangedDate"), "timestamp") else time.time(),
                tags=tags,
                description=meta.get("Description", ""),
            )
        except self._client.exceptions.ResourceNotFoundException:
            return None
        except Exception as e:
            raise RuntimeError(f"Failed to get metadata for {name}: {e}")

    async def health_check(self) -> bool:
        try:
            self._client.list_secrets(MaxResults=1)
            return True
        except Exception:
            return False


class AzureKeyVaultProvider(SecretProviderBase):
    """Azure Key Vault provider using DefaultAzureCredential."""

    def __init__(self):
        self._client = None
        self._vault_url = None

    async def initialize(self) -> None:
        try:
            from azure.identity import DefaultAzureCredential
            from azure.keyvault.secrets import SecretClient
        except ImportError:
            raise ImportError("azure-identity and azure-keyvault-secrets required. Install with: pip install azure-identity azure-keyvault-secrets")

        self._vault_url = os.getenv("AZURE_KEY_VAULT_URL")
        if not self._vault_url:
            raise ValueError("AZURE_KEY_VAULT_URL environment variable required")

        credential = DefaultAzureCredential()
        self._client = SecretClient(vault_url=self._vault_url, credential=credential)

    async def close(self) -> None:
        if self._client:
            await self._client.close()
            self._client = None

    async def get_secret(self, name: str, version: Optional[str] = None) -> Optional[str]:
        try:
            secret = self._client.get_secret(name, version=version or "")
            return secret.value
        except Exception as e:
            if "not found" in str(e).lower() or "404" in str(e):
                return None
            raise RuntimeError(f"Failed to get secret {name}: {e}")

    async def set_secret(
        self,
        name: str,
        value: str,
        secret_type: SecretType = SecretType.GENERIC,
        tags: Optional[Dict[str, str]] = None,
        description: str = "",
    ) -> SecretMetadata:
        try:
            # Azure Key Vault uses tags on the secret itself
            secret_tags = (tags or {}).copy()
            secret_tags["crack_type"] = secret_type.value
            if description:
                secret_tags["crack_description"] = description

            secret = self._client.set_secret(name, value, tags=secret_tags)
            return SecretMetadata(
                name=name,
                provider=SecretProvider.AZURE_KEY_VAULT,
                secret_type=secret_type,
                version=secret.properties.version or "1",
                created_at=secret.properties.created_on.timestamp() if secret.properties.created_on else time.time(),
                updated_at=secret.properties.updated_on.timestamp() if secret.properties.updated_on else time.time(),
                tags=tags or {},
                description=description,
            )
        except Exception as e:
            raise RuntimeError(f"Failed to set secret {name}: {e}")

    async def delete_secret(self, name: str) -> bool:
        try:
            poller = self._client.begin_delete_secret(name)
            poller.result()  # Wait for completion
            return True
        except Exception as e:
            if "not found" in str(e).lower() or "404" in str(e):
                return False
            raise RuntimeError(f"Failed to delete secret {name}: {e}")

    async def list_secrets(self, prefix: str = "") -> List[SecretMetadata]:
        try:
            results = []
            for secret_prop in self._client.list_properties_of_secrets():
                if prefix and not secret_prop.name.startswith(prefix):
                    continue
                meta = await self.get_metadata(secret_prop.name)
                if meta:
                    results.append(meta)
            return results
        except Exception as e:
            raise RuntimeError(f"Failed to list secrets: {e}")

    async def get_metadata(self, name: str) -> Optional[SecretMetadata]:
        try:
            secret = self._client.get_secret(name)
            props = secret.properties
            tags = dict(props.tags) if props.tags else {}
            secret_type = SecretType(tags.pop("crack_type", "generic"))
            description = tags.pop("crack_description", "")
            return SecretMetadata(
                name=name,
                provider=SecretProvider.AZURE_KEY_VAULT,
                secret_type=secret_type,
                version=props.version or "1",
                created_at=props.created_on.timestamp() if props.created_on else time.time(),
                updated_at=props.updated_on.timestamp() if props.updated_on else time.time(),
                tags=tags,
                description=description,
            )
        except Exception as e:
            if "not found" in str(e).lower() or "404" in str(e):
                return None
            raise RuntimeError(f"Failed to get metadata for {name}: {e}")

    async def health_check(self) -> bool:
        try:
            # Try to list one secret
            next(self._client.list_properties_of_secrets(max_page_size=1))
            return True
        except Exception:
            return False


class EnvProvider(SecretProviderBase):
    """Environment variable fallback provider."""

    def __init__(self):
        self._prefix = "CRACK_SECRET_"

    async def initialize(self) -> None:
        pass

    async def close(self) -> None:
        pass

    async def get_secret(self, name: str, version: Optional[str] = None) -> Optional[str]:
        env_name = f"{self._prefix}{name.upper().replace('-', '_')}"
        return os.getenv(env_name)

    async def set_secret(
        self,
        name: str,
        value: str,
        secret_type: SecretType = SecretType.GENERIC,
        tags: Optional[Dict[str, str]] = None,
        description: str = "",
    ) -> SecretMetadata:
        # Env provider is read-only
        raise NotImplementedError("Environment provider is read-only")

    async def delete_secret(self, name: str) -> bool:
        raise NotImplementedError("Environment provider is read-only")

    async def list_secrets(self, prefix: str = "") -> List[SecretMetadata]:
        results = []
        for key, value in os.environ.items():
            if key.startswith(self._prefix):
                secret_name = key[len(self._prefix):].lower().replace("_", "-")
                if not prefix or secret_name.startswith(prefix):
                    results.append(SecretMetadata(
                        name=secret_name,
                        provider=SecretProvider.ENV,
                        secret_type=SecretType.GENERIC,
                    ))
        return results

    async def get_metadata(self, name: str) -> Optional[SecretMetadata]:
        env_name = f"{self._prefix}{name.upper().replace('-', '_')}"
        if os.getenv(env_name):
            return SecretMetadata(
                name=name,
                provider=SecretProvider.ENV,
                secret_type=SecretType.GENERIC,
            )
        return None

    async def health_check(self) -> bool:
        return True


# Provider registry
_PROVIDER_CLASSES: Dict[SecretProvider, Type[SecretProviderBase]] = {
    SecretProvider.VAULT: VaultProvider,
    SecretProvider.AWS_SECRETS_MANAGER: AWSSecretsManagerProvider,
    SecretProvider.AZURE_KEY_VAULT: AzureKeyVaultProvider,
    SecretProvider.ENV: EnvProvider,
}


class SecretManager:
    """Unified secret manager with multi-provider support."""

    def __init__(self, provider: Optional[SecretProvider] = None):
        settings = get_settings()
        self._primary_provider = provider or SecretProvider(
            os.getenv("CRACK_SECRET_PROVIDER", "env")
        )
        self._fallback_providers: List[SecretProvider] = [
            SecretProvider(p) for p in os.getenv("CRACK_SECRET_FALLBACK_PROVIDERS", "env").split(",")
        ]
        self._providers: Dict[SecretProvider, SecretProviderBase] = {}
        self._initialized = False

    async def initialize(self) -> None:
        if self._initialized:
            return

        # Initialize primary provider
        await self._init_provider(self._primary_provider)

        # Initialize fallback providers
        for provider in self._fallback_providers:
            if provider != self._primary_provider:
                await self._init_provider(provider)

        self._initialized = True

    async def _init_provider(self, provider: SecretProvider) -> None:
        if provider in self._providers:
            return
        provider_class = _PROVIDER_CLASSES.get(provider)
        if not provider_class:
            raise ValueError(f"Unknown provider: {provider}")
        instance = provider_class()
        try:
            await instance.initialize()
            self._providers[provider] = instance
        except Exception as e:
            # Log but don't fail - fallback providers might work
            import logging
            logging.warning(f"Failed to initialize {provider}: {e}")

    async def close(self) -> None:
        for provider in self._providers.values():
            await provider.close()
        self._providers.clear()
        self._initialized = False

    def _get_provider(self, provider: Optional[SecretProvider] = None) -> SecretProviderBase:
        target = provider or self._primary_provider
        if target not in self._providers:
            raise RuntimeError(f"Provider {target} not initialized")
        return self._providers[target]

    async def get_secret(
        self,
        name: str,
        version: Optional[str] = None,
        provider: Optional[SecretProvider] = None,
    ) -> Optional[str]:
        """Get secret with automatic fallback."""
        await self.initialize()

        # Try primary provider
        if provider:
            return await self._get_provider(provider).get_secret(name, version)

        try:
            return await self._get_provider().get_secret(name, version)
        except Exception:
            pass

        # Try fallback providers
        for fallback in self._fallback_providers:
            if fallback in self._providers:
                try:
                    value = await self._providers[fallback].get_secret(name, version)
                    if value is not None:
                        return value
                except Exception:
                    continue

        return None

    async def set_secret(
        self,
        name: str,
        value: str,
        secret_type: SecretType = SecretType.GENERIC,
        tags: Optional[Dict[str, str]] = None,
        description: str = "",
        provider: Optional[SecretProvider] = None,
    ) -> SecretMetadata:
        """Store secret in primary provider."""
        await self.initialize()
        return await self._get_provider(provider).set_secret(name, value, secret_type, tags, description)

    async def delete_secret(
        self,
        name: str,
        provider: Optional[SecretProvider] = None,
    ) -> bool:
        """Delete secret from primary provider."""
        await self.initialize()
        return await self._get_provider(provider).delete_secret(name)

    async def list_secrets(
        self,
        prefix: str = "",
        provider: Optional[SecretProvider] = None,
    ) -> List[SecretMetadata]:
        """List secrets from primary provider."""
        await self.initialize()
        return await self._get_provider(provider).list_secrets(prefix)

    async def get_metadata(
        self,
        name: str,
        provider: Optional[SecretProvider] = None,
    ) -> Optional[SecretMetadata]:
        """Get secret metadata."""
        await self.initialize()
        return await self._get_provider(provider).get_metadata(name)

    async def health_check(self, provider: Optional[SecretProvider] = None) -> bool:
        """Check health of a provider."""
        await self.initialize()
        target = provider or self._primary_provider
        if target in self._providers:
            return await self._providers[target].health_check()
        return False

    async def health_check_all(self) -> Dict[SecretProvider, bool]:
        """Check health of all initialized providers."""
        await self.initialize()
        results = {}
        for provider, instance in self._providers.items():
            results[provider] = await instance.health_check()
        return results


# Global instance
_secret_manager: Optional[SecretManager] = None


def get_secret_manager() -> SecretManager:
    """Get the global secret manager instance."""
    global _secret_manager
    if _secret_manager is None:
        _secret_manager = SecretManager()
    return _secret_manager


async def close_secret_manager() -> None:
    """Close the global secret manager."""
    global _secret_manager
    if _secret_manager:
        await _secret_manager.close()
        _secret_manager = None


# Convenience functions
async def get_secret(name: str, version: Optional[str] = None) -> Optional[str]:
    """Get a secret value."""
    return await get_secret_manager().get_secret(name, version)


async def set_secret(
    name: str,
    value: str,
    secret_type: SecretType = SecretType.GENERIC,
    tags: Optional[Dict[str, str]] = None,
    description: str = "",
) -> SecretMetadata:
    """Set a secret value."""
    return await get_secret_manager().set_secret(name, value, secret_type, tags, description)


# Pydantic models for API
class SecretCreate(BaseModel):
    name: str = Field(min_length=1, max_length=256, pattern=r"^[a-zA-Z0-9._-]+$")
    value: SecretStr
    secret_type: SecretType = SecretType.GENERIC
    tags: Dict[str, str] = Field(default_factory=dict)
    description: str = Field(default="", max_length=500)


class SecretUpdate(BaseModel):
    value: Optional[SecretStr] = None
    secret_type: Optional[SecretType] = None
    tags: Optional[Dict[str, str]] = None
    description: Optional[str] = Field(default=None, max_length=500)


class SecretResponse(BaseModel):
    name: str
    provider: SecretProvider
    secret_type: SecretType
    version: Optional[str] = None
    created_at: Optional[float] = None
    updated_at: Optional[float] = None
    tags: Dict[str, str] = Field(default_factory=dict)
    description: str = ""
    has_value: bool = True  # Indicates if value was returned (for list views)


class SecretValueResponse(SecretResponse):
    value: str


class SecretListResponse(BaseModel):
    secrets: List[SecretResponse]
    provider: SecretProvider
    total: int


class ProviderHealthResponse(BaseModel):
    provider: SecretProvider
    healthy: bool
    details: Optional[str] = None