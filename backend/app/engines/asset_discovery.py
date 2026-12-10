"""Asset auto-discovery from DNS, cloud APIs, container registries, and code repositories."""

from __future__ import annotations

import asyncio
import json
import re
import socket
import subprocess
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse

try:
    import dns.resolver
    import dns.exception
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False


class DiscoverySource(str, Enum):
    """Source of asset discovery."""
    DNS = "dns"
    CLOUD_AWS = "cloud_aws"
    CLOUD_GCP = "cloud_gcp"
    CLOUD_AZURE = "cloud_azure"
    REGISTRY_DOCKERHUB = "registry_dockerhub"
    REGISTRY_ECR = "registry_ecr"
    REGISTRY_GCR = "registry_gcr"
    REGISTRY_GHCR = "registry_ghcr"
    REPO_GITHUB = "repo_github"
    REPO_GITLAB = "repo_gitlab"
    REPO_BITBUCKET = "repo_bitbucket"
    MANUAL = "manual"


class AssetType(str, Enum):
    """Type of discovered asset."""
    WEBSITE = "website"
    API = "api"
    REPOSITORY = "repository"
    CONTAINER_IMAGE = "container_image"
    CLOUD_RESOURCE = "cloud_resource"
    INFRASTRUCTURE = "infrastructure"
    MOBILE = "mobile"
    UNKNOWN = "unknown"


@dataclass
class DiscoveredAsset:
    """An asset discovered through automated enumeration."""
    name: str
    asset_type: AssetType
    target: str
    source: DiscoverySource
    environment: str = "production"
    confidence: float = 1.0  # 0.0 to 1.0
    metadata: Dict[str, Any] = field(default_factory=dict)
    discovered_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    tags: List[str] = field(default_factory=list)

    def to_asset_create_dict(self, project_id: str) -> Dict[str, Any]:
        """Convert to AssetCreate schema dict."""
        return {
            "project_id": project_id,
            "name": self.name,
            "asset_type": self.asset_type.value,
            "target": self.target,
            "environment": self.environment,
            "authorization_confirmed": False,
            "authorization_note": f"Auto-discovered via {self.source.value} (confidence: {self.confidence:.0%})",
            "scope": None,
        }


class DiscoveryProvider(ABC):
    """Abstract base class for discovery providers."""

    @property
    @abstractmethod
    def source(self) -> DiscoverySource:
        pass

    @abstractmethod
    async def discover(self, config: Dict[str, Any]) -> List[DiscoveredAsset]:
        pass

    def validate_config(self, config: Dict[str, Any]) -> bool:
        return True


class DNSDiscoveryProvider(DiscoveryProvider):
    """Discover assets via DNS subdomain enumeration."""

    @property
    def source(self) -> DiscoverySource:
        return DiscoverySource.DNS

    def validate_config(self, config: Dict[str, Any]) -> bool:
        if not DNS_AVAILABLE:
            return False
        return "domain" in config and config["domain"]

    async def discover(self, config: Dict[str, Any]) -> List[DiscoveredAsset]:
        if not DNS_AVAILABLE:
            return []

        domain = config["domain"].strip().lower()
        if not domain:
            return []

        assets: List[DiscoveredAsset] = []
        wordlist = config.get("wordlist", "default")
        include_wildcard = bool(config.get("include_wildcard", False))
        subdomains = await self._enumerate_subdomains(domain, wordlist, include_wildcard=include_wildcard)

        for subdomain in subdomains:
            try:
                # Resolve to get IPs
                answers = dns.resolver.resolve(subdomain, "A")
                ips = [str(rdata) for rdata in answers]

                # Also check for CNAME
                cname = None
                try:
                    cname_answers = dns.resolver.resolve(subdomain, "CNAME")
                    cname = str(cname_answers[0]).rstrip(".")
                except (dns.exception.DNSException, IndexError):
                    pass

                asset_type = self._infer_asset_type(subdomain, ips, cname)
                confidence = self._calculate_confidence(subdomain, domain, asset_type)

                assets.append(DiscoveredAsset(
                    name=subdomain,
                    asset_type=asset_type,
                    target=f"https://{subdomain}",
                    source=self.source,
                    confidence=confidence,
                    metadata={
                        "domain": domain,
                        "ips": ips,
                        "cname": cname,
                        "subdomain": subdomain,
                    },
                    tags=["auto-discovered", "dns"],
                ))
            except (dns.exception.DNSException, socket.gaierror):
                continue

        return assets

    async def _enumerate_subdomains(
        self,
        domain: str,
        wordlist: str,
        include_wildcard: bool = False,
    ) -> List[str]:
        """Enumerate subdomains using various techniques."""
        subdomains: Set[str] = set()

        # Common subdomain prefixes
        common_prefixes = [
            "www", "api", "app", "admin", "dev", "staging", "test", "stage",
            "prod", "production", "beta", "alpha", "demo", "sandbox",
            "mail", "email", "webmail", "smtp", "imap", "pop3",
            "ftp", "sftp", "ssh", "vpn", "remote", "rdp",
            "db", "database", "sql", "mysql", "postgres", "redis", "mongo",
            "cache", "cdn", "static", "assets", "media", "images", "img",
            "docs", "wiki", "help", "support", "status", "monitor",
            "grafana", "prometheus", "kibana", "elasticsearch", "logstash",
            "jenkins", "ci", "cd", "build", "deploy", "gitlab", "github",
            "jira", "confluence", "git", "svn", "hg",
            "docker", "registry", "harbor", "nexus", "artifactory",
            "k8s", "kubernetes", "rancher", "openshift", "mesh",
            "vault", "consul", "etcd", "zookeeper", "kafka",
            "rabbitmq", "activemq", "nsq", "nats",
            "oauth", "auth", "sso", "ldap", "ad", "keycloak", "okta",
            "grafana", "kibana", "jaeger", "zipkin", "tempo",
            "argocd", "flux", "helm", "operator", "controller",
        ]

        # Add common prefixes
        for prefix in common_prefixes:
            subdomains.add(f"{prefix}.{domain}")

        # Add wildcard if configured
        if include_wildcard:
            subdomains.add(f"*.{domain}")

        # Use wordlist if provided
        if wordlist == "default" or wordlist == "extended":
            extended = [
                "portal", "dashboard", "panel", "console", "manage",
                "internal", "private", "secure", "vpn", "bastion",
                "jump", "bastion", "proxy", "gateway", "loadbalancer",
                "lb", "balancer", "haproxy", "nginx", "apache", "traefik",
                "api-gateway", "gateway", "mesh", "istio", "linkerd",
                "service-mesh", "envoy", "sidecar",
            ]
            for prefix in extended:
                subdomains.add(f"{prefix}.{domain}")

        # Filter to only valid subdomain format
        valid_subdomains = []
        for sub in subdomains:
            if self._is_valid_subdomain(sub):
                valid_subdomains.append(sub)

        return valid_subdomains

    def _is_valid_subdomain(self, subdomain: str) -> bool:
        """Check if subdomain format is valid."""
        if subdomain.startswith("*."):
            subdomain = subdomain[2:]
        pattern = r'^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$'
        return bool(re.match(pattern, subdomain)) and len(subdomain) <= 253

    def _infer_asset_type(self, subdomain: str, ips: List[str], cname: Optional[str]) -> AssetType:
        """Infer asset type from subdomain name and DNS records."""
        sub_lower = subdomain.lower()

        # API patterns
        if any(p in sub_lower for p in ["api", "graphql", "rest", "grpc", "gateway", "endpoint"]):
            return AssetType.API

        # Repository patterns
        if any(p in sub_lower for p in ["git", "github", "gitlab", "bitbucket", "svn", "hg", "code", "repo"]):
            return AssetType.REPOSITORY

        # Container registry patterns
        if any(p in sub_lower for p in ["registry", "docker", "harbor", "quay", "ghcr", "ecr", "gcr", "artifact"]):
            return AssetType.CONTAINER_IMAGE

        # Cloud infrastructure patterns
        if any(p in sub_lower for p in ["aws", "gcp", "azure", "cloud", "k8s", "kubernetes", "eks", "gke", "aks"]):
            return AssetType.CLOUD_RESOURCE

        # Infrastructure patterns
        if any(p in sub_lower for p in ["db", "database", "cache", "redis", "mongo", "kafka", "rabbitmq", "vault", "consul"]):
            return AssetType.INFRASTRUCTURE

        # Check CNAME for clues
        if cname:
            cname_lower = cname.lower()
            if any(p in cname_lower for p in ["cloudfront", "amazonaws", "azure", "google", "heroku", "netlify", "vercel"]):
                return AssetType.WEBSITE
            if any(p in cname_lower for p in ["s3", "storage", "blob", "bucket"]):
                return AssetType.INFRASTRUCTURE

        return AssetType.WEBSITE

    def _calculate_confidence(self, subdomain: str, domain: str, asset_type: AssetType) -> float:
        """Calculate confidence score for discovered asset."""
        base = 0.7

        # Higher confidence for common subdomains
        common = ["www", "api", "app", "admin", "mail", "ftp", "ssh", "vpn"]
        prefix = subdomain.split(".")[0]
        if prefix in common:
            base += 0.15

        # Higher confidence for www
        if prefix == "www":
            base = 0.95

        # Higher confidence if we can infer type from name
        if asset_type != AssetType.WEBSITE:
            base += 0.1

        return min(base, 1.0)


class CloudDiscoveryProvider(DiscoveryProvider):
    """Base class for cloud provider discovery."""

    def __init__(self, provider_name: str):
        self._provider_name = provider_name

    @property
    @abstractmethod
    def source(self) -> DiscoverySource:
        pass

    def validate_config(self, config: Dict[str, Any]) -> bool:
        required = ["credentials"]
        return all(k in config for k in required)

    async def discover(self, config: Dict[str, Any]) -> List[DiscoveredAsset]:
        # This is a mock implementation - real implementation would use cloud SDKs
        return await self._mock_discover(config)

    @abstractmethod
    async def _mock_discover(self, config: Dict[str, Any]) -> List[DiscoveredAsset]:
        pass


class AWSDiscoveryProvider(CloudDiscoveryProvider):
    """Discover assets from AWS."""

    @property
    def source(self) -> DiscoverySource:
        return DiscoverySource.CLOUD_AWS

    async def _mock_discover(self, config: Dict[str, Any]) -> List[DiscoveredAsset]:
        # Mock discovered assets - in production, use boto3
        assets = []

        # Simulate ALB/ELB discovery
        assets.append(DiscoveredAsset(
            name=f"aws-alb-{self._provider_name}-prod",
            asset_type=AssetType.WEBSITE,
            target="https://prod-alb-123456.us-east-1.elb.amazonaws.com",
            source=self.source,
            confidence=0.9,
            metadata={
                "provider": "aws",
                "resource_type": "alb",
                "region": "us-east-1",
                "arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/prod-alb/abcdef123456",
            },
            tags=["auto-discovered", "aws", "alb"],
        ))

        # Simulate ECR repositories
        assets.append(DiscoveredAsset(
            name=f"aws-ecr-{self._provider_name}-app",
            asset_type=AssetType.CONTAINER_IMAGE,
            target="123456789012.dkr.ecr.us-east-1.amazonaws.com/my-app",
            source=self.source,
            confidence=0.85,
            metadata={
                "provider": "aws",
                "resource_type": "ecr_repository",
                "region": "us-east-1",
                "registry_url": "123456789012.dkr.ecr.us-east-1.amazonaws.com",
            },
            tags=["auto-discovered", "aws", "ecr", "container"],
        ))

        # Simulate API Gateway
        assets.append(DiscoveredAsset(
            name=f"aws-apigw-{self._provider_name}-api",
            asset_type=AssetType.API,
            target="https://abc123.execute-api.us-east-1.amazonaws.com/prod",
            source=self.source,
            confidence=0.85,
            metadata={
                "provider": "aws",
                "resource_type": "api_gateway",
                "region": "us-east-1",
                "stage": "prod",
            },
            tags=["auto-discovered", "aws", "api_gateway"],
        ))

        return assets


class GCPDiscoveryProvider(CloudDiscoveryProvider):
    """Discover assets from GCP."""

    @property
    def source(self) -> DiscoverySource:
        return DiscoverySource.CLOUD_GCP

    async def _mock_discover(self, config: Dict[str, Any]) -> List[DiscoveredAsset]:
        assets = []

        # Simulate Cloud Run services
        assets.append(DiscoveredAsset(
            name=f"gcp-cloudrun-{self._provider_name}-frontend",
            asset_type=AssetType.WEBSITE,
            target="https://frontend-abc123-uc.a.run.app",
            source=self.source,
            confidence=0.9,
            metadata={
                "provider": "gcp",
                "resource_type": "cloud_run",
                "region": "us-central1",
                "service_name": "frontend",
            },
            tags=["auto-discovered", "gcp", "cloud_run"],
        ))

        # Simulate GCR/Artifact Registry
        assets.append(DiscoveredAsset(
            name=f"gcp-gcr-{self._provider_name}-api",
            asset_type=AssetType.CONTAINER_IMAGE,
            target="us-central1-docker.pkg.dev/my-project/my-repo/api",
            source=self.source,
            confidence=0.85,
            metadata={
                "provider": "gcp",
                "resource_type": "artifact_registry",
                "region": "us-central1",
                "repository": "my-repo",
            },
            tags=["auto-discovered", "gcp", "artifact_registry", "container"],
        ))

        return assets


class AzureDiscoveryProvider(CloudDiscoveryProvider):
    """Discover assets from Azure."""

    @property
    def source(self) -> DiscoverySource:
        return DiscoverySource.CLOUD_AZURE

    async def _mock_discover(self, config: Dict[str, Any]) -> List[DiscoveredAsset]:
        assets = []

        # Simulate Azure Front Door / App Gateway
        assets.append(DiscoveredAsset(
            name=f"azure-fd-{self._provider_name}-web",
            asset_type=AssetType.WEBSITE,
            target="https://web-app-fd.azurefd.net",
            source=self.source,
            confidence=0.9,
            metadata={
                "provider": "azure",
                "resource_type": "front_door",
                "region": "global",
            },
            tags=["auto-discovered", "azure", "front_door"],
        ))

        # Simulate ACR
        assets.append(DiscoveredAsset(
            name=f"azure-acr-{self._provider_name}-registry",
            asset_type=AssetType.CONTAINER_IMAGE,
            target="myregistry.azurecr.io/my-app",
            source=self.source,
            confidence=0.85,
            metadata={
                "provider": "azure",
                "resource_type": "container_registry",
                "registry_name": "myregistry",
            },
            tags=["auto-discovered", "azure", "acr", "container"],
        ))

        return assets


class RegistryDiscoveryProvider(DiscoveryProvider):
    """Base class for container registry discovery."""

    def __init__(self, registry_name: str, source: DiscoverySource):
        self._registry_name = registry_name
        self._source = source

    @property
    def source(self) -> DiscoverySource:
        return self._source

    def validate_config(self, config: Dict[str, Any]) -> bool:
        return "registry_url" in config or "organization" in config

    async def discover(self, config: Dict[str, Any]) -> List[DiscoveredAsset]:
        return await self._mock_discover(config)

    @abstractmethod
    async def _mock_discover(self, config: Dict[str, Any]) -> List[DiscoveredAsset]:
        pass


class DockerHubDiscoveryProvider(RegistryDiscoveryProvider):
    """Discover assets from Docker Hub."""

    def __init__(self):
        super().__init__("dockerhub", DiscoverySource.REGISTRY_DOCKERHUB)

    async def _mock_discover(self, config: Dict[str, Any]) -> List[DiscoveredAsset]:
        assets = []
        org = config.get("organization", "myorg")

        assets.append(DiscoveredAsset(
            name=f"dockerhub-{org}-webapp",
            asset_type=AssetType.CONTAINER_IMAGE,
            target=f"docker.io/{org}/webapp:latest",
            source=self.source,
            confidence=0.8,
            metadata={
                "registry": "docker.io",
                "organization": org,
                "repository": "webapp",
                "tag": "latest",
            },
            tags=["auto-discovered", "dockerhub", "container"],
        ))

        return assets


class ECRDiscoveryProvider(RegistryDiscoveryProvider):
    """Discover assets from AWS ECR."""

    def __init__(self):
        super().__init__("ecr", DiscoverySource.REGISTRY_ECR)

    async def _mock_discover(self, config: Dict[str, Any]) -> List[DiscoveredAsset]:
        assets = []
        registry_url = config.get("registry_url", "123456789012.dkr.ecr.us-east-1.amazonaws.com")

        assets.append(DiscoveredAsset(
            name=f"ecr-{registry_url.split('.')[0]}-api",
            asset_type=AssetType.CONTAINER_IMAGE,
            target=f"{registry_url}/api-service:latest",
            source=self.source,
            confidence=0.85,
            metadata={
                "registry": registry_url,
                "repository": "api-service",
                "tag": "latest",
            },
            tags=["auto-discovered", "ecr", "container"],
        ))

        return assets


class GCRDiscoveryProvider(RegistryDiscoveryProvider):
    """Discover assets from GCR/Artifact Registry."""

    def __init__(self):
        super().__init__("gcr", DiscoverySource.REGISTRY_GCR)

    async def _mock_discover(self, config: Dict[str, Any]) -> List[DiscoveredAsset]:
        assets = []
        registry_url = config.get("registry_url", "us-central1-docker.pkg.dev")

        assets.append(DiscoveredAsset(
            name=f"gcr-{registry_url.split('.')[0]}-frontend",
            asset_type=AssetType.CONTAINER_IMAGE,
            target=f"{registry_url}/my-project/frontend:latest",
            source=self.source,
            confidence=0.85,
            metadata={
                "registry": registry_url,
                "repository": "frontend",
                "tag": "latest",
            },
            tags=["auto-discovered", "gcr", "container"],
        ))

        return assets


class GHCRDiscoveryProvider(RegistryDiscoveryProvider):
    """Discover assets from GitHub Container Registry."""

    def __init__(self):
        super().__init__("ghcr", DiscoverySource.REGISTRY_GHCR)

    async def _mock_discover(self, config: Dict[str, Any]) -> List[DiscoveredAsset]:
        assets = []
        org = config.get("organization", "myorg")

        assets.append(DiscoveredAsset(
            name=f"ghcr-{org}-backend",
            asset_type=AssetType.CONTAINER_IMAGE,
            target=f"ghcr.io/{org}/backend:latest",
            source=self.source,
            confidence=0.8,
            metadata={
                "registry": "ghcr.io",
                "organization": org,
                "repository": "backend",
                "tag": "latest",
            },
            tags=["auto-discovered", "ghcr", "container", "github"],
        ))

        return assets


class RepoDiscoveryProvider(DiscoveryProvider):
    """Base class for code repository discovery."""

    def __init__(self, provider_name: str, source: DiscoverySource):
        self._provider_name = provider_name
        self._source = source

    @property
    def source(self) -> DiscoverySource:
        return self._source

    def validate_config(self, config: Dict[str, Any]) -> bool:
        return "token" in config and ("organization" in config or "user" in config)

    async def discover(self, config: Dict[str, Any]) -> List[DiscoveredAsset]:
        return await self._mock_discover(config)

    @abstractmethod
    async def _mock_discover(self, config: Dict[str, Any]) -> List[DiscoveredAsset]:
        pass


class GitHubDiscoveryProvider(RepoDiscoveryProvider):
    """Discover assets from GitHub repositories."""

    def __init__(self):
        super().__init__("github", DiscoverySource.REPO_GITHUB)

    async def _mock_discover(self, config: Dict[str, Any]) -> List[DiscoveredAsset]:
        assets = []
        org = config.get("organization", "myorg")

        # Main website repo
        assets.append(DiscoveredAsset(
            name=f"github-{org}-main-site",
            asset_type=AssetType.REPOSITORY,
            target=f"https://github.com/{org}/main-site",
            source=self.source,
            confidence=0.9,
            metadata={
                "provider": "github",
                "owner": org,
                "repo": "main-site",
                "url": f"https://github.com/{org}/main-site",
                "clone_url": f"https://github.com/{org}/main-site.git",
                "default_branch": "main",
                "language": "TypeScript",
                "topics": ["website", "react", "frontend"],
            },
            tags=["auto-discovered", "github", "repository"],
        ))

        # API repo
        assets.append(DiscoveredAsset(
            name=f"github-{org}-api-service",
            asset_type=AssetType.REPOSITORY,
            target=f"https://github.com/{org}/api-service",
            source=self.source,
            confidence=0.9,
            metadata={
                "provider": "github",
                "owner": org,
                "repo": "api-service",
                "url": f"https://github.com/{org}/api-service",
                "clone_url": f"https://github.com/{org}/api-service.git",
                "default_branch": "main",
                "language": "Go",
                "topics": ["api", "golang", "microservice"],
            },
            tags=["auto-discovered", "github", "repository", "api"],
        ))

        # Infrastructure repo
        assets.append(DiscoveredAsset(
            name=f"github-{org}-infra",
            asset_type=AssetType.REPOSITORY,
            target=f"https://github.com/{org}/infra",
            source=self.source,
            confidence=0.85,
            metadata={
                "provider": "github",
                "owner": org,
                "repo": "infra",
                "url": f"https://github.com/{org}/infra",
                "clone_url": f"https://github.com/{org}/infra.git",
                "default_branch": "main",
                "language": "HCL",
                "topics": ["terraform", "infrastructure", "aws"],
            },
            tags=["auto-discovered", "github", "repository", "infrastructure"],
        ))

        return assets


class GitLabDiscoveryProvider(RepoDiscoveryProvider):
    """Discover assets from GitLab repositories."""

    def __init__(self):
        super().__init__("gitlab", DiscoverySource.REPO_GITLAB)

    async def _mock_discover(self, config: Dict[str, Any]) -> List[DiscoveredAsset]:
        assets = []
        group = config.get("organization", "mygroup")

        assets.append(DiscoveredAsset(
            name=f"gitlab-{group}-frontend",
            asset_type=AssetType.REPOSITORY,
            target=f"https://gitlab.com/{group}/frontend",
            source=self.source,
            confidence=0.85,
            metadata={
                "provider": "gitlab",
                "group": group,
                "project": "frontend",
                "url": f"https://gitlab.com/{group}/frontend",
                "clone_url": f"https://gitlab.com/{group}/frontend.git",
                "default_branch": "main",
            },
            tags=["auto-discovered", "gitlab", "repository"],
        ))

        return assets


class BitbucketDiscoveryProvider(RepoDiscoveryProvider):
    """Discover assets from Bitbucket repositories."""

    def __init__(self):
        super().__init__("bitbucket", DiscoverySource.REPO_BITBUCKET)

    async def _mock_discover(self, config: Dict[str, Any]) -> List[DiscoveredAsset]:
        assets = []
        workspace = config.get("organization", "myworkspace")

        assets.append(DiscoveredAsset(
            name=f"bitbucket-{workspace}-mobile-app",
            asset_type=AssetType.REPOSITORY,
            target=f"https://bitbucket.org/{workspace}/mobile-app",
            source=self.source,
            confidence=0.85,
            metadata={
                "provider": "bitbucket",
                "workspace": workspace,
                "repo": "mobile-app",
                "url": f"https://bitbucket.org/{workspace}/mobile-app",
                "clone_url": f"https://bitbucket.org/{workspace}/mobile-app.git",
                "default_branch": "master",
            },
            tags=["auto-discovered", "bitbucket", "repository", "mobile"],
        ))

        return assets


# Provider registry
_PROVIDERS: Dict[DiscoverySource, DiscoveryProvider] = {
    DiscoverySource.DNS: DNSDiscoveryProvider(),
    DiscoverySource.CLOUD_AWS: AWSDiscoveryProvider("aws"),
    DiscoverySource.CLOUD_GCP: GCPDiscoveryProvider("gcp"),
    DiscoverySource.CLOUD_AZURE: AzureDiscoveryProvider("azure"),
    DiscoverySource.REGISTRY_DOCKERHUB: DockerHubDiscoveryProvider(),
    DiscoverySource.REGISTRY_ECR: ECRDiscoveryProvider(),
    DiscoverySource.REGISTRY_GCR: GCRDiscoveryProvider(),
    DiscoverySource.REGISTRY_GHCR: GHCRDiscoveryProvider(),
    DiscoverySource.REPO_GITHUB: GitHubDiscoveryProvider(),
    DiscoverySource.REPO_GITLAB: GitLabDiscoveryProvider(),
    DiscoverySource.REPO_BITBUCKET: BitbucketDiscoveryProvider(),
}


def get_provider(source: DiscoverySource) -> Optional[DiscoveryProvider]:
    """Get a discovery provider by source."""
    return _PROVIDERS.get(source)


def list_providers() -> List[Dict[str, Any]]:
    """List all available discovery providers."""
    return [
        {
            "source": source.value,
            "name": source.value.replace("_", " ").title(),
            "description": _get_provider_description(source),
        }
        for source in _PROVIDERS.keys()
    ]


def _get_provider_description(source: DiscoverySource) -> str:
    descriptions = {
        DiscoverySource.DNS: "Subdomain enumeration via DNS resolution",
        DiscoverySource.CLOUD_AWS: "Discover AWS resources (ALB, API Gateway, ECR, etc.)",
        DiscoverySource.CLOUD_GCP: "Discover GCP resources (Cloud Run, Artifact Registry, etc.)",
        DiscoverySource.CLOUD_AZURE: "Discover Azure resources (Front Door, ACR, etc.)",
        DiscoverySource.REGISTRY_DOCKERHUB: "Discover Docker Hub container images",
        DiscoverySource.REGISTRY_ECR: "Discover AWS ECR container images",
        DiscoverySource.REGISTRY_GCR: "Discover GCP Artifact Registry/GCR container images",
        DiscoverySource.REGISTRY_GHCR: "Discover GitHub Container Registry images",
        DiscoverySource.REPO_GITHUB: "Discover GitHub repositories",
        DiscoverySource.REPO_GITLAB: "Discover GitLab repositories",
        DiscoverySource.REPO_BITBUCKET: "Discover Bitbucket repositories",
    }
    return descriptions.get(source, "")


@dataclass
class DiscoveryJob:
    """A discovery job configuration and results."""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    project_id: str = ""
    name: str = ""
    sources: List[DiscoverySource] = field(default_factory=list)
    configs: Dict[DiscoverySource, Dict[str, Any]] = field(default_factory=dict)
    status: str = "pending"  # pending, running, completed, failed
    discovered_assets: List[DiscoveredAsset] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None


class DiscoveryEngine:
    """Main engine for running asset discovery jobs."""

    def __init__(self):
        self._jobs: Dict[str, DiscoveryJob] = {}

    def create_job(
        self,
        project_id: str,
        name: str,
        sources: List[DiscoverySource],
        configs: Dict[DiscoverySource, Dict[str, Any]],
    ) -> DiscoveryJob:
        """Create a new discovery job."""
        job = DiscoveryJob(
            project_id=project_id,
            name=name,
            sources=sources,
            configs=configs,
        )
        self._jobs[job.id] = job
        return job

    def get_job(self, job_id: str) -> Optional[DiscoveryJob]:
        """Get a discovery job by ID."""
        return self._jobs.get(job_id)

    def list_jobs(self, project_id: Optional[str] = None) -> List[DiscoveryJob]:
        """List discovery jobs, optionally filtered by project."""
        jobs = list(self._jobs.values())
        if project_id:
            jobs = [j for j in jobs if j.project_id == project_id]
        return sorted(jobs, key=lambda j: j.created_at, reverse=True)

    async def run_job(self, job_id: str) -> DiscoveryJob:
        """Run a discovery job asynchronously."""
        job = self._jobs.get(job_id)
        if not job:
            raise ValueError(f"Job {job_id} not found")

        job.status = "running"
        job.started_at = datetime.now(timezone.utc)
        all_assets: List[DiscoveredAsset] = []
        all_errors: List[str] = []

        for source in job.sources:
            provider = get_provider(source)
            if not provider:
                all_errors.append(f"Unknown discovery source: {source.value}")
                continue

            config = job.configs.get(source, {})
            if not provider.validate_config(config):
                all_errors.append(f"Invalid config for {source.value}")
                continue

            try:
                assets = await provider.discover(config)
                all_assets.extend(assets)
            except Exception as e:
                all_errors.append(f"{source.value}: {str(e)}")

        job.discovered_assets = all_assets
        job.errors = all_errors
        job.status = "completed" if not all_errors else "completed_with_errors"
        job.completed_at = datetime.now(timezone.utc)

        return job

    async def run_discovery(
        self,
        project_id: str,
        sources: List[DiscoverySource],
        configs: Dict[DiscoverySource, Dict[str, Any]],
    ) -> List[DiscoveredAsset]:
        """Run discovery directly and return assets (for synchronous use)."""
        all_assets: List[DiscoveredAsset] = []

        for source in sources:
            provider = get_provider(source)
            if not provider:
                continue

            config = configs.get(source, {})
            if not provider.validate_config(config):
                continue

            try:
                assets = await provider.discover(config)
                all_assets.extend(assets)
            except Exception:
                continue

        return all_assets


# Global engine instance
discovery_engine = DiscoveryEngine()