"""Target authorization, scope validation, SSRF protection, and request budget controls."""

from __future__ import annotations

import ipaddress
import time
from dataclasses import dataclass
from typing import Callable, Optional
from urllib.parse import urlparse

from app.config import get_settings
from app.models import Asset, AssetScope


class ScopeViolationError(RuntimeError):
    """Raised when a target or request exceeds the authorized scope."""


class AssessmentCancelledError(RuntimeError):
    """Raised when an operator cancels a running assessment."""


def validate_asset_authorization(asset: Asset) -> None:
    """Ensure explicit owner authorization before any active assessment runs."""
    if not asset.authorization_confirmed:
        raise ScopeViolationError(
            f"Asset '{asset.name}' does not have confirmed ownership/authorization."
        )


def _is_forbidden_ip(hostname: str, allow_loopback: bool) -> bool:
    try:
        ip = ipaddress.ip_address(hostname)
    except ValueError:
        return False

    if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return True
    if str(ip) == "169.254.169.254":
        return True
    if ip.is_loopback:
        return not allow_loopback
    return False


def validate_url_in_scope(url: str, asset: Asset, scope: Optional[AssetScope]) -> str:
    """Validate URL scheme, hostname, allowed/excluded paths, and SSRF boundaries."""
    settings = get_settings()
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise ScopeViolationError(f"Unsupported URL scheme '{parsed.scheme}'; only http/https allowed.")
    if not parsed.hostname:
        raise ScopeViolationError(f"Invalid target URL '{url}': missing hostname.")

    hostname = parsed.hostname.lower()
    if _is_forbidden_ip(hostname, settings.allow_loopback_targets):
        raise ScopeViolationError(f"Target host '{hostname}' is blocked by SSRF/network policy.")

    target_parsed = urlparse(asset.target)
    default_domains = [target_parsed.hostname.lower()] if target_parsed.hostname else []
    allowed_domains = [d.lower().strip() for d in (scope.allowed_domains if scope else []) if d.strip()]
    effective_domains = allowed_domains or default_domains

    if effective_domains and hostname not in effective_domains:
        raise ScopeViolationError(
            f"Host '{hostname}' is outside the authorized scope ({', '.join(effective_domains)})."
        )

    req_path = parsed.path or "/"
    if scope:
        for excluded in scope.excluded_paths or []:
            ex = excluded.strip()
            if ex and (req_path == ex or req_path.startswith(ex.rstrip("/") + "/")):
                raise ScopeViolationError(f"Path '{req_path}' is excluded by scope policy ('{ex}').")

        allowed_paths = [p.strip() for p in (scope.allowed_paths or ["/"]) if p.strip()]
        if allowed_paths and "/" not in allowed_paths:
            if not any(req_path == p or req_path.startswith(p.rstrip("/") + "/") for p in allowed_paths):
                raise ScopeViolationError(f"Path '{req_path}' is not in allowed_paths.")

    return url


@dataclass
class RequestBudget:
    """Enforces request count limits, rate throttling, and cooperative cancellation."""

    max_requests: int
    rate_limit_per_second: float
    cancel_check: Optional[Callable[[], bool]] = None
    requests_used: int = 0
    _last_request_ts: float = 0.0

    def acquire(self) -> None:
        if self.cancel_check and self.cancel_check():
            raise AssessmentCancelledError("Assessment cancelled by user.")
        if self.requests_used >= self.max_requests:
            raise ScopeViolationError(f"Request budget exhausted (max_requests={self.max_requests}).")

        if self.rate_limit_per_second > 0:
            min_interval = 1.0 / self.rate_limit_per_second
            elapsed = time.monotonic() - self._last_request_ts
            if self._last_request_ts > 0 and elapsed < min_interval:
                time.sleep(min_interval - elapsed)

        self._last_request_ts = time.monotonic()
        self.requests_used += 1
