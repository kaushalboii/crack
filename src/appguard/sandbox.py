"""Hardened sandbox execution, workspace containment, and target authorization policy."""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

SENSITIVE_ENV_PREFIXES = (
    "AWS_",
    "AZURE_",
    "GCP_",
    "GOOGLE_",
    "OPENAI_",
    "ANTHROPIC_",
    "GEMINI_",
    "GITHUB_",
    "GH_",
    "NPM_",
    "PYPI_",
    "DOCKER_",
    "STRIPE_",
    "DATABASE_",
)

SENSITIVE_ENV_KEYS = {
    "API_KEY",
    "SECRET_KEY",
    "PRIVATE_KEY",
    "ACCESS_TOKEN",
    "AUTH_TOKEN",
}


class SandboxViolationError(RuntimeError):
    """Raised when an operation violates containment or authorization rules."""


@dataclass(frozen=True)
class AuthorizationPolicy:
    """Enforces safe target boundaries so the tool only audits authorized local repos."""

    allow_local_repos: bool = True
    allow_external_urls: bool = False
    verified_domains: tuple = ()

    def validate_local_repo(self, path: Path) -> Path:
        if not self.allow_local_repos:
            raise SandboxViolationError("Local repository scanning is disabled by policy.")
        resolved = path.resolve()
        if not resolved.exists() or not resolved.is_dir():
            raise SandboxViolationError(f"Target repository must be an existing directory: {path}")
        return resolved

    def validate_target_url(self, url: str) -> None:
        if not self.allow_external_urls:
            raise SandboxViolationError(
                "External URL scanning is disabled; audit local repositories or verified local sandboxes only."
            )
        lowered = url.lower()
        if not any(domain.lower() in lowered for domain in self.verified_domains):
            raise SandboxViolationError(
                "Target URL is not in verified_domains. Ownership verification is required."
            )


@dataclass
class CommandResult:
    """Result of a sandboxed command execution."""

    command: List[str]
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


def sanitized_env(extra_env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Return a clean environment stripped of host credentials and tokens."""
    clean: Dict[str, str] = {}
    for key, value in os.environ.items():
        upper = key.upper()
        if upper in SENSITIVE_ENV_KEYS or any(upper.startswith(p) for p in SENSITIVE_ENV_PREFIXES):
            continue
        clean[key] = value
    clean["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra_env:
        clean.update(extra_env)
    return clean


class WorkspaceSandbox:
    """Containment and execution boundary for untrusted repository operations."""

    def __init__(
        self,
        repo_root: Path,
        policy: Optional[AuthorizationPolicy] = None,
        prefer_docker: bool = False,
        docker_image: str = "python:3.11-slim",
        timeout_seconds: int = 60,
    ) -> None:
        self.policy = policy or AuthorizationPolicy()
        self.repo_root = self.policy.validate_local_repo(repo_root)
        self.prefer_docker = prefer_docker
        self.docker_image = docker_image
        self.timeout_seconds = timeout_seconds

    def resolve_in_root(self, candidate: Path) -> Path:
        """Resolve a path and guarantee it cannot escape repo_root via traversal or symlinks."""
        target = candidate if candidate.is_absolute() else (self.repo_root / candidate)
        resolved = target.resolve()
        try:
            resolved.relative_to(self.repo_root)
        except ValueError as exc:
            raise SandboxViolationError(
                f"Path escapes repository sandbox: {candidate}"
            ) from exc
        return resolved

    def docker_available(self) -> bool:
        return shutil.which("docker") is not None

    def run(
        self,
        command: List[str],
        cwd: Optional[Path] = None,
        timeout_seconds: Optional[int] = None,
        extra_env: Optional[Dict[str, str]] = None,
    ) -> CommandResult:
        """Execute a command inside the repository boundary (with Docker isolation when enabled)."""
        if not command:
            raise ValueError("Command must not be empty.")

        workdir = self.resolve_in_root(cwd or self.repo_root)
        effective_timeout = timeout_seconds or self.timeout_seconds

        if self.prefer_docker and self.docker_available():
            rel_workdir = workdir.relative_to(self.repo_root).as_posix()
            container_workdir = "/workspace" if rel_workdir == "." else f"/workspace/{rel_workdir}"
            exec_cmd = [
                "docker",
                "run",
                "--rm",
                "--network=none",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges:true",
                "--pids-limit=128",
                "--memory=1g",
                "--cpus=1.0",
                "-v",
                f"{self.repo_root}:/workspace:rw",
                "-w",
                container_workdir,
                self.docker_image,
                *command,
            ]
            run_cwd = self.repo_root
        else:
            exec_cmd = command
            run_cwd = workdir

        try:
            completed = subprocess.run(
                exec_cmd,
                cwd=str(run_cwd),
                env=sanitized_env(extra_env),
                capture_output=True,
                text=True,
                timeout=effective_timeout,
                check=False,
            )
            return CommandResult(
                command=command,
                returncode=completed.returncode,
                stdout=completed.stdout,
                stderr=completed.stderr,
                timed_out=False,
            )
        except subprocess.TimeoutExpired as exc:
            return CommandResult(
                command=command,
                returncode=124,
                stdout=exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or ""),
                stderr=exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "Command timed out"),
                timed_out=True,
            )
        except OSError as exc:
            return CommandResult(
                command=command,
                returncode=127,
                stdout="",
                stderr=str(exc),
                timed_out=False,
            )
