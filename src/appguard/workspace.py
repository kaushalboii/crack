"""Scoped audit workspace management (.appguard/scope.json, reports, patches)."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import List

from appguard.sandbox import WorkspaceSandbox


@dataclass
class AuditScope:
    """Explicit scope boundaries for an audit workspace."""

    project_name: str
    include_paths: List[str] = field(default_factory=lambda: ["."])
    exclude_paths: List[str] = field(default_factory=lambda: ["docs", "examples"])
    fail_on_severity: str = "high"


def init_audit_workspace(repo_path: Path) -> Path:
    """Scaffold .appguard/ directory with scope.json and reports folder."""
    sandbox = WorkspaceSandbox(repo_path)
    appguard_dir = sandbox.resolve_in_root(Path(".appguard"))
    reports_dir = appguard_dir / "reports"
    patches_dir = appguard_dir / "patches"

    appguard_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)
    patches_dir.mkdir(parents=True, exist_ok=True)

    scope_file = appguard_dir / "scope.json"
    if not scope_file.exists():
        scope = AuditScope(project_name=sandbox.repo_root.name)
        scope_file.write_text(json.dumps(asdict(scope), indent=2) + "\n", encoding="utf-8")

    return appguard_dir


def load_scope(repo_path: Path) -> AuditScope:
    """Load .appguard/scope.json if present, or return defaults."""
    scope_file = repo_path.resolve() / ".appguard" / "scope.json"
    if not scope_file.is_file():
        return AuditScope(project_name=repo_path.resolve().name)
    try:
        data = json.loads(scope_file.read_text(encoding="utf-8"))
        return AuditScope(
            project_name=str(data.get("project_name", repo_path.resolve().name)),
            include_paths=list(data.get("include_paths", ["."])),
            exclude_paths=list(data.get("exclude_paths", [])),
            fail_on_severity=str(data.get("fail_on_severity", "high")),
        )
    except (json.JSONDecodeError, TypeError):
        return AuditScope(project_name=repo_path.resolve().name)
