"""6-phase authorized engagement tracker (.appguard/engagement.json)."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from appguard.bughunter.catalog import PHASES
from appguard.workspace import init_audit_workspace


@dataclass
class EngagementState:
    """Persistent state for a 6-phase CRACK BugHunter engagement."""

    program_name: str
    target_root: str
    authorized_scope: List[str] = field(default_factory=list)
    excluded_paths: List[str] = field(default_factory=lambda: ["docs", "examples", "tests"])
    authorization_note: str = "Authorized local/self-hosted security assessment"
    current_phase: str = "scope"
    completed_phases: List[str] = field(default_factory=list)
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def init_engagement(
    repo_path: Path,
    program_name: Optional[str] = None,
    authorized_scope: Optional[List[str]] = None,
    excluded_paths: Optional[List[str]] = None,
    authorization_note: Optional[str] = None,
) -> EngagementState:
    """Initialize .appguard/ workspace and write .appguard/engagement.json."""
    appguard_dir = init_audit_workspace(repo_path)
    engagement_file = appguard_dir / "engagement.json"
    scope_file = appguard_dir / "scope.json"

    resolved_root = appguard_dir.parent
    prog = program_name or resolved_root.name
    excludes = list(excluded_paths) if excluded_paths is not None else ["docs", "examples", "tests"]

    # Keep .appguard/scope.json synchronized with excluded_paths
    scope_payload = {
        "project_name": prog,
        "include_paths": ["."],
        "exclude_paths": excludes,
        "fail_on_severity": "high",
    }
    scope_file.write_text(json.dumps(scope_payload, indent=2) + "\n", encoding="utf-8")

    state = EngagementState(
        program_name=prog,
        target_root=str(resolved_root),
        authorized_scope=list(authorized_scope) if authorized_scope else [str(resolved_root)],
        excluded_paths=excludes,
        authorization_note=authorization_note or "Authorized security assessment",
        current_phase="scope",
        completed_phases=["scope"],
    )
    engagement_file.write_text(json.dumps(state.to_dict(), indent=2) + "\n", encoding="utf-8")
    return state


def load_engagement(repo_path: Path) -> EngagementState:
    """Load .appguard/engagement.json if present, or return defaults."""
    resolved = repo_path.resolve()
    engagement_file = resolved / ".appguard" / "engagement.json"
    if not engagement_file.is_file():
        return EngagementState(program_name=resolved.name, target_root=str(resolved))
    try:
        data = json.loads(engagement_file.read_text(encoding="utf-8"))
        return EngagementState(
            program_name=str(data.get("program_name", resolved.name)),
            target_root=str(data.get("target_root", str(resolved))),
            authorized_scope=list(data.get("authorized_scope", [str(resolved)])),
            excluded_paths=list(data.get("excluded_paths", ["docs", "examples", "tests"])),
            authorization_note=str(data.get("authorization_note", "Authorized security assessment")),
            current_phase=str(data.get("current_phase", "scope")),
            completed_phases=list(data.get("completed_phases", [])),
            updated_at=str(data.get("updated_at", datetime.now(timezone.utc).isoformat())),
        )
    except (json.JSONDecodeError, TypeError):
        return EngagementState(program_name=resolved.name, target_root=str(resolved))


def advance_phase(repo_path: Path, phase_key: str) -> EngagementState:
    """Mark a valid phase as completed and advance engagement state."""
    valid_keys = {p.key for p in PHASES}
    if phase_key not in valid_keys:
        raise ValueError(f"Unknown phase '{phase_key}'. Expected one of: {', '.join(sorted(valid_keys))}")

    appguard_dir = init_audit_workspace(repo_path)
    state = load_engagement(repo_path)
    if phase_key not in state.completed_phases:
        state.completed_phases.append(phase_key)
    state.current_phase = phase_key
    state.updated_at = datetime.now(timezone.utc).isoformat()

    engagement_file = appguard_dir / "engagement.json"
    engagement_file.write_text(json.dumps(state.to_dict(), indent=2) + "\n", encoding="utf-8")
    return state
