"""Universal project and monorepo detector across small and large codebases."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from appguard.models import ProjectProfile, ScanUnit

IGNORED_DIRS: Set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".appguard",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "target",
    "dist",
    "build",
    ".next",
    ".nuxt",
    "vendor",
}

MANIFEST_ECOSYSTEMS: Dict[str, str] = {
    "pyproject.toml": "python",
    "requirements.txt": "python",
    "setup.py": "python",
    "Pipfile": "python",
    "package.json": "node",
    "Cargo.toml": "rust",
    "go.mod": "go",
    "pom.xml": "java-maven",
    "build.gradle": "java-gradle",
    "build.gradle.kts": "java-gradle",
    "composer.json": "php",
    "Gemfile": "ruby",
}

EXTENSION_ECOSYSTEMS: Dict[str, str] = {
    ".py": "python",
    ".js": "node",
    ".mjs": "node",
    ".cjs": "node",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".jsx": "node",
    ".rs": "rust",
    ".go": "go",
    ".java": "java",
    ".kt": "kotlin",
    ".php": "php",
    ".rb": "ruby",
    ".tf": "terraform",
}


def _infer_commands(unit_dir: Path, ecosystems: List[str], manifests: List[str]) -> Tuple[Optional[List[str]], Optional[List[str]]]:
    """Infer safe default test and syntax-check commands from manifests."""
    test_cmd: Optional[List[str]] = None
    syntax_cmd: Optional[List[str]] = None

    if "python" in ecosystems:
        syntax_cmd = ["python3", "-m", "compileall", "-q", "."]
        if (unit_dir / "tests").is_dir() or "pyproject.toml" in manifests:
            test_cmd = ["python3", "-m", "unittest", "discover", "-s", "tests"]

    if "node" in ecosystems or "typescript" in ecosystems:
        pkg_path = unit_dir / "package.json"
        if pkg_path.is_file():
            try:
                pkg = json.loads(pkg_path.read_text(encoding="utf-8", errors="replace"))
                scripts = pkg.get("scripts") or {}
                if isinstance(scripts, dict) and "test" in scripts:
                    test_cmd = ["npm", "test", "--", "--watchAll=false"]
                if isinstance(scripts, dict) and "typecheck" in scripts:
                    syntax_cmd = ["npm", "run", "typecheck"]
            except json.JSONDecodeError:
                pass

    if "rust" in ecosystems:
        syntax_cmd = ["cargo", "check", "--quiet"]
        test_cmd = ["cargo", "test", "--quiet"]

    if "go" in ecosystems:
        syntax_cmd = ["go", "vet", "./..."]
        test_cmd = ["go", "test", "./..."]

    return test_cmd, syntax_cmd


def iter_repo_files(root: Path) -> List[Path]:
    """Walk repository files safely, skipping build artifacts and symlinks outside root."""
    resolved_root = root.resolve()
    files: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
        current_dir = Path(dirpath)
        for name in sorted(filenames):
            candidate = current_dir / name
            if candidate.is_symlink():
                try:
                    target = candidate.resolve()
                    target.relative_to(resolved_root)
                except (OSError, ValueError):
                    continue
            files.append(candidate)
    return files


def detect_project(root_path: Path) -> ProjectProfile:
    """Detect languages, frameworks, infra files, and monorepo ScanUnits."""
    root = root_path.resolve()
    if not root.is_dir():
        raise ValueError(f"Repository path does not exist or is not a directory: {root}")

    all_files = iter_repo_files(root)
    global_ecosystems: Set[str] = set()
    dockerfiles: List[str] = []
    ci_workflows: List[str] = []
    iac_files: List[str] = []

    manifests_by_dir: Dict[Path, List[str]] = {}
    extensions_by_dir: Dict[Path, Set[str]] = {}

    for file_path in all_files:
        rel = file_path.relative_to(root).as_posix()
        name = file_path.name

        if name == "Dockerfile" or name.startswith("Dockerfile."):
            dockerfiles.append(rel)
            global_ecosystems.add("docker")
        if rel.startswith(".github/workflows/") and (name.endswith(".yml") or name.endswith(".yaml")):
            ci_workflows.append(rel)
        if file_path.suffix == ".tf" or name in {"docker-compose.yml", "docker-compose.yaml"}:
            iac_files.append(rel)

        if name in MANIFEST_ECOSYSTEMS:
            manifests_by_dir.setdefault(file_path.parent, []).append(name)
            global_ecosystems.add(MANIFEST_ECOSYSTEMS[name])

        ext_eco = EXTENSION_ECOSYSTEMS.get(file_path.suffix.lower())
        if ext_eco:
            global_ecosystems.add(ext_eco)
            extensions_by_dir.setdefault(file_path.parent, set()).add(ext_eco)

    scan_units: List[ScanUnit] = []
    if manifests_by_dir:
        for unit_dir in sorted(manifests_by_dir.keys()):
            manifests = sorted(manifests_by_dir[unit_dir])
            ecos = sorted({MANIFEST_ECOSYSTEMS[m] for m in manifests if m in MANIFEST_ECOSYSTEMS})
            rel_dir = unit_dir.relative_to(root).as_posix()
            unit_name = "root" if rel_dir == "." else rel_dir
            test_cmd, syntax_cmd = _infer_commands(unit_dir, ecos, manifests)
            scan_units.append(
                ScanUnit(
                    name=unit_name,
                    root=str(unit_dir),
                    ecosystems=ecos,
                    manifests=manifests,
                    test_command=test_cmd,
                    syntax_command=syntax_cmd,
                )
            )
    else:
        ecos = sorted(global_ecosystems)
        test_cmd, syntax_cmd = _infer_commands(root, ecos, [])
        scan_units.append(
            ScanUnit(
                name="root",
                root=str(root),
                ecosystems=ecos,
                manifests=[],
                test_command=test_cmd,
                syntax_command=syntax_cmd,
            )
        )

    return ProjectProfile(
        root=str(root),
        ecosystems=sorted(global_ecosystems),
        scan_units=scan_units,
        dockerfiles=sorted(dockerfiles),
        ci_workflows=sorted(ci_workflows),
        iac_files=sorted(iac_files),
    )
