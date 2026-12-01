"""Dependency hygiene checks and optional external scanner integration (OSV/Semgrep)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import List, Optional

from appguard.analyzers.base import read_text_safely
from appguard.models import Finding, FixStrategy, ProjectProfile, ScanUnit, Severity
from appguard.sandbox import WorkspaceSandbox


class DependencyAnalyzer:
    """Checks dependency pinning, missing lockfiles, and delegates to osv-scanner when installed."""

    name = "dependencies"

    def __init__(self, sandbox: Optional[WorkspaceSandbox] = None) -> None:
        self.sandbox = sandbox

    def analyze(self, profile: ProjectProfile, unit: ScanUnit, files: List[Path]) -> List[Finding]:
        root = Path(profile.root)
        unit_root = Path(unit.root)
        findings: List[Finding] = []

        # 1. Node lockfile hygiene
        pkg_json = unit_root / "package.json"
        if pkg_json.is_file():
            has_lock = any(
                (unit_root / name).is_file()
                for name in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb")
            )
            if not has_lock:
                findings.append(
                    Finding(
                        rule_id="DEP-MISSING-NODE-LOCKFILE",
                        title="Node project missing dependency lockfile",
                        description="Without a lockfile, installs can pull unverified transitive dependency versions.",
                        severity=Severity.LOW,
                        file_path=pkg_json.relative_to(root).as_posix(),
                        line=1,
                        analyzer=self.name,
                        cwe="CWE-829",
                        recommendation="Commit package-lock.json, yarn.lock, or pnpm-lock.yaml.",
                        unit_name=unit.name,
                        confidence="high",
                    )
                )

        # 2. Unpinned requirements.txt entries
        req_file = unit_root / "requirements.txt"
        if req_file.is_file():
            lines = read_text_safely(req_file) or []
            rel_req = req_file.relative_to(root).as_posix()
            for idx, raw in enumerate(lines, start=1):
                line = raw.strip()
                if not line or line.startswith(("#", "-")):
                    continue
                if "==" not in line and "@" not in line:
                    findings.append(
                        Finding(
                            rule_id="DEP-UNPINNED-PYTHON-REQ",
                            title="Unpinned Python dependency in requirements.txt",
                            description="Unpinned requirements can silently introduce breaking changes or supply-chain regressions.",
                            severity=Severity.LOW,
                            file_path=rel_req,
                            line=idx,
                            analyzer=self.name,
                            cwe="CWE-829",
                            snippet=line[:150],
                            recommendation="Pin exact versions (e.g., package==1.2.3) or use a lockfile.",
                            unit_name=unit.name,
                            confidence="high",
                        )
                    )

        # 3. Optional OSV-Scanner integration if binary is installed
        if self.sandbox is not None and shutil.which("osv-scanner"):
            findings.extend(self._run_osv_scanner(root, unit_root, unit.name))

        return findings

    def _run_osv_scanner(self, repo_root: Path, unit_root: Path, unit_name: str) -> List[Finding]:
        assert self.sandbox is not None
        result = self.sandbox.run(
            ["osv-scanner", "--format=json", "-r", "."],
            cwd=unit_root,
            timeout_seconds=45,
        )
        if not result.stdout.strip():
            return []
        try:
            payload = json.loads(result.stdout)
        except json.JSONDecodeError:
            return []

        findings: List[Finding] = []
        for entry in payload.get("results", []):
            source_path = entry.get("source", {}).get("path", "")
            try:
                rel_path = Path(source_path).resolve().relative_to(repo_root).as_posix()
            except Exception:
                rel_path = source_path or "dependencies"

            for pkg in entry.get("packages", []):
                pkg_info = pkg.get("package", {})
                pkg_name = pkg_info.get("name", "unknown")
                pkg_version = pkg_info.get("version", "")
                for vuln in pkg.get("vulnerabilities", []):
                    vuln_id = vuln.get("id", "OSV-VULN")
                    summary = vuln.get("summary") or "Known vulnerability in dependency."
                    findings.append(
                        Finding(
                            rule_id=f"OSV-{vuln_id}",
                            title=f"Vulnerable dependency {pkg_name}@{pkg_version} ({vuln_id})",
                            description=summary,
                            severity=Severity.HIGH,
                            file_path=rel_path,
                            line=1,
                            analyzer=self.name,
                            cwe="CWE-1104",
                            recommendation=f"Upgrade {pkg_name} to a patched release.",
                            fix_strategy=FixStrategy.AI_WITH_VERIFICATION,
                            unit_name=unit_name,
                            confidence="high",
                        )
                    )
        return findings
