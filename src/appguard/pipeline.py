"""End-to-end scan, triage, attack-surface mapping, and test-verified remediation orchestrator."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Dict, List, Optional, Set

from appguard.analyzers import (
    AttackSurfaceAnalyzer,
    DependencyAnalyzer,
    SecretAnalyzer,
    StaticRulesAnalyzer,
)
from appguard.detector import detect_project, iter_repo_files
from appguard.models import Finding, ProjectProfile, ScanReport, ScanUnit, VerificationResult
from appguard.remediator import DeterministicRemediator, FixVerifier
from appguard.sandbox import AuthorizationPolicy, WorkspaceSandbox
from appguard.triage import triage_finding
from appguard.workspace import load_scope


def _partition_files_by_unit(profile: ProjectProfile) -> Dict[str, List[Path]]:
    """Assign each repo file to its most specific ScanUnit to avoid duplicate scanning in monorepos."""
    root = Path(profile.root)
    all_files = iter_repo_files(root)
    units_sorted = sorted(
        profile.scan_units,
        key=lambda u: len(Path(u.root).parts),
        reverse=True,
    )
    assigned: Dict[str, List[Path]] = {u.name: [] for u in profile.scan_units}

    for file_path in all_files:
        for unit in units_sorted:
            unit_root = Path(unit.root)
            try:
                file_path.relative_to(unit_root)
                assigned[unit.name].append(file_path)
                break
            except ValueError:
                continue
    return assigned


def run_scan(
    repo_path: Path,
    prefer_docker: bool = False,
    apply_fixes: bool = False,
    dry_run: bool = True,
    require_tests: bool = False,
    policy: Optional[AuthorizationPolicy] = None,
) -> ScanReport:
    """Detect project stacks, map attack surface, scan units, triage findings, and optionally fix."""
    sandbox = WorkspaceSandbox(repo_path, policy=policy, prefer_docker=prefer_docker)
    profile: ProjectProfile = detect_project(sandbox.repo_root)
    scope = load_scope(sandbox.repo_root)
    unit_files = _partition_files_by_unit(profile)

    surface_analyzer = AttackSurfaceAnalyzer()
    analyzers = [
        SecretAnalyzer(),
        StaticRulesAnalyzer(),
        DependencyAnalyzer(sandbox=sandbox),
        surface_analyzer,
    ]

    exposed_files: Set[str] = set()
    for ep in surface_analyzer.discover_endpoints(profile, iter_repo_files(sandbox.repo_root)):
        exposed_files.add(ep.file_path)

    def _scan_unit(unit: ScanUnit) -> List[Finding]:
        files = unit_files.get(unit.name, [])
        unit_findings: List[Finding] = []
        for analyzer in analyzers:
            unit_findings.extend(analyzer.analyze(profile, unit, files))
        return unit_findings

    raw_findings: List[Finding] = []
    max_workers = min(8, max(1, len(profile.scan_units)))
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        for result in pool.map(_scan_unit, profile.scan_units):
            raw_findings.extend(result)

    deduped: Dict[str, Finding] = {}
    for finding in raw_findings:
        decision = triage_finding(
            finding,
            exclude_paths=scope.exclude_paths,
            exposed_files=exposed_files,
        )
        if not decision.accepted:
            continue
        deduped.setdefault(finding.fingerprint, finding)

    findings = sorted(
        deduped.values(),
        key=lambda f: (
            -f.severity.rank,
            0 if f.metadata.get("exposure") == "external_surface" else 1,
            f.file_path,
            f.line,
            f.rule_id,
        ),
    )

    verifications: List[VerificationResult] = []
    if apply_fixes:
        remediator = DeterministicRemediator()
        verifier = FixVerifier(require_tests=require_tests)
        units_by_name = {u.name: u for u in profile.scan_units}

        for finding in findings:
            if not remediator.supports(finding.rule_id):
                continue
            built = remediator.build_patch(sandbox, finding)
            if built is None:
                continue
            patch, original_text, updated_text = built
            unit = units_by_name.get(finding.unit_name, profile.scan_units[0])
            verification = verifier.verify_and_apply(
                sandbox=sandbox,
                profile=profile,
                unit=unit,
                finding=finding,
                patch=patch,
                original_text=original_text,
                updated_text=updated_text,
                dry_run=dry_run,
            )
            verifications.append(verification)

    return ScanReport(profile=profile, findings=findings, verifications=verifications)


def format_markdown_report(report: ScanReport) -> str:
    """Render a human-readable Markdown summary report with exposure & playbook hints."""
    counts = report.summary_counts()
    lines: List[str] = [
        "# AppGuard Security & Bug Audit Report",
        "",
        f"- **Repository:** `{report.profile.root}`",
        f"- **Detected Ecosystems:** {', '.join(report.profile.ecosystems) or 'none'}",
        f"- **Scan Units:** {len(report.profile.scan_units)}",
        f"- **Total Findings:** {len(report.findings)} "
        f"(critical: {counts['critical']}, high: {counts['high']}, "
        f"medium: {counts['medium']}, low: {counts['low']}, info: {counts['info']})",
        "",
    ]

    if report.findings:
        lines.extend(
            [
                "## Findings",
                "",
                "| Severity | Exposure | Rule | Location | Title | Fix Strategy |",
                "| :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for f in report.findings:
            exposure = f.metadata.get("exposure", "internal")
            lines.append(
                f"| `{f.severity.value.upper()}` | `{exposure}` | `{f.rule_id}` | `{f.file_path}:{f.line}` | {f.title} | `{f.fix_strategy.value}` |"
            )
    else:
        lines.append("## Findings\n\nNo findings detected.")

    if report.verifications:
        lines.extend(["", "## Remediation Verifications", ""])
        for v in report.verifications:
            status = "APPLIED" if v.patch.applied else ("VERIFIED (DRY-RUN)" if v.accepted else "ROLLED BACK")
            lines.append(f"- **{status}** `{v.patch.rule_id}` in `{v.patch.file_path}`: {v.patch.description}")

    return "\n".join(lines) + "\n"
