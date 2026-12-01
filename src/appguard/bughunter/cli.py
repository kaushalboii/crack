"""CRACK BugHunter CLI (`cbh` / `crack-bh`) — 6-phase security workflow, pattern catalog, and 7Q validation gate."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from appguard.bughunter.catalog import NEVER_SUBMIT_BLACKLIST, PHASES, VULN_PATTERNS, search_patterns
from appguard.bughunter.engagement import advance_phase, init_engagement, load_engagement
from appguard.bughunter.gate import filter_and_score_findings
from appguard.bughunter.reporter import render_bughunter_json, render_bughunter_markdown
from appguard.detector import detect_project, iter_repo_files
from appguard.analyzers import AttackSurfaceAnalyzer
from appguard.models import Finding, FixStrategy, Severity
from appguard.pipeline import run_scan
from appguard.sandbox import SandboxViolationError


def _repo_root_hint() -> Path:
    return Path(__file__).resolve().parents[3]


def _discover_bundled_skills() -> Dict[str, List[str]]:
    root = _repo_root_hint()
    plugin_dir = root / ".agents" / "plugins" / "crack-bughunter"
    skills = sorted(p.parent.name for p in (plugin_dir / "skills").glob("*/SKILL.md")) if (plugin_dir / "skills").is_dir() else []
    commands = sorted(p.stem for p in (plugin_dir / "commands").glob("*.md")) if (plugin_dir / "commands").is_dir() else []
    return {"skills": skills, "commands": commands}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cbh",
        description="CRACK BugHunter CLI — 6-phase authorized AppSec methodology, pattern catalog, and 7-Question Validation Gate.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Initialize a scoped 6-phase engagement workspace (.appguard/).")
    p_init.add_argument("path", type=Path, help="Path to local target repository.")
    p_init.add_argument("--program", default=None, help="Program or project name.")
    p_init.add_argument("--scope", nargs="*", default=None, help="Authorized target domains/paths.")
    p_init.add_argument("--exclude", nargs="*", default=None, help="Excluded repository path prefixes.")
    p_init.add_argument("--note", default=None, help="Authorization reference note.")

    p_phases = sub.add_parser("phases", help="Display the 6-phase BugHunter methodology and engagement status.")
    p_phases.add_argument("path", nargs="?", type=Path, default=None, help="Optional target repository path.")
    p_phases.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")

    p_patterns = sub.add_parser("patterns", help="Search the 24 curated disclosed-report vulnerability patterns.")
    p_patterns.add_argument("--category", default=None, help="Filter by category substring.")
    p_patterns.add_argument("--cwe", default=None, help="Filter by CWE ID (e.g. CWE-918).")
    p_patterns.add_argument("--search", default=None, help="Free-text keyword search.")
    p_patterns.add_argument("--blacklist", action="store_true", help="Also display the Never-Submit noise blacklist.")
    p_patterns.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")

    p_hunt = sub.add_parser("hunt", help="Run a scoped BugHunter assessment and 7-Question Validation Gate.")
    p_hunt.add_argument("path", type=Path, help="Path to local target repository.")
    p_hunt.add_argument(
        "--phase",
        choices=("all", "scope", "recon", "surface", "classify", "triage", "report"),
        default="all",
        help="Run full pipeline or stop after a specific phase.",
    )
    p_hunt.add_argument("--format", choices=("markdown", "json"), default="markdown")
    p_hunt.add_argument("--include-rejected", action="store_true", help="Include gate-rejected noise in output.")
    p_hunt.add_argument("--out", type=Path, default=None, help="Write report to a file.")

    p_triage = sub.add_parser("triage", help="Run the 7-Question Validation Gate on a JSON list of findings.")
    p_triage.add_argument("findings_json", type=Path, help="Path to JSON file containing findings list or ScanReport.")
    p_triage.add_argument("--exclude", nargs="*", default=None, help="Excluded path prefixes.")
    p_triage.add_argument("--format", choices=("markdown", "json"), default="json")

    p_report = sub.add_parser("report", help="Generate a full BugHunter Markdown/JSON report for a repository.")
    p_report.add_argument("path", type=Path, help="Path to local target repository.")
    p_report.add_argument("--format", choices=("markdown", "json"), default="markdown")
    p_report.add_argument("--include-rejected", action="store_true")
    p_report.add_argument("--out", type=Path, default=None, help="Output file path.")

    p_skills = sub.add_parser("skills", help="List bundled BugHunter skills and slash-command runbooks.")
    p_skills.add_argument("--json", action="store_true", dest="as_json")

    return parser


def _parse_findings_payload(raw: Any) -> List[Finding]:
    items = raw.get("findings", []) if isinstance(raw, dict) else raw
    parsed: List[Finding] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        sev_raw = str(item.get("severity", "medium")).lower()
        sev = Severity(sev_raw) if sev_raw in {s.value for s in Severity} else Severity.MEDIUM
        strat_raw = str(item.get("fix_strategy", "manual_review")).lower()
        strat = FixStrategy(strat_raw) if strat_raw in {f.value for f in FixStrategy} else FixStrategy.MANUAL_REVIEW
        parsed.append(
            Finding(
                rule_id=str(item.get("rule_id", "custom-finding")),
                title=str(item.get("title", "Untitled Finding")),
                description=str(item.get("description", "")),
                severity=sev,
                file_path=str(item.get("file_path", "")),
                line=int(item.get("line", 0)),
                analyzer=str(item.get("analyzer", "manual")),
                cwe=item.get("cwe"),
                snippet=str(item.get("snippet", "")),
                recommendation=str(item.get("recommendation", "")),
                fix_strategy=strat,
                unit_name=str(item.get("unit_name", "root")),
                confidence=str(item.get("confidence", "medium")),
                metadata=dict(item.get("metadata", {})),
            )
        )
    return parsed


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "init":
            state = init_engagement(
                args.path,
                program_name=args.program,
                authorized_scope=args.scope,
                excluded_paths=args.exclude,
                authorization_note=args.note,
            )
            print(json.dumps(state.to_dict(), indent=2))
            return 0

        if args.command == "phases":
            engagement = load_engagement(args.path) if args.path else None
            if args.as_json:
                print(
                    json.dumps(
                        {
                            "phases": [p.to_dict() for p in PHASES],
                            "engagement": engagement.to_dict() if engagement else None,
                        },
                        indent=2,
                    )
                )
                return 0
            completed = set(engagement.completed_phases) if engagement else set()
            for p in PHASES:
                mark = "x" if p.key in completed else " "
                print(f"[{mark}] Phase {p.number} ({p.key}) — {p.title} [{p.command} | skill:{p.skill_name}]")
                print(f"    {p.objective}")
            return 0

        if args.command == "patterns":
            matches = search_patterns(category=args.category, cwe=args.cwe, query=args.search)
            if args.as_json:
                payload: Dict[str, Any] = {
                    "count": len(matches),
                    "patterns": [m.to_dict() for m in matches],
                }
                if args.blacklist:
                    payload["never_submit_blacklist"] = list(NEVER_SUBMIT_BLACKLIST)
                print(json.dumps(payload, indent=2))
                return 0
            print(f"Matched {len(matches)}/{len(VULN_PATTERNS)} CRACK BugHunter patterns:")
            for pat in matches:
                print(f"- [{pat.id}] {pat.title} ({', '.join(pat.cwes)} | {pat.owasp} | baseline={pat.severity_baseline})")
                print(f"  Verify: {pat.verification_test}")
            if args.blacklist:
                print("\nNever-Submit Noise Blacklist:")
                for item in NEVER_SUBMIT_BLACKLIST:
                    print(f"- [{item['id']}] {item['title']}: {item['reason']}")
            return 0

        if args.command == "skills":
            bundle = _discover_bundled_skills()
            if args.as_json:
                print(json.dumps(bundle, indent=2))
            else:
                print(f"Skills ({len(bundle['skills'])}): {', '.join(bundle['skills']) or 'none'}")
                print(f"Commands ({len(bundle['commands'])}): {', '.join('/' + c for c in bundle['commands']) or 'none'}")
            return 0

        if args.command == "triage":
            raw = json.loads(args.findings_json.read_text(encoding="utf-8"))
            findings = _parse_findings_payload(raw)
            accepted, rejected = filter_and_score_findings(findings, exclude_paths=args.exclude)
            if args.format == "json":
                print(
                    json.dumps(
                        {
                            "validated_count": len(accepted),
                            "rejected_count": len(rejected),
                            "validated": [{"finding": f.to_dict(), "gate": g.to_dict()} for f, g in accepted],
                            "rejected": [{"finding": f.to_dict(), "gate": g.to_dict()} for f, g in rejected],
                        },
                        indent=2,
                    )
                )
            else:
                print(f"7-Question Validation Gate: {len(accepted)} validated, {len(rejected)} rejected")
                for f, g in accepted:
                    print(f"  [PASS {g.score}/7] {f.rule_id} @ {f.file_path}:{f.line}")
                for f, g in rejected:
                    print(f"  [FAIL {g.score}/7 {g.disposition}] {f.rule_id} @ {f.file_path}:{f.line}")
            return 0

        if args.command in ("hunt", "report"):
            engagement = load_engagement(args.path)
            phase = getattr(args, "phase", "all")

            if phase == "scope":
                state = init_engagement(args.path)
                print(json.dumps(state.to_dict(), indent=2))
                return 0

            if phase == "recon":
                profile = detect_project(args.path)
                if (args.path.resolve() / ".appguard").is_dir():
                    advance_phase(args.path, "recon")
                print(json.dumps(profile.to_dict(), indent=2))
                return 0

            if phase == "surface":
                profile = detect_project(args.path)
                endpoints = AttackSurfaceAnalyzer().discover_endpoints(profile, iter_repo_files(args.path.resolve()))
                if (args.path.resolve() / ".appguard").is_dir():
                    advance_phase(args.path, "surface")
                print(
                    json.dumps(
                        {
                            "endpoints": [
                                {"method": e.method, "route": e.route, "file_path": e.file_path, "line": e.line}
                                for e in endpoints
                            ]
                        },
                        indent=2,
                    )
                )
                return 0

            scan_report = run_scan(args.path, apply_fixes=False)
            exposed_files = {
                ep.file_path
                for ep in AttackSurfaceAnalyzer().discover_endpoints(scan_report.profile, iter_repo_files(args.path.resolve()))
            }
            accepted, rejected = filter_and_score_findings(
                scan_report.findings,
                exclude_paths=engagement.excluded_paths,
                exposed_files=exposed_files,
            )
            if (args.path.resolve() / ".appguard").is_dir():
                advance_phase(args.path, "report" if args.command == "report" or phase == "all" else phase)

            output = (
                render_bughunter_json(scan_report, accepted, rejected, engagement=engagement)
                if args.format == "json"
                else render_bughunter_markdown(
                    scan_report,
                    accepted,
                    rejected,
                    engagement=engagement,
                    include_rejected=getattr(args, "include_rejected", False),
                )
            )
            if getattr(args, "out", None):
                args.out.write_text(output, encoding="utf-8")
                print(f"Wrote BugHunter report to {args.out}")
            else:
                print(output)
            return 0

    except (SandboxViolationError, ValueError, FileNotFoundError, json.JSONDecodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
