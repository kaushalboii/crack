"""Command-line interface for AppGuard."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from appguard.detector import detect_project
from appguard.pipeline import format_markdown_report, run_scan
from appguard.playbooks import PLAYBOOKS
from appguard.sandbox import SandboxViolationError
from appguard.workspace import init_audit_workspace


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="appguard",
        description="Universal sandboxed AppSec scanner, playbook engine, and test-verified bug remediator.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Initialize a scoped .appguard/ audit workspace in a repo.")
    p_init.add_argument("path", type=Path, help="Path to local repository.")

    p_detect = sub.add_parser("detect", help="Inspect ecosystems, monorepo units, and test commands.")
    p_detect.add_argument("path", type=Path, help="Path to local repository.")

    sub.add_parser("playbooks", help="List built-in defensive vulnerability & verification playbooks.")

    p_scan = sub.add_parser("scan", help="Run multi-layer static, secret, surface, and dependency scans.")
    p_scan.add_argument("path", type=Path, help="Path to local repository.")
    p_scan.add_argument("--format", choices=("markdown", "json", "sarif"), default="markdown")
    p_scan.add_argument("--docker", action="store_true", help="Run external commands in hardened Docker containers.")
    p_scan.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low"),
        default=None,
        help="Exit non-zero if any finding meets or exceeds this severity.",
    )

    p_fix = sub.add_parser("fix", help="Generate and 4-gate verify deterministic security fixes.")
    p_fix.add_argument("path", type=Path, help="Path to local repository.")
    p_fix.add_argument("--dry-run", action="store_true", help="Verify fixes and roll back changes instead of writing.")
    p_fix.add_argument("--docker", action="store_true", help="Run verification commands in hardened Docker containers.")
    p_fix.add_argument("--require-tests", action="store_true", help="Reject fixes if the unit has no test suite.")
    p_fix.add_argument("--format", choices=("markdown", "json"), default="markdown")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "init":
            ws_dir = init_audit_workspace(args.path)
            print(f"Initialized scoped audit workspace at {ws_dir}")
            return 0

        if args.command == "playbooks":
            for key, pb in PLAYBOOKS.items():
                print(f"[{key}] {pb.vuln_class} ({', '.join(pb.cwes)})")
                print(f"  Fix: {pb.proper_fix}")
                print(f"  Verify: {pb.verification_test}")
            return 0

        if args.command == "detect":
            profile = detect_project(args.path)
            print(json.dumps(profile.to_dict(), indent=2))
            return 0

        if args.command == "scan":
            report = run_scan(args.path, prefer_docker=args.docker, apply_fixes=False)
            if args.format == "json":
                print(json.dumps(report.to_dict(), indent=2))
            elif args.format == "sarif":
                print(json.dumps(report.to_sarif(), indent=2))
            else:
                print(format_markdown_report(report))

            if args.fail_on:
                from appguard.models import Severity

                threshold = Severity(args.fail_on).rank
                if any(f.severity.rank >= threshold for f in report.findings):
                    return 2
            return 0

        if args.command == "fix":
            report = run_scan(
                args.path,
                prefer_docker=args.docker,
                apply_fixes=True,
                dry_run=args.dry_run,
                require_tests=args.require_tests,
            )
            if args.format == "json":
                print(json.dumps(report.to_dict(), indent=2))
            else:
                print(format_markdown_report(report))
            return 0

    except (SandboxViolationError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
