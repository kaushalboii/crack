---
name: crack-report
description: >-
  Phase 6 of CRACK BugHunter: Generate triage-ready Markdown/JSON/SARIF reports and verify deterministic security fixes via 4-gate validation.
  Use after findings pass the 7-Question Validation Gate.
---

# Phase 6: Evidence-Backed Reporting & Verified Fix

Deliver concise, reproducible, high-signal reports and test-verified patches.

## Steps

1. Generate the validated BugHunter report:
   ```bash
   PYTHONPATH=src python3 -m appguard.bughunter.cli report <repo_path> --format markdown --out .appguard/reports/bughunter-report.md
   ```
2. For JSON or SARIF exports:
   ```bash
   PYTHONPATH=src python3 -m appguard.bughunter.cli report <repo_path> --format json --out .appguard/reports/bughunter-report.json
   PYTHONPATH=src python3 -m appguard.cli scan <repo_path> --format sarif
   ```
3. When remediating findings in a local repository, verify fixes with the 4-gate deterministic pipeline:
   ```bash
   PYTHONPATH=src python3 -m appguard.cli fix <repo_path> --dry-run
   ```
4. Ensure every reported finding includes: Severity, CWE, Exact Location, 7/7 Gate Score, Sanitized Evidence, Remediation, and Verification Test.
