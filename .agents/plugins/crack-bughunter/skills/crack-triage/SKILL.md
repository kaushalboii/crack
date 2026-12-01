---
name: crack-triage
description: >-
  Phase 5 of CRACK BugHunter: Enforce the 7-Question Validation Gate, Never-Submit noise blacklist, and secret redaction on candidate findings.
  Use before accepting or reporting any security finding.
---

# Phase 5: 7-Question Validation Gate & Evidence Hygiene

Eliminate false positives and informational noise before generating reports.

## The 7-Question Validation Gate

Every finding MUST pass all 7 checks:
1. **Reproducible Proof:** Concrete `file_path:line` or reproducible HTTP request/response trace?
2. **Accepted Impact:** Aligns with CWE / standard Vulnerability Rating Taxonomy?
3. **In Scope:** Explicitly inside authorized domain/path scope?
4. **Trust Boundary:** Privilege and attacker-control assumptions actually hold?
5. **Unmitigated & Unique:** Not already mitigated by middleware/validation and not a duplicate?
6. **Practical Consequence:** Real security impact and concrete remediation clear?
7. **Not Blacklisted:** Clear of the Never-Submit noise list (no header-only fluff, theoretical rate-limit, self-XSS, dead test fixtures, version banners, logout CSRF, or public publishable keys)?

## Commands

```bash
PYTHONPATH=src python3 -m appguard.bughunter.cli triage findings.json --format markdown
PYTHONPATH=src python3 -m appguard.bughunter.cli patterns --blacklist
```

Always confirm raw tokens/keys in snippets are masked as `***REDACTED***`.
