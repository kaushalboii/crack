---
description: Phase 6 — Generate an evidence-backed BugHunter Markdown, JSON, or SARIF report.
---

# /report — Evidence-Backed Report Generation

Load `crack-report` and export the validated report:

```bash
PYTHONPATH=src python3 -m appguard.bughunter.cli report <target_path> --format markdown --out .appguard/reports/bughunter-report.md
```
