---
description: Generate and 4-gate verify deterministic security patches for local repository findings.
---

# /fix — 4-Gate Verified Remediation

Run `appguard fix` (use `--dry-run` first to preview and verify test suites pass):

```bash
PYTHONPATH=src python3 -m appguard.cli fix <target_path> --dry-run
```
