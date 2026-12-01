---
description: Phase 1 — Lock authorized target scope, domains, and path exclusions before any security scan.
---

# /scope — Lock Authorized Scope

Load `crack-scope` and initialize `.appguard/scope.json` + `.appguard/engagement.json`:

```bash
PYTHONPATH=src python3 -m appguard.bughunter.cli init <target_path> --program "<name>" --exclude docs examples tests
```
