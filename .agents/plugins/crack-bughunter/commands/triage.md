---
description: Phase 5 — Filter candidate findings through the 7-Question Validation Gate and Never-Submit blacklist.
---

# /triage — 7-Question Validation Gate

Load `crack-triage` and validate candidate findings:

```bash
PYTHONPATH=src python3 -m appguard.bughunter.cli triage <findings.json> --format markdown
```
