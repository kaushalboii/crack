---
description: Run a full 6-phase CRACK BugHunter security assessment on the target project or authorized asset.
---

# /hunt — Full 6-Phase CRACK BugHunter Engagement

Run the end-to-end authorized assessment workflow:

1. **Scope (`crack-scope`):** Verify target authorization and exclusions in `.appguard/scope.json` or CRACK `AssetScope`.
2. **Recon (`crack-recon`):** Run `cbh hunt <target> --phase recon` to inventory stacks, scan units, Dockerfiles, and CI workflows.
3. **Surface (`crack-surface`):** Run `cbh hunt <target> --phase surface` to map exposed API routes and trust boundaries.
4. **Classify (`crack-classify`):** Run `cbh hunt <target> --format json` and review matches against the 24 patterns in `cbh patterns`.
5. **Triage (`crack-triage`):** Filter every finding through the **7-Question Validation Gate** and Never-Submit noise blacklist.
6. **Report (`crack-report`):** Produce a sanitized, reproducible report with `cbh report <target> --out .appguard/reports/bughunter-report.md`.
