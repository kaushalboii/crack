---
name: crack-surface
description: >-
  Phase 3 of CRACK BugHunter: Map HTTP routes, auth dependencies, tenant boundaries, outbound HTTP clients, file parsers, and async workers.
  Use when modeling trust boundaries and identifying high-risk entrypoints.
---

# Phase 3: Trust Boundary & Attack Surface Modeling

Prioritize code paths that bridge untrusted inputs and privileged capabilities.

## Steps

1. Extract endpoint & route inventory:
   ```bash
   PYTHONPATH=src python3 -m appguard.bughunter.cli hunt <repo_path> --phase surface
   ```
2. Categorize entrypoints by trust boundary:
   - **Unauthenticated public routes:** Login, signup, password reset, OAuth callbacks, webhooks, public search/export
   - **Authenticated tenant routes:** Object ID parameters (`/items/{id}`), bulk/export actions, profile updates
   - **Privileged/admin routes:** Role management, billing, system diagnostics
   - **Outbound fetchers & renderers:** URL previewers, webhook testers, PDF/HTML exporters, SSRF-prone integrations
   - **File & parser boundaries:** Uploads, archive extractors, XML/YAML/JSON parsers, template engines
3. Cross-reference unauthenticated or weakly-guarded routes against the vulnerability playbooks in `crack-classify`.
