---
name: crack-classify
description: >-
  Phase 4 of CRACK BugHunter: Match target behaviors and code sinks against 24 disclosed-report vulnerability patterns and CWE playbooks.
  Use to systematically inspect candidate bugs across web, API, auth, business logic, and cloud layers.
---

# Phase 4: Disclosed-Pattern Classification

Systematically map attack surface entrypoints to curated vulnerability patterns.

## Steps

1. Query the pattern library by category, CWE, or keyword:
   ```bash
   PYTHONPATH=src python3 -m appguard.bughunter.cli patterns --search <keyword>
   PYTHONPATH=src python3 -m appguard.bughunter.cli patterns --cwe CWE-918
   ```
2. Run the automated static, secret, surface, and dependency scanners:
   ```bash
   PYTHONPATH=src python3 -m appguard.bughunter.cli hunt <repo_path> --format json
   ```
3. Load specialized audit skills for every matching surface:
   - Object/role routes -> `crack-access-control`
   - SQL/subprocess/template/XML/DOM sinks -> `crack-injection`
   - Outbound URL fetchers/CORS/redirects -> `crack-ssrf-smuggling`
   - Login/OAuth/JWT/webhooks -> `crack-auth-oauth-jwt`
   - Uploads/archives/YAML/pickle -> `crack-files-deser`
   - GraphQL/OpenAPI/quotas/payments -> `crack-api-logic`
   - Keys/config/TLS/crypto -> `crack-secrets-crypto`
   - Docker/CI/IAM/edge posture -> `crack-cloud-perimeter`
4. Pass all candidate findings to `crack-triage`.
