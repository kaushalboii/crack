---
name: crack-recon
description: >-
  Phase 2 of CRACK BugHunter: Fingerprint technology stacks, monorepo scan units, dependencies, Dockerfiles, CI workflows, and OpenAPI specs.
  Use after scope is locked to build a complete target inventory.
---

# Phase 2: Tech Stack & Endpoint Recon

Map everything the target runs before searching for vulnerabilities.

## Steps

1. Run automated stack & monorepo detection:
   ```bash
   PYTHONPATH=src python3 -m appguard.bughunter.cli hunt <repo_path> --phase recon
   ```
2. Inventory:
   - Programming languages, frameworks (FastAPI, Express, Django, Next.js, Go, etc.), and package manifests
   - Dockerfiles, `docker-compose.yml`, Terraform/IaC files, and `.github/workflows/*.yml`
   - OpenAPI / Swagger specs (`/openapi.json`, `/swagger.json`, `openapi.yaml`) and GraphQL schemas
3. For authorized web targets in CRACK, inspect TLS protocol/certificate posture, HTTP security headers, `robots.txt`, and `/.well-known/security.txt` within request budget.
4. Feed discovered entrypoints into `crack-surface`.
