---
name: crack-scope
description: >-
  Phase 1 of CRACK BugHunter: Lock target scope, verify authorization confirmation, configure exclusions, and initialize .appguard/.
  Use at the start of any security assessment or bug bounty engagement.
---

# Phase 1: Scope & Authorization Lock

Never inspect, probe, or scan an asset until scope and authorization are explicitly recorded.

## Steps

1. Confirm target asset ownership or written bug bounty program scope (domains, API base URLs, local repository path, rate limits, excluded paths).
2. For local repository audits, initialize the scoped workspace:
   ```bash
   PYTHONPATH=src python3 -m appguard.bughunter.cli init <repo_path> --program "<name>" --exclude docs examples tests
   ```
3. For CRACK Security Lab platform targets, verify `authorization_confirmed == true` and review `AssetScope` (`allowed_domains`, `excluded_paths`, `max_requests`, `rate_limit_per_second`) via `/api/assets`.
4. Verify `.appguard/scope.json` and `.appguard/engagement.json` are populated before advancing to `crack-recon`.
