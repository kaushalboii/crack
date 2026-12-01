---
name: crack-cloud-perimeter
description: >-
  Audit playbook for Dockerfiles, CI/CD GitHub Actions injection, Cloud IAM wildcards, and external SSO/edge posture.
  Use when reviewing container definitions, CI workflows, Terraform/IAM policies, or perimeter TLS/identity configs.
---

# Cloud, Container, CI/CD & Perimeter Posture Playbook

Patterns: `cloud-container-ci`, `perimeter-identity-posture`.

## White-Box & Posture Checklist

1. **Containers:** Check Dockerfiles and `docker-compose.yml` for missing non-root `USER`, `privileged: true`, host network mode, or mounted `/var/run/docker.sock`.
2. **CI/CD Script Injection:** Inspect `.github/workflows/*.yml` for untrusted `github.event.*` expressions interpolated directly inside `run:` shell commands instead of `env:` bindings; verify third-party actions are pinned responsibly.
3. **Cloud IAM:** Flag wildcard `Action: "*"` / `Resource: "*"` policies and public storage ACLs.
4. **Perimeter & Identity:** Verify external TLS enforces 1.2+/1.3, SAML/OIDC configs enforce MFA on admin portals, and staging/management routes are not exposed without access controls.
