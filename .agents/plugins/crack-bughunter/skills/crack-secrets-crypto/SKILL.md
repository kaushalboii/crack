---
name: crack-secrets-crypto
description: >-
  Audit playbook for hardcoded secrets, exposed config/debug endpoints, weak password hashing, predictable tokens, and TLS bypass.
  Use when inspecting configuration loaders, auth crypto, HTTP client TLS settings, or public exposure routes.
---

# Secrets, Config Hygiene & Cryptography Playbook

Patterns: `secrets-config-exposure`, `weak-crypto-tls`.

## White-Box Checklist

1. **Secrets & Exposure (CWE-798 / CWE-200):** Scan for private keys, cloud tokens, DB credentials, `DEBUG=True`, unauthenticated `/metrics`/`/docs`/`/.env`/`/.git/HEAD`, and verbose stack traces. Ignore client-intended publishable keys unless paired with broken backend ACLs.
2. **CSPRNG & Password Hashing:** Flag `random` / `Math.random()` used for reset tokens or API keys (require `secrets` / `crypto.randomBytes`); flag MD5/SHA-1 password hashing (require Argon2id/bcrypt/PBKDF2).
3. **TLS Verification (CWE-295):** Flag `verify=False`, `rejectUnauthorized: false`, and `InsecureSkipVerify: true`.
4. **Evidence Hygiene:** Always redact raw secrets (`***REDACTED***`) in every output and report.
