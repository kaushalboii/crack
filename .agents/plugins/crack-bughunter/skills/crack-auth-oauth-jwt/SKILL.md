---
name: crack-auth-oauth-jwt
description: >-
  Audit playbook for OAuth 2.0/OIDC flows, JWT verification, session lifecycle, and webhook HMAC authentication.
  Use when inspecting login, SSO callbacks, token validation, password reset, or webhook receivers.
---

# Authentication, OAuth, JWT & Webhook Playbook

Patterns: `oauth-oidc-flaws`, `jwt-session-weakness`, `webhook-signature-bypass`.

## White-Box Checklist

1. **OAuth/OIDC:** Require exact `redirect_uri` matching, session-bound `state` + PKCE, and `email_verified == true` before account merging.
2. **JWT & Sessions:** Require pinned verification `algorithms` (reject `alg=none` and HS/RS confusion), high-entropy runtime secrets, `exp`/`aud`/`iss` checks, and session revocation on password reset/logout.
3. **Webhooks:** Verify HMAC signatures over raw request bytes using constant-time comparison (`hmac.compare_digest`), enforce replay timestamp windows, and fail closed if secret is unset.
4. **Verification Test:** Assert `alg=none`, expired tokens, mismatched OAuth `state`, and unsigned webhooks all return 401/403.
