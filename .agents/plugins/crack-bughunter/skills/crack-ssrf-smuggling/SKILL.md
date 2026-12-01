---
name: crack-ssrf-smuggling
description: >-
  Audit playbook for SSRF, cloud metadata access, open redirects, CORS reflection, and state-changing CSRF.
  Use when auditing outbound HTTP clients, webhook testers, redirect handlers, or CORS middleware.
---

# SSRF, Redirect, CORS & CSRF Audit Playbook

Patterns: `ssrf-cloud-metadata`, `open-redirect`, `cors-csrf-misconfig`.

## White-Box Checklist

1. **SSRF (CWE-918):** Locate `requests`, `httpx`, `urllib`, `fetch`, `axios`, or headless browsers taking user URLs. Verify:
   - Scheme restricted to `https`
   - Hostname validated via parsed `netloc`, not `startswith()`
   - DNS resolution blocks loopback (`127.0.0.0/8`, `::1`), RFC1918, and link-local metadata (`169.254.0.0/16`)
   - Redirects disabled or re-validated on every hop
2. **Open Redirect (CWE-601):** Reject `//evil.com`, `/\evil.com`, and arbitrary `http(s)://` in `next` / `redirect_to` parameters.
3. **CORS & CSRF (CWE-942 / CWE-352):** Never echo arbitrary `Origin` headers with `Access-Control-Allow-Credentials: true`; verify `SameSite` + CSRF tokens on cookie-authenticated mutations.
4. **Verification Test:** Assert `http://169.254.169.254` and `//evil.com` are rejected prior to any outbound socket or redirect.
