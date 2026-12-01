# CRACK BugHunter Rules

These rules are active whenever the `crack-bughunter` plugin is enabled:

1. **Authorized Scope First:** Never probe, scan, or test external domains or repositories unless explicit written authorization and target scope boundaries are confirmed in `.appguard/scope.json`, `.appguard/engagement.json`, or CRACK `AssetScope`.
2. **6-Phase Non-Linear Discipline:** Follow the 6-phase methodology (`scope` -> `recon` -> `surface` -> `classify` -> `triage` -> `report`), looping back to `recon` or `surface` whenever new endpoints, tokens, or schemas emerge.
3. **7-Question Validation Gate:** Never report a finding unless it passes all 7 validation questions:
   - Concrete file/line or reproducible HTTP trace
   - Accepted vulnerability impact (CWE / VRT alignment)
   - Explicit in-scope confirmation
   - Verified privilege & trust boundary assumptions
   - Non-duplicate / unmitigated status
   - Concrete practical security consequence
   - Clear of the Never-Submit noise blacklist (no missing-header-only noise, no theoretical rate-limit fluff, no dead test fixtures, no self-XSS)
4. **Evidence Hygiene:** Always mask raw secrets, tokens, private keys, and session cookies (`***REDACTED***`) in findings, logs, and reports.
5. **Defensive Verification:** For white-box fixes in local repositories, pair findings with minimal remediation patches and verification tests (`appguard fix` / 4-gate verification).
6. **Out-of-Scope Boundaries:** Strictly exclude post-exploitation lateral movement, C2 frameworks, persistence, or destructive denial-of-service testing.
