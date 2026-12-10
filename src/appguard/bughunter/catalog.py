"""Curated 6-phase assessment methodology, 24 vulnerability pattern categories, and never-submit noise blacklist."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class AssessmentPhase:
    """Single phase in the 6-phase CRACK BugHunter methodology."""

    number: int
    key: str
    title: str
    objective: str
    skill_name: str
    command: str
    outputs: tuple[str, ...]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class VulnPattern:
    """Curated vulnerability class pattern modeled on real-world disclosed security reports."""

    id: str
    category: str
    title: str
    cwes: tuple[str, ...]
    owasp: str
    severity_baseline: str
    disclosed_signals: tuple[str, ...]
    audit_checks: tuple[str, ...]
    false_positive_traps: tuple[str, ...]
    remediation: str
    verification_test: str
    # Compliance framework mappings
    owasp_asvs: tuple[str, ...] = ()
    nist_800_53: tuple[str, ...] = ()
    pci_dss: tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


PHASES: tuple[AssessmentPhase, ...] = (
    AssessmentPhase(
        number=1,
        key="scope",
        title="Scope & Authorization Lock",
        objective="Confirm written authorization, target domains/repos, rate limits, and explicit exclusions before any scan.",
        skill_name="crack-scope",
        command="/scope",
        outputs=(".appguard/scope.json", ".appguard/engagement.json"),
    ),
    AssessmentPhase(
        number=2,
        key="recon",
        title="Tech Stack & Endpoint Recon",
        objective="Fingerprint frameworks, dependencies, exposed routes, OpenAPI specs, and external entrypoints.",
        skill_name="crack-recon",
        command="/recon",
        outputs=("ProjectProfile", "EndpointInventory", "DependencyInventory"),
    ),
    AssessmentPhase(
        number=3,
        key="surface",
        title="Trust Boundary & Attack Surface Modeling",
        objective="Map auth boundaries, tenant isolation, outbound fetchers, parsers, and privileged workflows.",
        skill_name="crack-surface",
        command="/surface",
        outputs=("AttackSurfaceMap", "HighRiskEntrypoints"),
    ),
    AssessmentPhase(
        number=4,
        key="classify",
        title="Disclosed-Pattern Classification",
        objective="Match code, API, and web signals against the 24 vulnerability pattern playbooks and CWE rubrics.",
        skill_name="crack-classify",
        command="/classify",
        outputs=("CandidateFindings", "MatchedPlaybooks"),
    ),
    AssessmentPhase(
        number=5,
        key="triage",
        title="7-Question Validation Gate & Evidence Hygiene",
        objective="Filter candidate findings through scope, proof, practical impact, and the never-submit blacklist while masking secrets.",
        skill_name="crack-triage",
        command="/triage",
        outputs=("ValidatedFindings", "RejectedNoise", "SanitizedEvidence"),
    ),
    AssessmentPhase(
        number=6,
        key="report",
        title="Evidence-Backed Report & Verified Fix",
        objective="Produce reproducible, triage-ready security reports and test-verified remediation patches.",
        skill_name="crack-report",
        command="/report",
        outputs=("BugHunterReport.md", "BugHunterReport.json", "SARIF"),
    ),
)


NEVER_SUBMIT_BLACKLIST: tuple[Dict[str, str], ...] = (
    {
        "id": "noise-missing-best-practice-header",
        "title": "Missing informational security headers without demonstrated exploitability",
        "reason": "Missing X-Frame-Options/Permissions-Policy alone is informational unless paired with a sensitive state-changing action.",
    },
    {
        "id": "noise-theoretical-rate-limit",
        "title": "Theoretical missing rate limit on non-sensitive or unauthenticated read endpoints",
        "reason": "Lack of rate limiting without credential stuffing, OTP bypass, or resource exhaustion proof is routinely closed as Informative.",
    },
    {
        "id": "noise-self-xss",
        "title": "Self-XSS requiring victim to paste payloads into DevTools or own profile without CSRF/chain",
        "reason": "Requires self-inflicted action with no cross-user trust boundary crossing.",
    },
    {
        "id": "noise-dead-test-fixture",
        "title": "Vulnerable pattern confined strictly to test fixtures, mocks, or example documentation",
        "reason": "Non-production code outside the deployed runtime cannot be exploited.",
    },
    {
        "id": "noise-version-banner-only",
        "title": "Software version banner disclosure without matching vulnerable reachable endpoint",
        "reason": "Banner presence alone lacks concrete security impact.",
    },
    {
        "id": "noise-logout-csrf",
        "title": "Login/Logout CSRF without account takeover or session fixation impact",
        "reason": "Low-impact UX nuisance excluded by standard bug bounty VRT policies.",
    },
    {
        "id": "noise-public-non-secret-key",
        "title": "Public client-side publishable keys (e.g., Stripe pk_live, Firebase public apiKey) flagged as leaked secrets",
        "reason": "Client-intended identifiers are not private credentials unless backed by missing database/Firestore rules.",
    },
)


VULN_PATTERNS: tuple[VulnPattern, ...] = (
    VulnPattern(
        id="idor-bola",
        category="Access Control",
        title="IDOR / Broken Object Level Authorization (BOLA)",
        cwes=("CWE-639", "CWE-284", "CWE-862"),
        owasp="API1:2023 / A01:2021",
        severity_baseline="high",
        disclosed_signals=(
            "Sequential numeric IDs or predictable UUIDv1 in /api/v1/users/{id}/invoices or export endpoints",
            "GraphQL node(id: ...) or batch endpoints querying primary key without tenant/owner predicate",
            "Indirect object reference via secondary parameter (account_id, org_id, file_key) trusted from body",
        ),
        audit_checks=(
            "Trace every route parameter and request-body object ID to its ORM/SQL query",
            "Verify WHERE owner_id = current_user.id or tenant membership check exists before read AND write",
            "Check background export/PDF/webhook jobs that re-fetch records without re-checking caller ACL",
        ),
        false_positive_traps=(
            "Publicly intended catalog items or intentionally shared read-only resources",
            "Routes gated by admin-only dependency further up in router mount",
        ),
        remediation="Enforce server-side object ownership checks scoped by authenticated user/tenant ID on every read, write, and async job.",
        verification_test="Authenticate as User B and request User A's object ID across GET/PUT/PATCH/DELETE; assert 403 or 404.",
        owasp_asvs=("V4.1.1", "V4.1.3", "V4.2.1", "V4.5.1"),
        nist_800_53=("AC-1", "AC-3", "AC-6"),
        pci_dss=("7.1", "7.2", "7.2.1"),
    ),
    VulnPattern(
        id="bfla-privilege-escalation",
        category="Access Control",
        title="Broken Function Level Authorization & Mass Assignment",
        cwes=("CWE-862", "CWE-269", "CWE-915"),
        owasp="API5:2023 / A01:2021",
        severity_baseline="high",
        disclosed_signals=(
            "Admin or staff routes missing role guard dependencies while user routes enforce them",
            "ORM create/update passing **request.json() or spreading req.body directly into model attributes (role, is_admin, plan_tier)",
            "HTTP method override headers (X-HTTP-Method-Override) bypassing route-level auth middleware",
        ),
        audit_checks=(
            "Inventory every privileged route and verify explicit role/permission checks",
            "Inspect Pydantic/Serializer/DTO schemas for writable role, status, balance, or ownership fields",
        ),
        false_positive_traps=(
            "DTO explicitly whitelists fields via Pydantic model_dump(include=...) before persistence",
        ),
        remediation="Use explicit allowlisted input DTOs and central RBAC/ABAC policy dependencies on every privileged handler.",
        verification_test="Send role='admin' in signup/profile update payloads and call admin endpoints as a standard user; assert 403 and unchanged role.",
        owasp_asvs=("V4.1.1", "V4.1.3", "V4.2.1"),
        nist_800_53=("AC-1", "AC-3", "AC-5", "AC-6"),
        pci_dss=("7.1", "7.2", "7.2.1"),
    ),
    VulnPattern(
        id="ssrf-cloud-metadata",
        category="SSRF",
        title="Server-Side Request Forgery & Cloud Metadata Access",
        cwes=("CWE-918",),
        owasp="A10:2021 / API7:2023",
        severity_baseline="high",
        disclosed_signals=(
            "Webhook testers, URL previewers, PDF/HTML renderers, or avatar importers fetching user-supplied URLs",
            "HTTP client following 301/302 redirects after validating only the initial hostname",
            "Hostname check using substring matching (url.startswith) instead of parsed netloc + DNS IP validation",
        ),
        audit_checks=(
            "Locate all outbound HTTP/socket calls (requests, httpx, urllib, fetch, axios, Puppeteer/Playwright)",
            "Verify scheme allowlist (https only), resolved IP rejection of loopback/RFC1918/169.254.0.0/16, and disabled/re-validated redirects",
        ),
        false_positive_traps=(
            "URL validated against strict static hostname allowlist with redirects disabled",
        ),
        remediation="Enforce https-only scheme, explicit domain allowlists, DNS resolution IP checks blocking private/link-local ranges, and re-check on redirects.",
        verification_test="Pass http://127.0.0.1 and http://169.254.169.254/latest/meta-data/ to the URL parameter and assert rejection prior to socket connection.",
        owasp_asvs=("V12.1.1", "V12.2.1"),
        nist_800_53=("SC-7", "SI-10"),
        pci_dss=("1.3.1", "1.3.2", "6.3.1"),
    ),
    VulnPattern(
        id="sqli-orm-raw",
        category="Injection",
        title="SQL Injection (Raw Queries, ORDER BY, & ORM Unsafe Fragments)",
        cwes=("CWE-89",),
        owasp="A03:2021",
        severity_baseline="critical",
        disclosed_signals=(
            "f-strings, % formatting, or string concatenation passed into cursor.execute / text() / raw()",
            "Dynamic sort_by / order_dir / table_name interpolated directly into ORDER BY or column identifiers",
            "LIKE queries or JSONB path expressions built dynamically without parameter binding",
        ),
        audit_checks=(
            "Search for raw SQL sinks (execute, raw, extra, text, query) across backend modules",
            "Verify sorting/filtering parameters use explicit allowlist maps to column objects",
        ),
        false_positive_traps=(
            "Parameterized placeholders (?, %s, :param) with bound parameter tuple/dict",
        ),
        remediation="Replace interpolated SQL with parameterized bound queries and map dynamic sort/filter keys through strict enum allowlists.",
        verification_test="Pass SQL metacharacters (' OR 1=1--, ; SELECT 1) in query/sort inputs and assert safe literal handling or 400 validation error.",
        owasp_asvs=("V5.2.1"),
        nist_800_53=("SI-10", "SI-11", "SA-15"),
        pci_dss=("6.3.1", "6.5.1", "11.4.1"),
    ),
    VulnPattern(
        id="cmd-injection",
        category="Injection",
        title="OS Command & Argument Injection",
        cwes=("CWE-78", "CWE-88"),
        owasp="A03:2021",
        severity_baseline="critical",
        disclosed_signals=(
            "subprocess.run/Popen(..., shell=True), os.system, child_process.exec wrapping user filenames, URLs, or git refs",
            "Argument injection into CLI tools (git, tar, rsync, ffmpeg, curl) via leading hyphen flags (--upload-pack, -o)",
        ),
        audit_checks=(
            "Audit every subprocess/exec invocation and confirm shell=False with list args",
            "Ensure user values passed as positional arguments are preceded by `--` and validated against strict regex",
        ),
        false_positive_traps=(
            "Hardcoded constant command arrays with no external input",
        ),
        remediation="Use shell=False with explicit argument lists, insert `--` before user positional arguments, and validate inputs strictly.",
        verification_test="Pass '; id' and '--help' / '-o' style inputs and assert literal handling or validation rejection.",
        owasp_asvs=("V5.3.1"),
        nist_800_53=("SI-10", "SI-11", "SA-15"),
        pci_dss=("6.3.1", "6.5.1", "11.4.1"),
    ),
    VulnPattern(
        id="xss-stored-dom",
        category="XSS",
        title="Cross-Site Scripting (Stored, Reflected, & DOM Sink XSS)",
        cwes=("CWE-79",),
        owasp="A03:2021",
        severity_baseline="medium",
        disclosed_signals=(
            "React dangerouslySetInnerHTML, Vue v-html, innerHTML/outerHTML/document.write fed from API/query data",
            "Markdown or SVG upload rendered inline without strict HTML sanitization or Content-Disposition: attachment",
            "javascript: or data: URLs accepted in user profile website/redirect links rendered into <a href>",
        ),
        audit_checks=(
            "Trace all DOM sinks and server-side template |safe / mark_safe usages",
            "Check URL protocol validation on user-controlled href/src attributes",
        ),
        false_positive_traps=(
            "Output sanitized via DOMPurify with strict profile or auto-escaped React JSX text nodes",
        ),
        remediation="Avoid raw HTML sinks; sanitize rich content with DOMPurify, restrict href/src to http/https, and serve user uploads with nosniff + sandboxed domain/attachment disposition.",
        verification_test="Render <img src=x onerror=alert(1)> and javascript:alert(1) in unit/DOM tests and assert inert text or stripped attributes.",
        owasp_asvs=("V5.4.1"),
        nist_800_53=("SI-10", "SI-11", "SI-15", "SA-15"),
        pci_dss=("6.3.1", "6.5.1", "6.5.7", "11.4.1"),
    ),
    VulnPattern(
        id="oauth-oidc-flaws",
        category="Authentication & OAuth",
        title="OAuth 2.0 / OIDC Redirect URI, State CSRF, & Account Linking Flaws",
        cwes=("CWE-601", "CWE-352", "CWE-287"),
        owasp="A07:2021",
        severity_baseline="high",
        disclosed_signals=(
            "OAuth redirect_uri validated via substring/regex prefix instead of exact match",
            "Missing or unverified state/nonce parameter enabling login CSRF or account linking takeover",
            "Automatic email-based account merge without verifying email_verified == true from the IdP",
        ),
        audit_checks=(
            "Inspect OAuth callback handlers for strict state verification, PKCE, exact redirect_uri matching, and email_verified checks",
        ),
        false_positive_traps=(
            "State bound to HTTPOnly session cookie and verified with constant-time comparison",
        ),
        remediation="Enforce exact redirect_uri allowlists, bind CSRF state/PKCE verifier to session, and require verified IdP emails before account linking.",
        verification_test="Submit mismatched state, unverified email claim, or altered redirect_uri in OAuth callback tests and assert 400/403 rejection.",
        owasp_asvs=("V2.7.1"),
        nist_800_53=("IA-2", "IA-8", "IA-12"),
        pci_dss=("8.3.1", "8.3.2"),
    ),
    VulnPattern(
        id="jwt-session-weakness",
        category="Authentication & Session",
        title="JWT Algorithm Confusion, Weak Secrets, & Session Lifecycle Flaws",
        cwes=("CWE-347", "CWE-287", "CWE-613"),
        owasp="A07:2021",
        severity_baseline="high",
        disclosed_signals=(
            "JWT decode accepting alg=none or multiple algorithms (HS256 + RS256) with public key",
            "Hardcoded or low-entropy JWT signing secrets (dev-secret, secret, changeme)",
            "Password reset or logout not revoking existing refresh tokens / sessions",
        ),
        audit_checks=(
            "Verify jwt.decode explicitly pins algorithms=['HS256'] or ['RS256'] and verifies exp/aud/iss",
            "Check secret loading fails closed in production if secret is absent or default",
        ),
        false_positive_traps=(
            "Strict algorithm pinning with high-entropy runtime secret and short token TTL",
        ),
        remediation="Pin explicit JWT verification algorithms, enforce high-entropy secrets via env/KMS, validate exp/iss/aud, and revoke sessions on password/privilege changes.",
        verification_test="Test alg=none, expired tokens, and tokens signed with wrong key/algorithm and assert 401 rejection.",
        owasp_asvs=("V2.1.1", "V2.3.1", "V2.4.1"),
        nist_800_53=("IA-1", "IA-2", "IA-5", "IA-8"),
        pci_dss=("8.1.1", "8.2.1", "8.2.2", "8.3.1", "8.3.2", "8.4.1"),
    ),
    VulnPattern(
        id="ssti-template",
        category="Injection",
        title="Server-Side Template Injection (SSTI)",
        cwes=("CWE-1336", "CWE-94"),
        owasp="A03:2021",
        severity_baseline="critical",
        disclosed_signals=(
            "User-editable email/PDF/notification templates compiled directly via Jinja2 Template(user_str), ERB, Twig, or Handlebars",
        ),
        audit_checks=(
            "Search for Template(...), render_template_string(...), eval/compile on non-static template strings",
        ),
        false_positive_traps=(
            "Static template files loaded from disk with variables passed strictly as context data",
        ),
        remediation="Never pass user input as template source; use sandboxed Jinja2 SandboxedEnvironment or logicless templates (Mustache) with explicit variable allowlists.",
        verification_test="Submit {{7*7}} in customizable template fields and assert literal rendering or rejection without evaluation to 49.",
        owasp_asvs=("V5.5.1"),
        nist_800_53=("SI-10", "SI-11", "SA-15"),
        pci_dss=("6.3.1", "6.5.1", "11.4.1"),
    ),
    VulnPattern(
        id="xxe-xml-parser",
        category="Injection",
        title="XML External Entity (XXE) & DTD Processing",
        cwes=("CWE-611",),
        owasp="A05:2021",
        severity_baseline="high",
        disclosed_signals=(
            "XML, SAML, SVG, or DOCX/XLSX parsers using xml.etree / lxml / DocumentBuilderFactory without disabling DTDs/external entities",
        ),
        audit_checks=(
            "Inspect all XML/SAML/SVG parsing calls for defusedxml or resolve_entities=False / no_network=True",
        ),
        false_positive_traps=(
            "defusedxml used or DTD/external entities explicitly disabled",
        ),
        remediation="Use defusedxml or disable DOCTYPE, external general entities, and external parameter entities in parser configuration.",
        verification_test="Parse an XML payload containing <!DOCTYPE ... <!ENTITY ...>> and assert parser rejection without file or network resolution.",
        owasp_asvs=("V5.6.1"),
        nist_800_53=("SI-10", "SI-11", "SA-15"),
        pci_dss=("6.3.1", "6.5.1"),
    ),
    VulnPattern(
        id="deserialization-unsafe",
        category="Deserialization",
        title="Insecure Deserialization (YAML, Pickle, Marshal, ObjectInputStream)",
        cwes=("CWE-502",),
        owasp="A08:2021",
        severity_baseline="critical",
        disclosed_signals=(
            "yaml.load() without SafeLoader, pickle.loads(), jsonpickle, or node-serialize on untrusted payloads",
        ),
        audit_checks=(
            "Check all YAML, pickle, and binary deserialization boundaries",
        ),
        false_positive_traps=(
            "yaml.safe_load() or strict JSON schema parsing",
        ),
        remediation="Replace unsafe deserializers with JSON schemas or yaml.safe_load() and authenticate/sign any serialized state.",
        verification_test="Feed serialized gadget tags (!!python/object) to the loader and assert safe rejection.",
        owasp_asvs=("V5.7.1"),
        nist_800_53=("SI-10", "SI-11", "SA-15"),
        pci_dss=("6.3.1", "6.5.1"),
    ),
    VulnPattern(
        id="path-traversal-zipslip",
        category="File & Path Handling",
        title="Path Traversal, Arbitrary File Read/Write, & Zip Slip",
        cwes=("CWE-22",),
        owasp="A01:2021",
        severity_baseline="high",
        disclosed_signals=(
            "os.path.join(base, user_filename) or Path(base) / user_filename without canonical resolve() containment check",
            "Archive extraction (zipfile.extractall / tarfile.extractall) without verifying member target path stays inside extraction root",
        ),
        audit_checks=(
            "Check file upload/download and archive extraction handlers for Path.resolve().relative_to(base_dir.resolve())",
        ),
        false_positive_traps=(
            "UUID-generated storage filenames ignoring user-provided path components",
        ),
        remediation="Generate internal storage IDs instead of trusting filenames, canonicalize paths with resolve(), and enforce containment inside the base directory.",
        verification_test="Pass ../../etc/passwd and Zip Slip archive entries to file handlers and assert rejection before disk I/O.",
        owasp_asvs=("V5.9.1"),
        nist_800_53=("SI-10", "CM-7"),
        pci_dss=("6.3.1", "6.5.1", "11.4.1"),
    ),
    VulnPattern(
        id="file-upload-polyglot",
        category="File & Path Handling",
        title="Unrestricted File Upload, Content-Type Spoofing, & Stored SVG/HTML",
        cwes=("CWE-434",),
        owasp="A04:2021",
        severity_baseline="high",
        disclosed_signals=(
            "Upload handler trusting Content-Type or filename extension only without magic-byte inspection",
            "Serving uploaded SVG/HTML/JS files inline from the primary application origin",
        ),
        audit_checks=(
            "Verify server-side magic-byte validation, file size caps, sanitized extensions, and isolated download domain or Content-Disposition: attachment",
        ),
        false_positive_traps=(
            "Uploads re-encoded via Pillow/sharp and served from separate non-cookie origin",
        ),
        remediation="Validate magic bytes and allowlisted types, re-encode images, store outside webroot, and serve from an isolated domain with nosniff.",
        verification_test="Upload an HTML/SVG payload masquerading as image/png and assert rejection or safe non-inline serving.",
        owasp_asvs=("V5.8.1"),
        nist_800_53=("SI-10", "CM-7"),
        pci_dss=("6.3.1", "6.5.1", "11.4.1"),
    ),
    VulnPattern(
        id="cors-csrf-misconfig",
        category="Web & Browser Security",
        title="CORS Origin Reflection & State-Changing CSRF",
        cwes=("CWE-942", "CWE-352"),
        owasp="A05:2021 / A01:2021",
        severity_baseline="medium",
        disclosed_signals=(
            "Access-Control-Allow-Origin echoing arbitrary Origin header alongside Access-Control-Allow-Credentials: true",
            "Regex origin checks missing anchor/dot escaping (e.g. evil-example.com matching example.com)",
            "Cookie-authenticated POST/PUT/DELETE routes lacking SameSite=Lax/Strict or CSRF token verification",
        ),
        audit_checks=(
            "Inspect CORS middleware configuration and cookie-based auth routes for origin reflection and CSRF defenses",
        ),
        false_positive_traps=(
            "Bearer-token-only APIs with no cookie auth and strict static allow_origins",
        ),
        remediation="Use an exact static CORS origin allowlist, never combine wildcard/reflected origin with credentials=true, and enforce SameSite cookies + anti-CSRF tokens.",
        verification_test="Send Origin: https://evil.example and cross-site POST without CSRF token; assert no ACAO reflection and 403 rejection.",
        owasp_asvs=("V6.1.1", "V6.2.1"),
        nist_800_53=("SC-7", "SC-23"),
        pci_dss=("6.5.1"),
    ),
    VulnPattern(
        id="open-redirect",
        category="Web & Browser Security",
        title="Open Redirect & Post-Login Redirect Abuse",
        cwes=("CWE-601",),
        owasp="A01:2021",
        severity_baseline="medium",
        disclosed_signals=(
            "next=, redirect_to=, returnUrl= parameters passed directly to 302 Location headers",
            "Checks failing on protocol-relative URLs (//evil.com), backslash tricks (/\\evil.com), or userinfo (@)",
        ),
        audit_checks=(
            "Inspect login, logout, and locale switchers for unvalidated redirect targets",
        ),
        false_positive_traps=(
            "Redirects restricted to relative paths starting with single `/` and empty netloc/scheme",
        ),
        remediation="Restrict redirect targets to relative paths validated via urlparse (scheme == '' and netloc == '' and path.startswith('/') and not path.startswith('//')) or an explicit host allowlist.",
        verification_test="Test //evil.com, https://evil.com, and /\\evil.com in redirect params and assert safe fallback to '/'.",
        owasp_asvs=("V6.3.1"),
        nist_800_53=("SC-7", "SC-10"),
        pci_dss=("6.3.1"),
    ),
    VulnPattern(
        id="race-condition-toctou",
        category="Business Logic",
        title="Race Conditions (TOCTOU) in Quotas, Coupons, & Balance Transfers",
        cwes=("CWE-362",),
        owasp="A04:2021",
        severity_baseline="high",
        disclosed_signals=(
            "Read-check-then-update sequences on balances, credits, invites, or promo codes without DB transaction locks or atomic UPDATE ... WHERE",
        ),
        audit_checks=(
            "Audit financial, quota, coupon, and vote/invite handlers for SELECT-then-UPDATE patterns lacking SELECT FOR UPDATE or unique constraints",
        ),
        false_positive_traps=(
            "Atomic conditional SQL UPDATE (SET balance = balance - amt WHERE balance >= amt) or SERIALIZABLE/row lock",
        ),
        remediation="Perform state transitions atomically inside database transactions with row-level locks (SELECT FOR UPDATE), atomic conditional updates, and idempotency keys.",
        verification_test="Send concurrent redemption/transfer requests in parallel threads and assert single execution and non-negative balance.",
        owasp_asvs=("V8.3.1"),
        nist_800_53=("SI-10", "SA-15"),
        pci_dss=("6.3.1", "6.5.1"),
    ),
    VulnPattern(
        id="business-logic-workflow",
        category="Business Logic",
        title="Workflow Step-Skipping, Negative Quantities, & Price Manipulation",
        cwes=("CWE-840", "CWE-20"),
        owasp="A04:2021",
        severity_baseline="high",
        disclosed_signals=(
            "Checkout/approval endpoints accepting client-supplied total_price, discount, or negative quantities",
            "Multi-step onboarding/MFA flow where final step endpoint does not verify prior step state in server session/DB",
        ),
        audit_checks=(
            "Verify server-side price recalculation, positive quantity constraints, and finite-state-machine checks on multi-step endpoints",
        ),
        false_positive_traps=(
            "Server ignores client totals and enforces DB state machine preconditions",
        ),
        remediation="Compute prices and totals server-side from authoritative catalog records, enforce positive numeric bounds, and validate prior workflow state on every step.",
        verification_test="Submit negative quantities, altered prices, or direct final-step calls bypassing step 1 and assert 400/403.",
        owasp_asvs=("V8.1.1", "V8.2.1"),
        nist_800_53=("SI-10", "SA-15"),
        pci_dss=("6.3.1", "6.5.1"),
    ),
    VulnPattern(
        id="graphql-api-abuse",
        category="API Security",
        title="GraphQL Introspection, Batching/Depth DoS, & Resolver Auth Gaps",
        cwes=("CWE-284", "CWE-770", "CWE-200"),
        owasp="API4:2023 / API1:2023",
        severity_baseline="medium",
        disclosed_signals=(
            "Introspection enabled in production alongside unauthenticated sensitive queries/mutations",
            "Missing query depth/complexity limits enabling nested circular query amplification or alias batching",
        ),
        audit_checks=(
            "Check GraphQL server configuration for depth limits, complexity caps, disabled prod introspection, and per-resolver authorization",
        ),
        false_positive_traps=(
            "GraphQL schema enforces query depth/cost middleware and resolver-level auth",
        ),
        remediation="Enforce query depth and complexity limits, disable introspection in production, cap query batching, and authorize every field/resolver.",
        verification_test="Send deeply nested or aliased queries and unauthorized mutations in tests and assert rejection.",
        owasp_asvs=("V11.1.1", "V11.3.1"),
        nist_800_53=("SC-7", "SI-10"),
        pci_dss=("6.5.1", "11.4.1"),
    ),
    VulnPattern(
        id="webhook-signature-bypass",
        category="API Security",
        title="Webhook Signature Bypass & Replay Attacks",
        cwes=("CWE-345", "CWE-347", "CWE-294"),
        owasp="A08:2021 / API8:2023",
        severity_baseline="high",
        disclosed_signals=(
            "Webhook handlers trusting provider headers without HMAC verification or skipping verify when secret is unset",
            "Non-constant-time signature comparison or missing timestamp tolerance enabling replay",
        ),
        audit_checks=(
            "Inspect webhook endpoints for hmac.compare_digest over raw request bytes and timestamp window checks",
        ),
        false_positive_traps=(
            "Strict HMAC-SHA256 verification with raw body bytes and 5-minute replay window",
        ),
        remediation="Verify HMAC signatures over raw request bodies using constant-time comparison, enforce timestamp freshness windows, and fail closed if webhook secret is unconfigured.",
        verification_test="Submit unsigned, tampered, or stale-timestamp webhook payloads and assert 401/403 rejection.",
        owasp_asvs=("V11.2.1"),
        nist_800_53=("SI-10", "SC-23"),
        pci_dss=("6.3.1", "6.5.1"),
    ),
    VulnPattern(
        id="secrets-config-exposure",
        category="Secrets & Configuration",
        title="Exposed Secrets, Backup Files, & Debug/Admin Endpoint Leakage",
        cwes=("CWE-798", "CWE-200", "CWE-489"),
        owasp="A05:2021 / A02:2021",
        severity_baseline="high",
        disclosed_signals=(
            "Hardcoded API tokens, private keys, or database credentials committed to repo or .env exposed over HTTP",
            "DEBUG=True, Werkzeug/Swagger/Actuator/metrics endpoints reachable without authentication",
            "Exposed /.git/HEAD, /.env, or stack traces disclosing internal paths and library versions",
        ),
        audit_checks=(
            "Run secret scanning across repo history/files and check public server paths (/.env, /.git/HEAD, /docs, /metrics) within scope",
        ),
        false_positive_traps=(
            "Example/placeholder values clearly marked in .env.example or test mocks",
        ),
        remediation="Rotate exposed credentials immediately, load secrets from secret managers, disable debug modes in production, and block sensitive dotfile/diagnostic routes.",
        verification_test="Assert production settings reject default secrets and HTTP probes to /.env or /.git/HEAD return 404.",
        owasp_asvs=("V7.1.1", "V7.3.1"),
        nist_800_53=("SC-28", "CM-2", "CM-7"),
        pci_dss=("2.2.1", "2.2.2", "8.2.1", "12.3.1"),
    ),
    VulnPattern(
        id="weak-crypto-tls",
        category="Cryptography & TLS",
        title="Weak Password Hashing, Predictable Tokens, & Disabled TLS Verification",
        cwes=("CWE-328", "CWE-330", "CWE-295"),
        owasp="A02:2021",
        severity_baseline="medium",
        disclosed_signals=(
            "Password reset or API tokens generated with random.random()/Math.random() instead of secrets/crypto CSPRNG",
            "MD5/SHA-1/unsalted SHA-256 used for password storage",
            "HTTP clients using verify=False, rejectUnauthorized: false, or InsecureSkipVerify: true",
        ),
        audit_checks=(
            "Search for weak hash algorithms, non-CSPRNG token generators, and TLS verification bypass flags",
        ),
        false_positive_traps=(
            "Non-security cache keys or checksums clearly separate from auth/crypto",
        ),
        remediation="Use CSPRNG (secrets/crypto.randomBytes), Argon2id/bcrypt/PBKDF2 for passwords, and enforce strict TLS certificate validation.",
        verification_test="Verify token generation uses CSPRNG and outbound HTTP clients fail on invalid/self-signed certs unless explicitly pinned.",
        owasp_asvs=("V9.1.1", "V9.2.1", "V9.3.1", "V9.4.1", "V9.5.1"),
        nist_800_53=("SC-1", "SC-8", "SC-12", "SC-13", "SC-23", "SC-28"),
        pci_dss=("3.4.1", "3.5.1", "3.6.1", "4.1.1", "4.2.1"),
    ),
    VulnPattern(
        id="prototype-pollution-re-dos",
        category="Language-Specific",
        title="Prototype Pollution & Catastrophic Regex (ReDoS)",
        cwes=("CWE-1321", "CWE-1333"),
        owasp="A03:2021 / A04:2021",
        severity_baseline="medium",
        disclosed_signals=(
            "Recursive JS object merge/clone copying __proto__, constructor, or prototype keys",
            "User-supplied input matched against nested-quantifier regexes ((a+)+) on request threads",
        ),
        audit_checks=(
            "Inspect deep-merge helpers in JS/TS and complex regexes applied to unbounded input",
        ),
        false_positive_traps=(
            "Object.hasOwn checks rejecting __proto__/constructor/prototype keys and bounded input lengths",
        ),
        remediation="Block __proto__/constructor/prototype keys in recursive object merges (or use Object.create(null)/Map) and bound regex complexity & input length.",
        verification_test="Pass __proto__.polluted=true to merge helpers and verify Object.prototype remains unmodified.",
        owasp_asvs=("V5.10.1"),
        nist_800_53=("SI-10", "SA-15"),
        pci_dss=("6.3.1", "6.5.1"),
    ),
    VulnPattern(
        id="cloud-container-ci",
        category="Cloud, Container & CI/CD",
        title="Container Privilege Escalation, Cloud IAM Wildcards, & CI Script Injection",
        cwes=("CWE-250", "CWE-732", "CWE-94"),
        owasp="A05:2021 / A08:2021",
        severity_baseline="high",
        disclosed_signals=(
            "Dockerfiles running as root without USER directive or mounting /var/run/docker.sock",
            "GitHub Actions workflows interpolating ${{ github.event.issue.title }} or PR body directly in run: shell blocks",
            "IAM policies granting Action: '*' or Resource: '*'",
        ),
        audit_checks=(
            "Inspect Dockerfiles, docker-compose.yml, .github/workflows/*.yml, and Terraform/IAM JSON policies",
        ),
        false_positive_traps=(
            "CI inputs bound via env: variables before shell expansion and least-privilege non-root containers",
        ),
        remediation="Run containers as non-root USER, scope IAM permissions to least privilege, and pass GitHub Actions untrusted context values through env: variables.",
        verification_test="Lint Dockerfiles/workflows for non-root USER, absence of docker.sock mounts, and safe env: variable binding.",
        owasp_asvs=("V14.1.1", "V14.2.1", "V14.3.1"),
        nist_800_53=("CM-2", "CM-7", "SA-15", "SC-32"),
        pci_dss=("2.2.1", "2.2.2", "6.3.1", "12.10.1"),
    ),
    VulnPattern(
        id="perimeter-identity-posture",
        category="Perimeter & Identity Posture",
        title="External Identity, SSO, & Edge Appliance Hardening",
        cwes=("CWE-287", "CWE-306", "CWE-200"),
        owasp="A07:2021 / A05:2021",
        severity_baseline="medium",
        disclosed_signals=(
            "SSO/SAML metadata or OIDC discovery exposing unauthenticated admin/internal tenant endpoints",
            "Publicly reachable staging/admin portals lacking MFA enforcement or leaking internal hostnames in headers/certs",
            "Legacy TLS 1.0/1.1 or weak cipher suites enabled on external edge endpoints",
        ),
        audit_checks=(
            "Audit TLS protocol versions, certificate SANs, SAML/OIDC metadata policies, and admin portal auth requirements strictly within authorized scope",
        ),
        false_positive_traps=(
            "Standard public OIDC discovery (/.well-known/openid-configuration) without private leaks",
        ),
        remediation="Enforce TLS 1.2+/1.3, require MFA on all external identity/admin portals, and restrict staging/management interfaces behind VPN/Zero-Trust access.",
        verification_test="Verify TLS handshake rejects TLS 1.0/1.1 and external admin/staging routes enforce authenticated MFA.",
        owasp_asvs=("V2.7.1", "V13.1.1", "V13.2.1"),
        nist_800_53=("SC-7", "IA-2", "IA-8"),
        pci_dss=("1.3.1", "1.3.2", "8.3.1"),
    ),
)


def get_pattern(pattern_id: str) -> Optional[VulnPattern]:
    """Return a vulnerability pattern by ID."""
    target = pattern_id.strip().lower()
    for pattern in VULN_PATTERNS:
        if pattern.id == target:
            return pattern
    return None


def search_patterns(
    category: Optional[str] = None,
    cwe: Optional[str] = None,
    query: Optional[str] = None,
) -> List[VulnPattern]:
    """Filter vulnerability patterns by category, CWE, or free-text query."""
    results: List[VulnPattern] = []
    cat_q = category.strip().lower() if category else None
    cwe_q = cwe.strip().upper() if cwe else None
    text_q = query.strip().lower() if query else None

    for pattern in VULN_PATTERNS:
        if cat_q and cat_q not in pattern.category.lower():
            continue
        if cwe_q and not any(cwe_q == c.upper() for c in pattern.cwes):
            continue
        if text_q:
            haystack = " ".join(
                [
                    pattern.id,
                    pattern.category,
                    pattern.title,
                    " ".join(pattern.cwes),
                    " ".join(pattern.disclosed_signals),
                    pattern.remediation,
                ]
            ).lower()
            if text_q not in haystack:
                continue
        results.append(pattern)

    return results
