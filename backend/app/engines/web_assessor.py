"""Real, non-destructive HTTP/HTTPS, TLS, header, cookie, and hygiene assessment engine."""

from __future__ import annotations

import re
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import httpx

from app.compliance import enrich_finding_with_compliance
from app.engines.scope_guard import RequestBudget, ScopeViolationError, validate_url_in_scope
from app.models import Asset, AssetScope

STACK_TRACE_SIGNATURES = (
    re.compile(r"Traceback \(most recent call last\):", re.IGNORECASE),
    re.compile(r"SQLSTATE\[|psycopg\.|sqlite3\.OperationalError", re.IGNORECASE),
    re.compile(r"at\s+[\w.$]+\([\w./-]+:\d+:\d+\)"),
    re.compile(r"Fatal error:.*on line \d+", re.IGNORECASE),
)

SECURITY_HEADERS = {
    "strict-transport-security": (
        "Missing HTTP Strict-Transport-Security (HSTS) Header",
        "medium",
        "CWE-319",
        "HSTS instructs browsers to always communicate over HTTPS, preventing SSL-stripping downgrade attacks.",
        "Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains",
    ),
    "content-security-policy": (
        "Missing Content-Security-Policy (CSP) Header",
        "medium",
        "CWE-693",
        "CSP restricts where scripts, styles, and frames can load from, reducing XSS impact.",
        "Define a restrictive Content-Security-Policy (e.g., default-src 'self'; object-src 'none').",
    ),
    "x-content-type-options": (
        "Missing X-Content-Type-Options Header",
        "low",
        "CWE-693",
        "Without nosniff, browsers may MIME-sniff responses into executable content types.",
        "Set header: X-Content-Type-Options: nosniff",
    ),
    "x-frame-options": (
        "Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)",
        "low",
        "CWE-1021",
        "Without X-Frame-Options or CSP frame-ancestors, pages can be embedded inside third-party iframes.",
        "Set X-Frame-Options: DENY (or SAMEORIGIN) and CSP frame-ancestors 'self'.",
    ),
    "referrer-policy": (
        "Missing Referrer-Policy Header",
        "info",
        "CWE-200",
        "Without Referrer-Policy, sensitive query tokens or internal URLs may leak in Referer headers.",
        "Set header: Referrer-Policy: strict-origin-when-cross-origin",
    ),
}


@dataclass
class DraftEvidence:
    evidence_type: str
    label: str
    data: Dict[str, Any]


@dataclass
class DraftFinding:
    title: str
    category: str
    severity: str
    confidence: str
    validation_status: str
    affected_component: str
    cwe: Optional[str]
    technical_explanation: str
    reproducible_observation: str
    potential_impact: str
    remediation_instructions: str
    evidence: List[DraftEvidence] = field(default_factory=list)
    # Compliance framework mappings
    owasp_asvs: List[str] = field(default_factory=list)
    nist_800_53: List[str] = field(default_factory=list)
    pci_dss: List[str] = field(default_factory=list)


@dataclass
class WebAssessmentResult:
    findings: List[DraftFinding]
    requests_used: int
    summary: Dict[str, Any]


def _inspect_tls(hostname: str, port: int, timeout: float) -> tuple[List[DraftFinding], Dict[str, Any]]:
    findings: List[DraftFinding] = []
    tls_info: Dict[str, Any] = {"hostname": hostname, "port": port, "reachable": False}
    ctx = ssl.create_default_context()

    try:
        with socket.create_connection((hostname, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
                cert = tls_sock.getpeercert() or {}
                protocol = tls_sock.version() or "unknown"
                cipher = tls_sock.cipher()
                tls_info.update(
                    {
                        "reachable": True,
                        "protocol": protocol,
                        "cipher": cipher[0] if cipher else "unknown",
                        "subject": str(cert.get("subject", "")),
                        "issuer": str(cert.get("issuer", "")),
                        "notAfter": cert.get("notAfter"),
                    }
                )
                not_after = cert.get("notAfter")
                if not_after:
                    expires_at = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_left = (expires_at - datetime.now(timezone.utc)).days
                    tls_info["days_until_expiry"] = days_left
                    if days_left < 0:
                        cwe = "CWE-295"
                        category = "TLS / Transport Security"
                        compliance = enrich_finding_with_compliance(category, cwe)
                        findings.append(
                            DraftFinding(
                                title="Expired TLS Certificate",
                                category=category,
                                severity="high",
                                confidence="high",
                                validation_status="Confirmed",
                                affected_component=f"{hostname}:{port}",
                                cwe=cwe,
                                technical_explanation=f"The TLS certificate expired {abs(days_left)} days ago ({not_after}).",
                                reproducible_observation=f"TLS handshake to {hostname}:{port} returned notAfter={not_after}.",
                                potential_impact="Clients see security warnings or reject connections; MITM risk increases.",
                                remediation_instructions="Renew and deploy a valid TLS certificate immediately (e.g., via ACME/Let's Encrypt).",
                                evidence=[DraftEvidence("tls_cert", "TLS Certificate Metadata", tls_info)],
                                owasp_asvs=compliance["owasp_asvs"],
                                nist_800_53=compliance["nist_800_53"],
                                pci_dss=compliance["pci_dss"],
                            )
                        )
                    elif days_left <= 14:
                        cwe = "CWE-298"
                        category = "TLS / Transport Security"
                        compliance = enrich_finding_with_compliance(category, cwe)
                        findings.append(
                            DraftFinding(
                                title="TLS Certificate Expiring Soon",
                                category=category,
                                severity="medium",
                                confidence="high",
                                validation_status="Confirmed",
                                affected_component=f"{hostname}:{port}",
                                cwe=cwe,
                                technical_explanation=f"The TLS certificate expires in {days_left} days ({not_after}).",
                                reproducible_observation=f"TLS handshake to {hostname}:{port} returned notAfter={not_after}.",
                                potential_impact="Service outage or certificate validation errors if renewal is missed.",
                                remediation_instructions="Automate certificate renewal before expiration.",
                                evidence=[DraftEvidence("tls_cert", "TLS Certificate Metadata", tls_info)],
                                owasp_asvs=compliance["owasp_asvs"],
                                nist_800_53=compliance["nist_800_53"],
                                pci_dss=compliance["pci_dss"],
                            )
                        )

                if protocol in {"TLSv1", "TLSv1.1", "SSLv3"}:
                    cwe = "CWE-326"
                    category = "TLS / Transport Security"
                    compliance = enrich_finding_with_compliance(category, cwe)
                    findings.append(
                        DraftFinding(
                            title=f"Deprecated TLS Protocol Negotiated ({protocol})",
                            category=category,
                            severity="high",
                            confidence="high",
                            validation_status="Confirmed",
                            affected_component=f"{hostname}:{port}",
                            cwe=cwe,
                            technical_explanation=f"Server negotiated legacy protocol {protocol}.",
                            reproducible_observation=f"TLS connection to {hostname}:{port} negotiated {protocol}.",
                            potential_impact="Legacy protocols are vulnerable to known cryptographic downgrade attacks.",
                            remediation_instructions="Disable TLS 1.0/1.1 and enforce TLS 1.2 and TLS 1.3 only.",
                            evidence=[DraftEvidence("tls_cert", "Negotiated TLS Session", tls_info)],
                            owasp_asvs=compliance["owasp_asvs"],
                            nist_800_53=compliance["nist_800_53"],
                            pci_dss=compliance["pci_dss"],
                        )
                    )
    except ssl.SSLCertVerificationError as exc:
        tls_info["error"] = str(exc)
        cwe = "CWE-295"
        category = "TLS / Transport Security"
        compliance = enrich_finding_with_compliance(category, cwe)
        findings.append(
            DraftFinding(
                title="TLS Certificate Verification Failure",
                category=category,
                severity="high",
                confidence="high",
                validation_status="Confirmed",
                affected_component=f"{hostname}:{port}",
                cwe=cwe,
                technical_explanation=f"TLS certificate failed standard trust/hostname validation: {exc}",
                reproducible_observation=f"ssl.create_default_context() handshake to {hostname}:{port} raised SSLCertVerificationError.",
                potential_impact="Browsers and API clients cannot verify server authenticity.",
                remediation_instructions="Install a valid certificate chain signed by a trusted CA matching the hostname.",
                evidence=[DraftEvidence("tls_cert", "TLS Verification Error", tls_info)],
                owasp_asvs=compliance["owasp_asvs"],
                nist_800_53=compliance["nist_800_53"],
                pci_dss=compliance["pci_dss"],
            )
        )
    except OSError as exc:
        tls_info["error"] = str(exc)

    return findings, tls_info


def run_website_assessment(
    asset: Asset,
    scope: Optional[AssetScope],
    budget: RequestBudget,
) -> WebAssessmentResult:
    """Perform a real, non-destructive HTTP/HTTPS assessment within scope."""
    findings: List[DraftFinding] = []
    target_url = validate_url_in_scope(asset.target, asset, scope)
    parsed = urlparse(target_url)
    timeout = scope.timeout_seconds if scope else 10.0
    hostname = parsed.hostname or ""

    tls_info: Dict[str, Any] = {}
    if parsed.scheme == "https" and hostname:
        port = parsed.port or 443
        tls_findings, tls_info = _inspect_tls(hostname, port, timeout)
        findings.extend(tls_findings)
    elif parsed.scheme == "http":
        cwe = "CWE-319"
        category = "TLS / Transport Security"
        compliance = enrich_finding_with_compliance(category, cwe)
        findings.append(
            DraftFinding(
                title="Website Target Uses Unencrypted HTTP",
                category=category,
                severity="medium" if hostname not in {"localhost", "127.0.0.1"} else "info",
                confidence="high",
                validation_status="Confirmed",
                affected_component=target_url,
                cwe=cwe,
                technical_explanation="The registered target URL uses cleartext HTTP instead of HTTPS.",
                reproducible_observation=f"Target scheme is 'http' for {target_url}.",
                potential_impact="Credentials, session cookies, and responses can be intercepted or tampered with on the network.",
                remediation_instructions="Serve production and staging sites over HTTPS with an HTTP-to-HTTPS redirect.",
                evidence=[DraftEvidence("http_target", "Target Scheme", {"url": target_url})],
                owasp_asvs=compliance["owasp_asvs"],
                nist_800_53=compliance["nist_800_53"],
                pci_dss=compliance["pci_dss"],
            )
        )

    summary: Dict[str, Any] = {"target": target_url, "tls": tls_info, "checked_urls": []}

    with httpx.Client(timeout=timeout, follow_redirects=False, verify=True) as client:
        # 1. Primary GET + controlled in-scope redirects
        current_url = target_url
        primary_resp: Optional[httpx.Response] = None
        for _ in range(4):
            validate_url_in_scope(current_url, asset, scope)
            budget.acquire()
            resp = client.get(current_url, headers={"User-Agent": "CRACK-SecurityLab/0.1"})
            summary["checked_urls"].append({"url": current_url, "status_code": resp.status_code})
            primary_resp = resp

            if resp.is_redirect and "location" in resp.headers:
                next_url = urljoin(current_url, resp.headers["location"])
                try:
                    validate_url_in_scope(next_url, asset, scope)
                    current_url = next_url
                    continue
                except ScopeViolationError as exc:
                    cwe = "CWE-601"
                    category = "Scope & Configuration"
                    compliance = enrich_finding_with_compliance(category, cwe)
                    findings.append(
                        DraftFinding(
                            title="Redirect Leads Outside Authorized Assessment Scope",
                            category=category,
                            severity="info",
                            confidence="high",
                            validation_status="Confirmed",
                            affected_component=current_url,
                            cwe=cwe,
                            technical_explanation=str(exc),
                            reproducible_observation=f"GET {current_url} returned {resp.status_code} Location: {next_url}.",
                            potential_impact="Assessment stopped following redirect to enforce strict target boundaries.",
                            remediation_instructions="Ensure intentional external redirects are allowlisted.",
                            evidence=[
                                DraftEvidence(
                                    "http_response",
                                    "Out-of-Scope Redirect",
                                    {"from": current_url, "status": resp.status_code, "location": next_url},
                                )
                            ],
                            owasp_asvs=compliance["owasp_asvs"],
                            nist_800_53=compliance["nist_800_53"],
                            pci_dss=compliance["pci_dss"],
                        )
                    )
                    break
            break

        if primary_resp is not None:
            headers_lower = {k.lower(): v for k, v in primary_resp.headers.items()}
            summary["final_url"] = str(primary_resp.url)
            summary["status_code"] = primary_resp.status_code

            # 2. Security headers
            csp_val = headers_lower.get("content-security-policy", "")
            for header_name, (title, sev, cwe, explanation, remediation) in SECURITY_HEADERS.items():
                if header_name == "strict-transport-security" and urlparse(str(primary_resp.url)).scheme != "https":
                    continue
                if header_name == "x-frame-options" and "frame-ancestors" in csp_val.lower():
                    continue
                if header_name not in headers_lower:
                    compliance = enrich_finding_with_compliance("HTTP Security Headers", cwe)
                    findings.append(
                        DraftFinding(
                            title=title,
                            category="HTTP Security Headers",
                            severity=sev,
                            confidence="high",
                            validation_status="Confirmed",
                            affected_component=str(primary_resp.url),
                            cwe=cwe,
                            technical_explanation=explanation,
                            reproducible_observation=f"GET {primary_resp.url} ({primary_resp.status_code}) omitted '{header_name}'.",
                            potential_impact="Missing defense-in-depth browser protections.",
                            remediation_instructions=remediation,
                            evidence=[
                                DraftEvidence(
                                    "http_headers",
                                    "Observed Response Headers",
                                    {"url": str(primary_resp.url), "headers": dict(primary_resp.headers)},
                                )
                            ],
                            owasp_asvs=compliance["owasp_asvs"],
                            nist_800_53=compliance["nist_800_53"],
                            pci_dss=compliance["pci_dss"],
                        )
                    )

            # 3. Information disclosure headers
            for leak_header in ("server", "x-powered-by", "x-aspnet-version"):
                if leak_header in headers_lower and any(ch.isdigit() for ch in headers_lower[leak_header]):
                    compliance = enrich_finding_with_compliance("Information Disclosure", "CWE-200")
                    findings.append(
                        DraftFinding(
                            title=f"Technology Version Disclosed via '{leak_header}' Header",
                            category="Information Disclosure",
                            severity="low",
                            confidence="high",
                            validation_status="Confirmed",
                            affected_component=str(primary_resp.url),
                            cwe="CWE-200",
                            technical_explanation=f"Response includes '{leak_header}: {headers_lower[leak_header]}', revealing software versions.",
                            reproducible_observation=f"GET {primary_resp.url} returned {leak_header}={headers_lower[leak_header]}.",
                            potential_impact="Helps attackers fingerprint exact server or framework versions.",
                            remediation_instructions=f"Suppress or strip version strings from the '{leak_header}' response header.",
                            evidence=[
                                DraftEvidence(
                                    "http_headers",
                                    "Disclosed Header",
                                    {"header": leak_header, "value": headers_lower[leak_header]},
                                )
                            ],
                        )
                    )

            # 4. Cookie attributes
            set_cookies = primary_resp.headers.get_list("set-cookie")
            for raw_cookie in set_cookies:
                cookie_name = raw_cookie.split("=", 1)[0].strip()
                lowered = raw_cookie.lower()
                missing_flags: List[str] = []
                if "httponly" not in lowered:
                    missing_flags.append("HttpOnly")
                if urlparse(str(primary_resp.url)).scheme == "https" and "secure" not in lowered:
                    missing_flags.append("Secure")
                if "samesite" not in lowered:
                    missing_flags.append("SameSite")
                if missing_flags:
                    compliance = enrich_finding_with_compliance("Session & Cookie Security", "CWE-614")
                    findings.append(
                        DraftFinding(
                            title=f"Cookie '{cookie_name}' Missing Security Attributes ({', '.join(missing_flags)})",
                            category="Session & Cookie Security",
                            severity="medium" if "HttpOnly" in missing_flags or "Secure" in missing_flags else "low",
                            confidence="high",
                            validation_status="Confirmed",
                            affected_component=str(primary_resp.url),
                            cwe="CWE-614",
                            technical_explanation=f"Set-Cookie for '{cookie_name}' omits {', '.join(missing_flags)}.",
                            reproducible_observation=f"Observed Set-Cookie attribute flags for '{cookie_name}' on {primary_resp.url}.",
                            potential_impact="Increases exposure to XSS cookie theft, cleartext interception, or CSRF.",
                            remediation_instructions="Set HttpOnly, Secure, and SameSite=Lax (or Strict) on session/auth cookies.",
                            evidence=[
                                DraftEvidence(
                                    "cookie",
                                    "Cookie Attribute Inspection",
                                    {"cookie_name": cookie_name, "missing_flags": missing_flags},
                                )
                            ],
                            owasp_asvs=compliance["owasp_asvs"],
                            nist_800_53=compliance["nist_800_53"],
                            pci_dss=compliance["pci_dss"],
                        )
                    )

            # 5. Safe CORS check
            try:
                budget.acquire()
                cors_resp = client.get(
                    str(primary_resp.url),
                    headers={"Origin": "https://untrusted-origin.invalid", "User-Agent": "CRACK-SecurityLab/0.1"},
                )
                acao = cors_resp.headers.get("access-control-allow-origin", "")
                acac = cors_resp.headers.get("access-control-allow-credentials", "").lower() == "true"
                if acao == "https://untrusted-origin.invalid" and acac:
                    compliance = enrich_finding_with_compliance("CORS Misconfiguration", "CWE-942")
                    findings.append(
                        DraftFinding(
                            title="Permissive CORS Reflects Arbitrary Origin with Credentials",
                            category="CORS Misconfiguration",
                            severity="high",
                            confidence="high",
                            validation_status="Confirmed",
                            affected_component=str(primary_resp.url),
                            cwe="CWE-942",
                            technical_explanation="Server reflected an arbitrary Origin header with Access-Control-Allow-Credentials: true.",
                            reproducible_observation=f"GET {primary_resp.url} with Origin: https://untrusted-origin.invalid returned ACAO={acao} and ACAC=true.",
                            potential_impact="Malicious third-party sites can read authenticated cross-origin responses.",
                            remediation_instructions="Enforce a strict static allowlist of trusted origins instead of reflecting the Origin header.",
                            evidence=[
                                DraftEvidence(
                                    "http_headers",
                                    "CORS Headers",
                                    {"acao": acao, "acac": acac},
                                )
                            ],
                            owasp_asvs=compliance["owasp_asvs"],
                            nist_800_53=compliance["nist_800_53"],
                            pci_dss=compliance["pci_dss"],
                        )
                    )
            except ScopeViolationError:
                pass

            # 6. Safe sensitive-file exposure & hygiene checks within remaining budget
            base_root = f"{parsed.scheme}://{parsed.netloc}/"
            hygiene_checks = [
                (".env", "Exposed Environment Configuration File (.env)", "critical", "CWE-200", re.compile(r"^[A-Z0-9_]{2,}=.+", re.MULTILINE)),
                (".git/HEAD", "Exposed Git Repository Metadata (.git/HEAD)", "high", "CWE-538", re.compile(r"^ref:\s+refs/heads/", re.MULTILINE)),
            ]
            for rel_path, title, sev, cwe, signature in hygiene_checks:
                check_url = urljoin(base_root, rel_path)
                try:
                    validate_url_in_scope(check_url, asset, scope)
                    budget.acquire()
                except ScopeViolationError:
                    continue
                probe = client.get(check_url, headers={"User-Agent": "CRACK-SecurityLab/0.1"})
                summary["checked_urls"].append({"url": check_url, "status_code": probe.status_code})
                if probe.status_code == 200 and signature.search(probe.text[:1024]):
                    compliance = enrich_finding_with_compliance("Exposed Files & Configuration", cwe)
                    findings.append(
                        DraftFinding(
                            title=title,
                            category="Exposed Files & Configuration",
                            severity=sev,
                            confidence="high",
                            validation_status="Confirmed",
                            affected_component=check_url,
                            cwe=cwe,
                            technical_explanation=f"Sensitive configuration resource '{rel_path}' is publicly accessible with matching signature.",
                            reproducible_observation=f"GET {check_url} returned HTTP 200 with expected content signature.",
                            potential_impact="Exposes secrets, source history, or internal configuration.",
                            remediation_instructions=f"Block public web access to '/{rel_path}' at the reverse proxy and rotate any exposed credentials.",
                            evidence=[
                                DraftEvidence(
                                    "http_response",
                                    f"Verified Exposure ({rel_path})",
                                    {"url": check_url, "status_code": probe.status_code, "preview_redacted": probe.text[:120]},
                                )
                            ],
                            owasp_asvs=compliance["owasp_asvs"],
                            nist_800_53=compliance["nist_800_53"],
                            pci_dss=compliance["pci_dss"],
                        )
                    )

            # 7. Safe error-handling / stack-trace check
            try:
                err_url = f"{primary_resp.url}?crack_check=invalid_input"
                validate_url_in_scope(err_url, asset, scope)
                budget.acquire()
                err_resp = client.get(err_url, headers={"User-Agent": "CRACK-SecurityLab/0.1"})
                body_sample = err_resp.text[:4096]
                for sig in STACK_TRACE_SIGNATURES:
                    if sig.search(body_sample):
                        compliance = enrich_finding_with_compliance("Information Disclosure", "CWE-209")
                        findings.append(
                            DraftFinding(
                                title="Unhandled Stack Trace / Internal Error Leakage",
                                category="Information Disclosure",
                                severity="medium",
                                confidence="high",
                                validation_status="Confirmed",
                                affected_component=err_url,
                                cwe="CWE-209",
                                technical_explanation="Response body contains raw server stack trace or database error details.",
                                reproducible_observation=f"GET {err_url} ({err_resp.status_code}) matched stack-trace pattern '{sig.pattern}'.",
                                potential_impact="Reveals internal file paths, dependencies, and query structures.",
                                remediation_instructions="Disable debug error pages in non-local environments and return generic error responses.",
                                evidence=[
                                    DraftEvidence(
                                        "http_response",
                                        "Error Response Sample",
                                        {"url": err_url, "status_code": err_resp.status_code, "excerpt": body_sample[:300]},
                                    )
                                ],
                                owasp_asvs=compliance["owasp_asvs"],
                                nist_800_53=compliance["nist_800_53"],
                                pci_dss=compliance["pci_dss"],
                            )
                        )
                        break
            except ScopeViolationError:
                pass

    return WebAssessmentResult(findings=findings, requests_used=budget.requests_used, summary=summary)
