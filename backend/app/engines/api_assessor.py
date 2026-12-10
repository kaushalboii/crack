"""OpenAPI / Swagger specification security analyzer."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from app.compliance import enrich_finding_with_compliance
from app.engines.web_assessor import DraftEvidence, DraftFinding

MUTATING_METHODS = {"post", "put", "patch", "delete"}
SENSITIVE_QUERY_NAMES = {"password", "passwd", "secret", "token", "api_key", "apikey", "access_token"}


def analyze_openapi_spec(spec: Dict[str, Any], asset_target: str) -> List[DraftFinding]:
    """Audit an OpenAPI/Swagger specification for auth, transport, and sensitive parameter issues."""
    findings: List[DraftFinding] = []
    global_security = spec.get("security") or []

    for server in spec.get("servers", []) or []:
        url = str(server.get("url", ""))
        if url.startswith("http://") and "localhost" not in url and "127.0.0.1" not in url:
            cwe = "CWE-319"
            category = "API Transport Security"
            compliance = enrich_finding_with_compliance(category, cwe)
            findings.append(
                DraftFinding(
                    title="OpenAPI Server URL Uses Cleartext HTTP",
                    category=category,
                    severity="medium",
                    confidence="high",
                    validation_status="Confirmed",
                    affected_component=url,
                    cwe=cwe,
                    technical_explanation=f"OpenAPI servers entry '{url}' uses http:// instead of https://.",
                    reproducible_observation=f"Inspected OpenAPI servers array: url={url}.",
                    potential_impact="API clients generated from this spec may transmit bearer tokens in cleartext.",
                    remediation_instructions="Update OpenAPI server URLs to HTTPS.",
                    evidence=[DraftEvidence("openapi", "Server Entry", {"url": url})],
                    owasp_asvs=compliance["owasp_asvs"],
                    nist_800_53=compliance["nist_800_53"],
                    pci_dss=compliance["pci_dss"],
                )
            )

    paths = spec.get("paths", {}) or {}
    for path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        for method, operation in path_item.items():
            method_lower = method.lower()
            if method_lower not in {"get", "post", "put", "patch", "delete"} or not isinstance(operation, dict):
                continue

            op_security = operation.get("security", global_security)
            is_auth_exempt_route = any(tok in path.lower() for tok in ("login", "register", "health", "token"))
            if method_lower in MUTATING_METHODS and not op_security and not is_auth_exempt_route:
                cwe = "CWE-862"
                category = "API Authentication & Authorization"
                compliance = enrich_finding_with_compliance(category, cwe)
                findings.append(
                    DraftFinding(
                        title=f"API Endpoint Missing Security Requirement ({method.upper()} {path})",
                        category=category,
                        severity="medium",
                        confidence="high",
                        validation_status="High confidence",
                        affected_component=f"{method.upper()} {path}",
                        cwe=cwe,
                        technical_explanation="Mutating OpenAPI operation declares no security scheme and no global security applies.",
                        reproducible_observation=f"OpenAPI paths['{path}']['{method_lower}'].security is empty.",
                        potential_impact="Endpoint may be callable without authentication if implementation mirrors the spec.",
                        remediation_instructions="Require an explicit security scheme (Bearer/OAuth2) on mutating API routes.",
                        evidence=[DraftEvidence("openapi", "Operation Definition", {"path": path, "method": method.upper(), "target": asset_target})],
                        owasp_asvs=compliance["owasp_asvs"],
                        nist_800_53=compliance["nist_800_53"],
                        pci_dss=compliance["pci_dss"],
                    )
                )

            for param in operation.get("parameters", []) or []:
                if not isinstance(param, dict):
                    continue
                if param.get("in") == "query" and str(param.get("name", "")).lower() in SENSITIVE_QUERY_NAMES:
                    cwe = "CWE-598"
                    category = "API Sensitive Data Exposure"
                    compliance = enrich_finding_with_compliance(category, cwe)
                    findings.append(
                        DraftFinding(
                            title=f"Sensitive Parameter '{param.get('name')}' Passed in Query String",
                            category=category,
                            severity="medium",
                            confidence="high",
                            validation_status="Confirmed",
                            affected_component=f"{method.upper()} {path}",
                            cwe=cwe,
                            technical_explanation=f"Query parameter '{param.get('name')}' is sensitive and will appear in URLs, proxy logs, and browser history.",
                            reproducible_observation=f"OpenAPI parameter '{param.get('name')}' has in='query'.",
                            potential_impact="Credentials or tokens leak into access logs and Referer headers.",
                            remediation_instructions="Move credentials/tokens to Authorization headers or encrypted POST bodies.",
                            evidence=[DraftEvidence("openapi", "Query Parameter", {"path": path, "param": param.get("name")})],
                            owasp_asvs=compliance["owasp_asvs"],
                            nist_800_53=compliance["nist_800_53"],
                            pci_dss=compliance["pci_dss"],
                        )
                    )

    return findings
