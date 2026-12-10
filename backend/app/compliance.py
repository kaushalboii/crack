"""Compliance framework mappings: OWASP ASVS, NIST 800-53, PCI-DSS.

This module provides centralized mapping from vulnerability categories/CWEs
to major compliance frameworks for audit-ready reporting.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Set


@dataclass(frozen=True)
class ComplianceMapping:
    """Mapping from a vulnerability pattern to compliance framework controls."""
    cwe: str
    category: str
    owasp_asvs: List[str]          # OWASP ASVS 4.0.3 control IDs
    nist_800_53: List[str]         # NIST SP 800-53 Rev. 5 control IDs
    pci_dss: List[str]             # PCI-DSS v4.0 requirement IDs
    description: str               # Human-readable mapping rationale


# OWASP ASVS 4.0.3 Level 1/2 controls mapped by category
# Reference: https://github.com/OWASP/ASVS/tree/master/4.0
ASVS_CONTROLS_BY_CATEGORY: Dict[str, List[str]] = {
    "Access Control": [
        "V4.1.1",   # Verify enforcement of access control decisions
        "V4.1.3",   # Verify denial by default
        "V4.2.1",   # Verify attribute-based access control
        "V4.3.1",   # Verify RBAC enforcement
        "V4.4.1",   # Verify API access control
        "V4.5.1",   # Verify direct object reference protection
    ],
    "Injection": [
        "V5.1.1",   # Verify input validation
        "V5.1.2",   # Verify allowlist input validation
        "V5.2.1",   # Verify SQL injection prevention
        "V5.3.1",   # Verify command injection prevention
        "V5.4.1",   # Verify XSS prevention
        "V5.5.1",   # Verify SSTI prevention
        "V5.6.1",   # Verify XXE prevention
        "V5.7.1",   # Verify deserialization prevention
    ],
    "Authentication & Session": [
        "V2.1.1",   # Verify password security
        "V2.2.1",   # Verify MFA
        "V2.3.1",   # Verify session management
        "V2.4.1",   # Verify token security
        "V2.5.1",   # Verify password reset security
        "V2.6.1",   # Verify authentication logging
    ],
    "Authentication & OAuth": [
        "V2.7.1",   # Verify OAuth/OIDC security
        "V2.8.1",   # Verify SSO/SAML security
    ],
    "Cryptography & TLS": [
        "V9.1.1",   # Verify cryptographic algorithms
        "V9.2.1",   # Verify key management
        "V9.3.1",   # Verify TLS configuration
        "V9.4.1",   # Verify certificate validation
        "V9.5.1",   # Verify random number generation
    ],
    "Secrets & Configuration": [
        "V7.1.1",   # Verify secrets management
        "V7.2.1",   # Verify configuration security
        "V7.3.1",   # Verify debug/trace security
    ],
    "File & Path Handling": [
        "V5.8.1",   # Verify file upload security
        "V5.9.1",   # Verify path traversal prevention
    ],
    "Web & Browser Security": [
        "V6.1.1",   # Verify CORS policy
        "V6.2.1",   # Verify CSRF protection
        "V6.3.1",   # Verify open redirect prevention
        "V6.4.1",   # Verify clickjacking protection
        "V6.5.1",   # Verify security headers
    ],
    "API Security": [
        "V11.1.1",  # Verify GraphQL security
        "V11.2.1",  # Verify webhook security
        "V11.3.1",  # Verify API rate limiting
        "V11.4.1",  # Verify API versioning
    ],
    "Business Logic": [
        "V8.1.1",   # Verify business logic flow
        "V8.2.1",   # Verify transaction integrity
        "V8.3.1",   # Verify race condition prevention
    ],
    "SSRF": [
        "V12.1.1",  # Verify SSRF prevention
        "V12.2.1",  # Verify outbound request validation
    ],
    "Deserialization": [
        "V5.7.1",   # Verify deserialization prevention
    ],
    "Cloud, Container & CI/CD": [
        "V14.1.1",  # Verify container security
        "V14.2.1",  # Verify CI/CD security
        "V14.3.1",  # Verify cloud configuration
    ],
    "Perimeter & Identity Posture": [
        "V2.7.1",   # Verify OAuth/OIDC security
        "V13.1.1",  # Verify network segmentation
        "V13.2.1",  # Verify edge security
    ],
    "Language-Specific": [
        "V5.10.1",  # Verify language-specific protections
    ],
}

# NIST SP 800-53 Rev. 5 controls mapped by category
NIST_CONTROLS_BY_CATEGORY: Dict[str, List[str]] = {
    "Access Control": [
        "AC-1",    # Access Control Policy and Procedures
        "AC-2",    # Account Management
        "AC-3",    # Access Enforcement
        "AC-5",    # Separation of Duties
        "AC-6",    # Least Privilege
        "AC-17",   # Remote Access
        "AC-19",   # Access Control for Mobile Devices
    ],
    "Injection": [
        "SI-10",   # Information Input Validation
        "SI-11",   # Error Handling
        "SI-12",   # Information Management and Retention
        "SI-15",   # Information Output Filtering
        "SA-15",   # Development Process, Standards, and Tools
    ],
    "Authentication & Session": [
        "IA-1",    # Identification and Authentication Policy
        "IA-2",    # Identification and Authentication (Organizational Users)
        "IA-3",    # Device Identification and Authentication
        "IA-4",    # Identifier Management
        "IA-5",    # Authenticator Management
        "IA-6",    # Authenticator Feedback
        "IA-8",    # Identification and Authentication (Non-Organizational Users)
        "IA-11",   # Module Authentication
    ],
    "Authentication & OAuth": [
        "IA-2",    # Identification and Authentication (Organizational Users)
        "IA-8",    # Identification and Authentication (Non-Organizational Users)
        "IA-12",   # Identity Evidence and Assertion
    ],
    "Cryptography & TLS": [
        "SC-1",    # System and Communications Protection Policy
        "SC-8",    # Transmission Confidentiality and Integrity
        "SC-12",   # Cryptographic Key Establishment and Management
        "SC-13",   # Cryptographic Protection
        "SC-23",   # Session Authenticity
        "SC-28",   # Protection of Information at Rest
    ],
    "Secrets & Configuration": [
        "SC-28",   # Protection of Information at Rest
        "CM-2",    # Baseline Configuration
        "CM-6",    # Configuration Settings
        "CM-7",    # Least Functionality
    ],
    "File & Path Handling": [
        "SI-10",   # Information Input Validation
        "CM-7",    # Least Functionality
    ],
    "Web & Browser Security": [
        "SC-7",    # Boundary Protection
        "SC-10",   # Network Disconnect
        "SC-18",   # Mobile Code
        "SC-20",   # Secure Name/Address Resolution Service
    ],
    "API Security": [
        "SC-7",    # Boundary Protection
        "SC-23",   # Session Authenticity
        "SI-10",   # Information Input Validation
    ],
    "Business Logic": [
        "SI-10",   # Information Input Validation
        "SA-15",   # Development Process, Standards, and Tools
    ],
    "SSRF": [
        "SC-7",    # Boundary Protection
        "SI-10",   # Information Input Validation
    ],
    "Deserialization": [
        "SI-10",   # Information Input Validation
        "SI-11",   # Error Handling
    ],
    "Cloud, Container & CI/CD": [
        "CM-2",    # Baseline Configuration
        "CM-7",    # Least Functionality
        "SA-15",   # Development Process, Standards, and Tools
        "SC-32",   # System Partitioning
    ],
    "Perimeter & Identity Posture": [
        "SC-7",    # Boundary Protection
        "IA-2",    # Identification and Authentication
        "IA-8",    # Identification and Authentication (Non-Organizational Users)
    ],
    "Language-Specific": [
        "SI-10",   # Information Input Validation
        "SA-15",   # Development Process, Standards, and Tools
    ],
}

# PCI-DSS v4.0 requirements mapped by category
PCI_DSS_CONTROLS_BY_CATEGORY: Dict[str, List[str]] = {
    "Access Control": [
        "7.1",     # Define access needs by role
        "7.2",     # Assign access based on least privilege
        "7.2.1",   # Default deny-all access
        "7.2.2",   # Remove access when no longer needed
        "8.3.1",   # MFA for all non-console admin access
        "8.3.2",   # MFA for all remote network access
    ],
    "Injection": [
        "6.2.4",   # Code reviews for injection
        "6.3.1",   # Input validation
        "6.5.1",   # Injection flaw prevention
        "11.4.1",  # DAST scanning
    ],
    "Authentication & Session": [
        "8.1.1",   # Assign unique ID to each user
        "8.2.1",   # Strong cryptographic authentication
        "8.2.2",   # Password complexity
        "8.2.3",   # Password history
        "8.2.4",   # Password expiration
        "8.3.1",   # MFA for all non-console admin access
        "8.3.2",   # MFA for all remote network access
        "8.4.1",   # Session timeout
    ],
    "Authentication & OAuth": [
        "8.3.1",   # MFA for all non-console admin access
        "8.3.2",   # MFA for all remote network access
    ],
    "Cryptography & TLS": [
        "3.4.1",   # Render PAN unreadable
        "3.5.1",   # Protect encryption keys
        "3.6.1",   # Key management lifecycle
        "4.1.1",   # TLS 1.2+ for all cardholder data
        "4.2.1",   # TLS for all non-console admin access
    ],
    "Secrets & Configuration": [
        "2.2.1",   # Implement only necessary services
        "2.2.2",   # Enable only necessary features
        "2.2.3",   # Remove unnecessary functionality
        "8.2.1",   # Strong cryptographic authentication
        "12.3.1",  # Exclude PAN from logs
    ],
    "File & Path Handling": [
        "6.3.1",   # Input validation
        "6.5.1",   # Injection flaw prevention
        "11.4.1",  # DAST scanning
    ],
    "Web & Browser Security": [
        "6.3.1",   # Input validation
        "6.5.1",   # Injection flaw prevention
        "6.5.7",   # Cross-site scripting
        "11.4.1",  # DAST scanning
    ],
    "API Security": [
        "6.3.1",   # Input validation
        "6.5.1",   # Injection flaw prevention
        "11.4.1",  # DAST scanning
    ],
    "Business Logic": [
        "6.3.1",   # Input validation
        "6.5.1",   # Injection flaw prevention
    ],
    "SSRF": [
        "1.3.1",   # Restrict inbound/outbound traffic
        "1.3.2",   # Restrict traffic to cardholder data
        "6.3.1",   # Input validation
    ],
    "Deserialization": [
        "6.3.1",   # Input validation
        "6.5.1",   # Injection flaw prevention
    ],
    "Cloud, Container & CI/CD": [
        "2.2.1",   # Implement only necessary services
        "2.2.2",   # Enable only necessary features
        "6.3.1",   # Input validation
        "12.10.1", # Incident response for cloud
    ],
    "Perimeter & Identity Posture": [
        "1.3.1",   # Restrict inbound/outbound traffic
        "1.3.2",   # Restrict traffic to cardholder data
        "8.3.1",   # MFA for all non-console admin access
    ],
    "Language-Specific": [
        "6.3.1",   # Input validation
        "6.5.1",   # Injection flaw prevention
    ],
}


# Detailed CWE-specific mappings for high-precision compliance tagging
CWE_COMPLIANCE_MAP: Dict[str, ComplianceMapping] = {
    "CWE-22": ComplianceMapping(
        cwe="CWE-22",
        category="File & Path Handling",
        owasp_asvs=["V5.9.1"],
        nist_800_53=["SI-10", "CM-7"],
        pci_dss=["6.3.1", "6.5.1", "11.4.1"],
        description="Path traversal allows arbitrary file read/write outside intended directory",
    ),
    "CWE-78": ComplianceMapping(
        cwe="CWE-78",
        category="Injection",
        owasp_asvs=["V5.3.1"],
        nist_800_53=["SI-10", "SI-11", "SA-15"],
        pci_dss=["6.3.1", "6.5.1", "11.4.1"],
        description="OS command injection via improper neutralization of special elements",
    ),
    "CWE-79": ComplianceMapping(
        cwe="CWE-79",
        category="Injection",
        owasp_asvs=["V5.4.1"],
        nist_800_53=["SI-10", "SI-11", "SI-15", "SA-15"],
        pci_dss=["6.3.1", "6.5.1", "6.5.7", "11.4.1"],
        description="Cross-site scripting via improper neutralization of input during web page generation",
    ),
    "CWE-89": ComplianceMapping(
        cwe="CWE-89",
        category="Injection",
        owasp_asvs=["V5.2.1"],
        nist_800_53=["SI-10", "SI-11", "SA-15"],
        pci_dss=["6.3.1", "6.5.1", "11.4.1"],
        description="SQL injection via improper neutralization of special elements in SQL commands",
    ),
    "CWE-94": ComplianceMapping(
        cwe="CWE-94",
        category="Injection",
        owasp_asvs=["V5.5.1"],
        nist_800_53=["SI-10", "SI-11", "SA-15"],
        pci_dss=["6.3.1", "6.5.1", "11.4.1"],
        description="Code injection via improper control of code generation",
    ),
    "CWE-200": ComplianceMapping(
        cwe="CWE-200",
        category="Information Disclosure",
        owasp_asvs=["V7.3.1"],
        nist_800_53=["SI-11", "CM-7"],
        pci_dss=["2.2.1", "2.2.2", "12.3.1"],
        description="Exposure of sensitive information to unauthorized actor",
    ),
    "CWE-284": ComplianceMapping(
        cwe="CWE-284",
        category="Access Control",
        owasp_asvs=["V4.1.1", "V4.1.3", "V4.2.1", "V4.5.1"],
        nist_800_53=["AC-1", "AC-3", "AC-6"],
        pci_dss=["7.1", "7.2", "7.2.1"],
        description="Improper access control allowing unauthorized resource access",
    ),
    "CWE-287": ComplianceMapping(
        cwe="CWE-287",
        category="Authentication & Session",
        owasp_asvs=["V2.1.1", "V2.2.1", "V2.3.1"],
        nist_800_53=["IA-1", "IA-2", "IA-5", "IA-8"],
        pci_dss=["8.1.1", "8.2.1", "8.2.2", "8.3.1", "8.3.2"],
        description="Improper authentication allowing bypass of authentication mechanisms",
    ),
    "CWE-295": ComplianceMapping(
        cwe="CWE-295",
        category="Cryptography & TLS",
        owasp_asvs=["V9.3.1", "V9.4.1"],
        nist_800_53=["SC-8", "SC-12", "SC-13", "SC-23"],
        pci_dss=["4.1.1", "4.2.1"],
        description="Improper certificate validation allowing MITM attacks",
    ),
    "CWE-306": ComplianceMapping(
        cwe="CWE-306",
        category="Authentication & Session",
        owasp_asvs=["V2.1.1", "V2.3.1"],
        nist_800_53=["IA-1", "IA-2", "IA-5"],
        pci_dss=["8.1.1", "8.2.1"],
        description="Missing authentication for critical function",
    ),
    "CWE-319": ComplianceMapping(
        cwe="CWE-319",
        category="Cryptography & TLS",
        owasp_asvs=["V9.3.1"],
        nist_800_53=["SC-8", "SC-13"],
        pci_dss=["4.1.1", "4.2.1"],
        description="Cleartext transmission of sensitive information",
    ),
    "CWE-326": ComplianceMapping(
        cwe="CWE-326",
        category="Cryptography & TLS",
        owasp_asvs=["V9.1.1", "V9.3.1"],
        nist_800_53=["SC-8", "SC-13"],
        pci_dss=["4.1.1"],
        description="Inadequate encryption strength",
    ),
    "CWE-345": ComplianceMapping(
        cwe="CWE-345",
        category="API Security",
        owasp_asvs=["V11.2.1"],
        nist_800_53=["SI-10", "SC-23"],
        pci_dss=["6.3.1", "6.5.1"],
        description="Insufficient verification of data authenticity (webhook signatures)",
    ),
    "CWE-347": ComplianceMapping(
        cwe="CWE-347",
        category="Cryptography & TLS",
        owasp_asvs=["V9.1.1"],
        nist_800_53=["SC-12", "SC-13"],
        pci_dss=["3.5.1", "3.6.1"],
        description="Improper verification of cryptographic signature",
    ),
    "CWE-352": ComplianceMapping(
        cwe="CWE-352",
        category="Web & Browser Security",
        owasp_asvs=["V6.2.1"],
        nist_800_53=["SC-7", "SC-23"],
        pci_dss=["6.5.1"],
        description="Cross-site request forgery allowing unauthorized actions",
    ),
    "CWE-362": ComplianceMapping(
        cwe="CWE-362",
        category="Business Logic",
        owasp_asvs=["V8.3.1"],
        nist_800_53=["SI-10", "SA-15"],
        pci_dss=["6.3.1", "6.5.1"],
        description="Race condition (TOCTOU) in concurrent operations",
    ),
    "CWE-434": ComplianceMapping(
        cwe="CWE-434",
        category="File & Path Handling",
        owasp_asvs=["V5.8.1"],
        nist_800_53=["SI-10", "CM-7"],
        pci_dss=["6.3.1", "6.5.1", "11.4.1"],
        description="Unrestricted file upload with dangerous type",
    ),
    "CWE-489": ComplianceMapping(
        cwe="CWE-489",
        category="Secrets & Configuration",
        owasp_asvs=["V7.3.1"],
        nist_800_53=["SI-11", "CM-7"],
        pci_dss=["2.2.1", "12.3.1"],
        description="Active debug code / leftover debug functionality",
    ),
    "CWE-502": ComplianceMapping(
        cwe="CWE-502",
        category="Deserialization",
        owasp_asvs=["V5.7.1"],
        nist_800_53=["SI-10", "SI-11", "SA-15"],
        pci_dss=["6.3.1", "6.5.1"],
        description="Insecure deserialization of untrusted data",
    ),
    "CWE-601": ComplianceMapping(
        cwe="CWE-601",
        category="Web & Browser Security",
        owasp_asvs=["V6.3.1"],
        nist_800_53=["SC-7", "SC-10"],
        pci_dss=["6.3.1"],
        description="Open redirect to untrusted site",
    ),
    "CWE-611": ComplianceMapping(
        cwe="CWE-611",
        category="Injection",
        owasp_asvs=["V5.6.1"],
        nist_800_53=["SI-10", "SI-11", "SA-15"],
        pci_dss=["6.3.1", "6.5.1"],
        description="XML external entity (XXE) reference",
    ),
    "CWE-613": ComplianceMapping(
        cwe="CWE-613",
        category="Authentication & Session",
        owasp_asvs=["V2.3.1"],
        nist_800_53=["IA-2", "IA-5"],
        pci_dss=["8.4.1"],
        description="Insufficient session expiration",
    ),
    "CWE-614": ComplianceMapping(
        cwe="CWE-614",
        category="Session & Cookie Security",
        owasp_asvs=["V2.3.1"],
        nist_800_53=["IA-2", "IA-5"],
        pci_dss=["8.4.1"],
        description="Insecure cookie attributes (HttpOnly, Secure, SameSite)",
    ),
    "CWE-639": ComplianceMapping(
        cwe="CWE-639",
        category="Access Control",
        owasp_asvs=["V4.5.1"],
        nist_800_53=["AC-3", "AC-6"],
        pci_dss=["7.2.1"],
        description="IDOR / Broken Object Level Authorization",
    ),
    "CWE-693": ComplianceMapping(
        cwe="CWE-693",
        category="Web & Browser Security",
        owasp_asvs=["V6.4.1", "V6.5.1"],
        nist_800_53=["SC-7"],
        pci_dss=["6.5.1"],
        description="Missing security headers (CSP, X-Frame-Options, nosniff)",
    ),
    "CWE-770": ComplianceMapping(
        cwe="CWE-770",
        category="API Security",
        owasp_asvs=["V11.1.1", "V11.3.1"],
        nist_800_53=["SC-7", "SI-10"],
        pci_dss=["6.5.1", "11.4.1"],
        description="Resource exhaustion / DoS via GraphQL depth/batching",
    ),
    "CWE-798": ComplianceMapping(
        cwe="CWE-798",
        category="Secrets & Configuration",
        owasp_asvs=["V7.1.1"],
        nist_800_53=["SC-28", "CM-2"],
        pci_dss=["8.2.1", "12.3.1"],
        description="Hardcoded credentials / secrets in source code",
    ),
    "CWE-840": ComplianceMapping(
        cwe="CWE-840",
        category="Business Logic",
        owasp_asvs=["V8.1.1", "V8.2.1"],
        nist_800_53=["SI-10", "SA-15"],
        pci_dss=["6.3.1", "6.5.1"],
        description="Business logic error allowing workflow bypass",
    ),
    "CWE-862": ComplianceMapping(
        cwe="CWE-862",
        category="Access Control",
        owasp_asvs=["V4.1.1", "V4.1.3", "V4.5.1"],
        nist_800_53=["AC-3", "AC-6"],
        pci_dss=["7.1", "7.2", "7.2.1"],
        description="Missing authorization check",
    ),
    "CWE-915": ComplianceMapping(
        cwe="CWE-915",
        category="Access Control",
        owasp_asvs=["V4.1.1", "V4.2.1"],
        nist_800_53=["AC-3", "AC-5"],
        pci_dss=["7.2", "7.2.1"],
        description="Improperly controlled modification of object attributes (Mass Assignment)",
    ),
    "CWE-918": ComplianceMapping(
        cwe="CWE-918",
        category="SSRF",
        owasp_asvs=["V12.1.1", "V12.2.1"],
        nist_800_53=["SC-7", "SI-10"],
        pci_dss=["1.3.1", "1.3.2", "6.3.1"],
        description="Server-Side Request Forgery",
    ),
    "CWE-942": ComplianceMapping(
        cwe="CWE-942",
        category="Web & Browser Security",
        owasp_asvs=["V6.1.1"],
        nist_800_53=["SC-7", "SC-23"],
        pci_dss=["6.5.1"],
        description="Permissive CORS allowing arbitrary origin with credentials",
    ),
    "CWE-1021": ComplianceMapping(
        cwe="CWE-1021",
        category="Web & Browser Security",
        owasp_asvs=["V6.4.1"],
        nist_800_53=["SC-7"],
        pci_dss=["6.5.1"],
        description="Missing clickjacking protection (X-Frame-Options / CSP frame-ancestors)",
    ),
    "CWE-1321": ComplianceMapping(
        cwe="CWE-1321",
        category="Language-Specific",
        owasp_asvs=["V5.10.1"],
        nist_800_53=["SI-10", "SA-15"],
        pci_dss=["6.3.1", "6.5.1"],
        description="Prototype pollution in JavaScript",
    ),
    "CWE-1333": ComplianceMapping(
        cwe="CWE-1333",
        category="Language-Specific",
        owasp_asvs=["V5.10.1"],
        nist_800_53=["SI-10", "SA-15"],
        pci_dss=["6.3.1", "6.5.1"],
        description="Catastrophic backtracking / ReDoS via regex",
    ),
    "CWE-1336": ComplianceMapping(
        cwe="CWE-1336",
        category="Injection",
        owasp_asvs=["V5.5.1"],
        nist_800_53=["SI-10", "SI-11", "SA-15"],
        pci_dss=["6.3.1", "6.5.1"],
        description="Server-Side Template Injection (SSTI)",
    ),
}


def get_compliance_mapping(cwe: str) -> Optional[ComplianceMapping]:
    """Get detailed compliance mapping for a specific CWE."""
    return CWE_COMPLIANCE_MAP.get(cwe.upper())


def get_compliance_by_category(category: str) -> Dict[str, List[str]]:
    """Get all compliance controls for a vulnerability category."""
    cat_key = category.strip()
    return {
        "owasp_asvs": ASVS_CONTROLS_BY_CATEGORY.get(cat_key, []),
        "nist_800_53": NIST_CONTROLS_BY_CATEGORY.get(cat_key, []),
        "pci_dss": PCI_DSS_CONTROLS_BY_CATEGORY.get(cat_key, []),
    }


def get_all_compliance_controls() -> Dict[str, Dict[str, List[str]]]:
    """Get all compliance controls organized by category."""
    categories = set(
        list(ASVS_CONTROLS_BY_CATEGORY.keys())
        + list(NIST_CONTROLS_BY_CATEGORY.keys())
        + list(PCI_DSS_CONTROLS_BY_CATEGORY.keys())
    )
    result = {}
    for cat in sorted(categories):
        result[cat] = get_compliance_by_category(cat)
    return result


def enrich_finding_with_compliance(
    category: str,
    cwe: Optional[str],
) -> Dict[str, List[str]]:
    """Enrich a finding with compliance mappings from category and CWE."""
    compliance = {
        "owasp_asvs": [],
        "nist_800_53": [],
        "pci_dss": [],
    }

    # Add category-level mappings
    cat_compliance = get_compliance_by_category(category)
    compliance["owasp_asvs"].extend(cat_compliance["owasp_asvs"])
    compliance["nist_800_53"].extend(cat_compliance["nist_800_53"])
    compliance["pci_dss"].extend(cat_compliance["pci_dss"])

    # Add CWE-specific mappings (higher precision)
    if cwe:
        cwe_mapping = get_compliance_mapping(cwe)
        if cwe_mapping:
            compliance["owasp_asvs"].extend(cwe_mapping.owasp_asvs)
            compliance["nist_800_53"].extend(cwe_mapping.nist_800_53)
            compliance["pci_dss"].extend(cwe_mapping.pci_dss)

    # Deduplicate while preserving order
    for key in compliance:
        seen = set()
        unique = []
        for item in compliance[key]:
            if item not in seen:
                seen.add(item)
                unique.append(item)
        compliance[key] = unique

    return compliance
