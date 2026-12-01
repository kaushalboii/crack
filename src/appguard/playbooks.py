"""Defensive vulnerability playbooks for white-box auditing and verified remediation."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional


@dataclass(frozen=True)
class DefensivePlaybook:
    """Structured white-box detection, remediation, and test-verification guidance."""

    vuln_class: str
    cwes: tuple
    whitebox_signals: List[str]
    proper_fix: str
    verification_test: str


PLAYBOOKS: Dict[str, DefensivePlaybook] = {
    "injection": DefensivePlaybook(
        vuln_class="Injection (SQLi / Command Injection / Code Eval)",
        cwes=("CWE-89", "CWE-78", "CWE-94"),
        whitebox_signals=[
            "String formatting or concatenation passed to SQL execute/query calls",
            "subprocess(..., shell=True), child_process.exec(), or sh -c wrappers",
            "eval(), exec(), or new Function() called on external input",
        ],
        proper_fix="Use parameterized queries/prepared statements, argument arrays with shell=False/execFile, and strict allowlist parsers.",
        verification_test="Write a unit test passing metacharacters (' OR 1=1 --, ; echo test) and assert they are treated strictly as literal data or rejected.",
    ),
    "access_control": DefensivePlaybook(
        vuln_class="Broken Access Control (IDOR / BOLA / Missing Auth)",
        cwes=("CWE-284", "CWE-639", "CWE-862"),
        whitebox_signals=[
            "Route handlers reading resource IDs directly from path/query/body without checking current_user ownership",
            "State-changing POST/PUT/PATCH/DELETE endpoints lacking authentication or role dependencies",
        ],
        proper_fix="Enforce central auth middleware and scope database queries by authenticated tenant/owner ID (WHERE id = ? AND owner_id = ?).",
        verification_test="Test with two distinct user tokens (user_a and user_b) and assert user_b receives 403/404 when accessing user_a's resource.",
    ),
    "ssrf": DefensivePlaybook(
        vuln_class="Server-Side Request Forgery (SSRF)",
        cwes=("CWE-918",),
        whitebox_signals=[
            "Outbound HTTP clients (requests, httpx, fetch, axios, http.Get) taking URLs derived from request parameters",
            "Missing scheme/host allowlist or missing private/link-local IP blocking",
        ],
        proper_fix="Validate URL scheme (https only), enforce an explicit host allowlist, resolve DNS and block RFC1918/loopback/169.254.0.0/16 ranges, and disable unsafe redirects.",
        verification_test="Pass loopback/metadata URLs (http://127.0.0.1, http://169.254.169.254) to the handler and assert the request is rejected before any socket opens.",
    ),
    "deserialization": DefensivePlaybook(
        vuln_class="Insecure Deserialization & Path Traversal",
        cwes=("CWE-502", "CWE-22"),
        whitebox_signals=[
            "yaml.load() without SafeLoader, pickle.load/loads(), or Java ObjectInputStream",
            "Joining user filenames onto base directories without resolving and checking relative_to(base_dir)",
        ],
        proper_fix="Use yaml.safe_load() or JSON schemas; canonicalize paths with resolve() and verify containment within the intended root directory.",
        verification_test="Test crafted payloads (YAML object tags, ../../etc/passwd) and assert safe rejection.",
    ),
    "secrets_tls": DefensivePlaybook(
        vuln_class="Exposed Secrets, Weak Crypto & TLS Bypass",
        cwes=("CWE-798", "CWE-321", "CWE-295", "CWE-328"),
        whitebox_signals=[
            "Hardcoded cloud keys, tokens, private keys, or DB connection strings with passwords",
            "verify=False, rejectUnauthorized: false, InsecureSkipVerify: true",
            "MD5/SHA-1 used for security digests or passwords",
        ],
        proper_fix="Load credentials from environment/secret managers, restore TLS verification, and use SHA-256+ or Argon2/bcrypt for passwords.",
        verification_test="Assert config loaders fail closed when secrets are missing and HTTP clients enforce valid TLS certificates.",
    ),
}


def playbook_for_cwe(cwe: Optional[str]) -> Optional[DefensivePlaybook]:
    """Look up the matching defensive playbook for a CWE identifier."""
    if not cwe:
        return None
    normalized = cwe.upper().strip()
    for playbook in PLAYBOOKS.values():
        if normalized in playbook.cwes:
            return playbook
    return None
