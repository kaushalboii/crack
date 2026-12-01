"""White-box API endpoint and attack-surface mapper across frameworks."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Pattern, Tuple

from appguard.analyzers.base import read_text_safely
from appguard.analyzers.static_rules import _is_test_file
from appguard.models import Finding, FixStrategy, ProjectProfile, ScanUnit, Severity


@dataclass(frozen=True)
class EndpointEntry:
    method: str
    path: str
    file_path: str
    line: int
    framework: str


ROUTE_PATTERNS: List[Tuple[Tuple[str, ...], str, Pattern[str]]] = [
    (
        (".py",),
        "python-web",
        re.compile(r"""@(?:app|router|bp|api)\.(get|post|put|patch|delete|route)\s*\(\s*["']([^"']+)["']""", re.IGNORECASE),
    ),
    (
        (".js", ".ts", ".mjs", ".cjs"),
        "node-web",
        re.compile(r"""\b(?:app|router|fastify)\.(get|post|put|patch|delete)\s*\(\s*["']([^"']+)["']""", re.IGNORECASE),
    ),
    (
        (".go",),
        "go-web",
        re.compile(r"""\.(GET|POST|PUT|PATCH|DELETE|HandleFunc)\s*\(\s*["']([^"']+)["']"""),
    ),
    (
        (".rs",),
        "rust-web",
        re.compile(r"""(?:#\[(get|post|put|patch|delete)|\.route)\s*\(\s*["']([^"']+)["']""", re.IGNORECASE),
    ),
]

AUTH_MARKERS = re.compile(
    r"\b(?:auth|jwt|session|token|current_user|login_required|permission|authorize|Depends|bearer|api_key)\b",
    re.IGNORECASE,
)

OUTBOUND_HTTP_IN_HANDLER = re.compile(
    r"\b(?:requests\.(?:get|post|request)|httpx\.(?:get|post|AsyncClient)|fetch|axios\.(?:get|post)|http\.Get)\s*\("
)
USER_URL_VAR = re.compile(r"\b(?:url|target_url|callback|webhook|redirect_uri|endpoint)\b", re.IGNORECASE)
URL_ALLOWLIST_GUARD = re.compile(r"\b(?:allowlist|whitelist|allowed_hosts|ipaddress|is_private|urlparse)\b", re.IGNORECASE)


class AttackSurfaceAnalyzer:
    """Maps API routes and flags exposed endpoints missing auth guards or URL validation."""

    name = "attack_surface"

    def discover_endpoints(self, profile: ProjectProfile, files: List[Path]) -> List[EndpointEntry]:
        root = Path(profile.root)
        endpoints: List[EndpointEntry] = []

        for file_path in files:
            ext = file_path.suffix.lower()
            rel_path = file_path.relative_to(root).as_posix()
            if _is_test_file(rel_path):
                continue

            # Next.js App Router API routes
            if file_path.name in {"route.ts", "route.js"} and "/api/" in f"/{rel_path}":
                endpoints.append(
                    EndpointEntry(method="HTTP", path=rel_path, file_path=rel_path, line=1, framework="nextjs")
                )

            lines = read_text_safely(file_path)
            if lines is None:
                continue

            for exts, framework, pattern in ROUTE_PATTERNS:
                if ext not in exts:
                    continue
                for idx, line in enumerate(lines, start=1):
                    match = pattern.search(line)
                    if match:
                        method = match.group(1).upper()
                        route_path = match.group(2)
                        endpoints.append(
                            EndpointEntry(
                                method=method,
                                path=route_path,
                                file_path=rel_path,
                                line=idx,
                                framework=framework,
                            )
                        )
        return endpoints

    def analyze(self, profile: ProjectProfile, unit: ScanUnit, files: List[Path]) -> List[Finding]:
        root = Path(profile.root)
        findings: List[Finding] = []
        endpoints = self.discover_endpoints(profile, files)
        by_file: Dict[str, List[EndpointEntry]] = {}
        for ep in endpoints:
            by_file.setdefault(ep.file_path, []).append(ep)

        for rel_path, file_endpoints in by_file.items():
            file_path = root / rel_path
            lines = read_text_safely(file_path)
            if lines is None:
                continue
            full_text = "\n".join(lines)

            has_auth_marker = bool(AUTH_MARKERS.search(full_text))
            mutating = [
                ep for ep in file_endpoints
                if ep.method in {"POST", "PUT", "PATCH", "DELETE"}
                and not any(pub in ep.path.lower() for pub in ("login", "signin", "signup", "register", "health", "webhook"))
            ]

            if mutating and not has_auth_marker:
                first = mutating[0]
                findings.append(
                    Finding(
                        rule_id="SURFACE-MUTATING-NO-AUTH",
                        title=f"State-changing endpoint ({first.method} {first.path}) has no visible auth guard",
                        description="Mutating API route file contains no obvious authentication or authorization dependency/middleware.",
                        severity=Severity.MEDIUM,
                        file_path=rel_path,
                        line=first.line,
                        analyzer=self.name,
                        cwe="CWE-862",
                        snippet=f"{first.method} {first.path}",
                        recommendation="Verify authentication and object-ownership authorization middleware is enforced on this route.",
                        fix_strategy=FixStrategy.AI_WITH_VERIFICATION,
                        unit_name=unit.name,
                        confidence="medium",
                    )
                )

            if OUTBOUND_HTTP_IN_HANDLER.search(full_text) and USER_URL_VAR.search(full_text) and not URL_ALLOWLIST_GUARD.search(full_text):
                for idx, line in enumerate(lines, start=1):
                    if OUTBOUND_HTTP_IN_HANDLER.search(line) and USER_URL_VAR.search(line):
                        findings.append(
                            Finding(
                                rule_id="SURFACE-SSRF-RISK",
                                title="Potential SSRF in API handler outbound request",
                                description="Route handler makes an outbound HTTP call with a URL-like variable without visible scheme/host allowlist or private-IP checks.",
                                severity=Severity.HIGH,
                                file_path=rel_path,
                                line=idx,
                                analyzer=self.name,
                                cwe="CWE-918",
                                snippet=line.strip()[:200],
                                recommendation="Enforce HTTPS scheme, explicit host allowlist, and block private/loopback/link-local IP ranges.",
                                fix_strategy=FixStrategy.AI_WITH_VERIFICATION,
                                unit_name=unit.name,
                                confidence="medium",
                            )
                        )
                        break

        return findings
