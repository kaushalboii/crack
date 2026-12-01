"""Hardcoded secret and credential scanner with automatic snippet redaction."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import List, Pattern

from appguard.analyzers.base import read_text_safely
from appguard.models import Finding, FixStrategy, ProjectProfile, ScanUnit, Severity


@dataclass(frozen=True)
class SecretRule:
    rule_id: str
    title: str
    pattern: Pattern[str]
    severity: Severity
    cwe: str = "CWE-798"


PLACEHOLDER_MARKERS = (
    "example",
    "sample",
    "placeholder",
    "changeme",
    "your_",
    "your-",
    "<your",
    "dummy",
    "test_only",
    "xxxxxx",
    "redacted",
)

SECRET_RULES: List[SecretRule] = [
    SecretRule(
        rule_id="SEC-AWS-KEY",
        title="Hardcoded AWS Access Key ID",
        pattern=re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        severity=Severity.CRITICAL,
    ),
    SecretRule(
        rule_id="SEC-GITHUB-TOKEN",
        title="Hardcoded GitHub Personal Access Token",
        pattern=re.compile(r"\b(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})\b"),
        severity=Severity.CRITICAL,
    ),
    SecretRule(
        rule_id="SEC-PRIVATE-KEY",
        title="Embedded Private Key Material",
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        severity=Severity.CRITICAL,
        cwe="CWE-321",
    ),
    SecretRule(
        rule_id="SEC-DB-URI-CREDS",
        title="Database Connection URI with Embedded Credentials",
        pattern=re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/]+:[^@\s]{4,}@[^\s/]+"),
        severity=Severity.HIGH,
    ),
    SecretRule(
        rule_id="SEC-GENERIC-SECRET",
        title="Potential Hardcoded Secret or API Key Assignment",
        pattern=re.compile(
            r"""(?i)\b(?:api_key|apikey|secret_key|client_secret|auth_token|jwt_secret|db_password)\b\s*[:=]\s*["']([A-Za-z0-9_\-./+=]{12,})["']"""
        ),
        severity=Severity.HIGH,
    ),
]


def _redact_match(line: str, match: re.Match[str]) -> str:
    secret_text = match.group(0)
    if len(secret_text) <= 8:
        masked = "***REDACTED***"
    else:
        masked = f"{secret_text[:4]}...***REDACTED***"
    return line.replace(secret_text, masked).strip()


def _looks_like_placeholder(text: str) -> bool:
    lowered = text.lower()
    return any(marker in lowered for marker in PLACEHOLDER_MARKERS)


class SecretAnalyzer:
    """Scans source and config files for accidental credential exposure."""

    name = "secrets"

    def analyze(self, profile: ProjectProfile, unit: ScanUnit, files: List[Path]) -> List[Finding]:
        root = Path(profile.root)
        findings: List[Finding] = []

        for file_path in files:
            lines = read_text_safely(file_path)
            if lines is None:
                continue

            rel_path = file_path.relative_to(root).as_posix()
            for idx, line in enumerate(lines, start=1):
                if "appguard:ignore" in line:
                    continue
                for rule in SECRET_RULES:
                    match = rule.pattern.search(line)
                    if not match:
                        continue
                    if _looks_like_placeholder(match.group(0)):
                        continue
                    findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            title=rule.title,
                            description="Credential or secret material appears hardcoded in repository files.",
                            severity=rule.severity,
                            file_path=rel_path,
                            line=idx,
                            analyzer=self.name,
                            cwe=rule.cwe,
                            snippet=_redact_match(line, match),
                            recommendation="Move secrets to environment variables or a dedicated secret manager, and rotate exposed credentials.",
                            fix_strategy=FixStrategy.MANUAL_REVIEW,
                            unit_name=unit.name,
                            confidence="high",
                        )
                    )
        return findings
