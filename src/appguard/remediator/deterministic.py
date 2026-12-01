"""Deterministic, zero-hallucination code remediations for unambiguous security bugs."""

from __future__ import annotations

import difflib
import re
from pathlib import Path
from typing import Callable, Dict, Optional, Tuple

from appguard.models import Finding, FixPatch
from appguard.sandbox import WorkspaceSandbox


def _fix_yaml_unsafe(line: str) -> Optional[str]:
    updated = re.sub(r"\byaml\.load\s*\(", "yaml.safe_load(", line)
    return updated if updated != line else None


def _fix_py_tls_verify(line: str) -> Optional[str]:
    updated = re.sub(r"\bverify\s*=\s*False\b", "verify=True", line)
    return updated if updated != line else None


def _fix_py_weak_hash(line: str) -> Optional[str]:
    updated = re.sub(r"\bhashlib\.(?:md5|sha1)\s*\(", "hashlib.sha256(", line)
    return updated if updated != line else None


def _fix_js_tls(line: str) -> Optional[str]:
    updated = re.sub(r"\brejectUnauthorized\s*:\s*false\b", "rejectUnauthorized: true", line)
    return updated if updated != line else None


def _fix_go_tls(line: str) -> Optional[str]:
    updated = re.sub(r"\bInsecureSkipVerify\s*:\s*true\b", "InsecureSkipVerify: false", line)
    return updated if updated != line else None


LINE_TRANSFORMERS: Dict[str, Tuple[str, Callable[[str], Optional[str]]]] = {
    "PY-YAML-UNSAFE": ("Replace yaml.load with yaml.safe_load", _fix_yaml_unsafe),
    "PY-TLS-VERIFY-FALSE": ("Enable TLS certificate verification (verify=True)", _fix_py_tls_verify),
    "PY-WEAK-HASH": ("Upgrade weak hash call to hashlib.sha256", _fix_py_weak_hash),
    "JS-TLS-DISABLED": ("Enable TLS verification (rejectUnauthorized: true)", _fix_js_tls),
    "GO-TLS-INSECURE": ("Enable TLS verification (InsecureSkipVerify: false)", _fix_go_tls),
}


class DeterministicRemediator:
    """Produces unified diffs for deterministic security fixes inside a sandboxed repo."""

    def supports(self, rule_id: str) -> bool:
        return rule_id in LINE_TRANSFORMERS

    def build_patch(self, sandbox: WorkspaceSandbox, finding: Finding) -> Optional[Tuple[FixPatch, str, str]]:
        """Return (FixPatch, original_text, updated_text) if a deterministic fix applies."""
        spec = LINE_TRANSFORMERS.get(finding.rule_id)
        if spec is None:
            return None

        description, transformer = spec
        file_path = sandbox.resolve_in_root(Path(finding.file_path))
        if not file_path.is_file():
            return None

        original_text = file_path.read_text(encoding="utf-8", errors="replace")
        lines = original_text.splitlines(keepends=True)
        idx = finding.line - 1
        if idx < 0 or idx >= len(lines):
            return None

        new_line = transformer(lines[idx])
        if new_line is None:
            return None

        updated_lines = list(lines)
        updated_lines[idx] = new_line
        updated_text = "".join(updated_lines)

        diff = "".join(
            difflib.unified_diff(
                lines,
                updated_lines,
                fromfile=f"a/{finding.file_path}",
                tofile=f"b/{finding.file_path}",
            )
        )
        patch = FixPatch(
            finding_fingerprint=finding.fingerprint,
            rule_id=finding.rule_id,
            file_path=finding.file_path,
            description=description,
            diff=diff,
            applied=False,
        )
        return patch, original_text, updated_text
