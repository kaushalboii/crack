"""Multi-language static analysis (AST for Python + pattern rules across stacks)."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Pattern, Set, Tuple

from appguard.analyzers.base import read_text_safely
from appguard.models import Finding, FixStrategy, ProjectProfile, ScanUnit, Severity


@dataclass(frozen=True)
class StaticRule:
    rule_id: str
    title: str
    description: str
    severity: Severity
    cwe: str
    extensions: Tuple[str, ...]
    pattern: Pattern[str]
    recommendation: str
    fix_strategy: FixStrategy = FixStrategy.AI_WITH_VERIFICATION
    skip_test_files: bool = False


STATIC_RULES: List[StaticRule] = [
    # --- JavaScript / TypeScript ---
    StaticRule(
        rule_id="JS-EVAL",
        title="Dynamic code execution via eval/new Function",
        description="eval() and new Function() execute arbitrary JavaScript and introduce code-injection risks.",
        severity=Severity.HIGH,
        cwe="CWE-94",
        extensions=(".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"),
        pattern=re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\()"),
        recommendation="Replace dynamic evaluation with JSON.parse() or structured logic.",
    ),
    StaticRule(
        rule_id="JS-CHILD-EXEC",
        title="Shell command execution via child_process.exec",
        description="exec()/execSync() spawns a shell and is vulnerable to command injection if input is not strictly constant.",
        severity=Severity.HIGH,
        cwe="CWE-78",
        extensions=(".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"),
        pattern=re.compile(r"\b(?:exec|execSync)\s*\("),
        recommendation="Use execFile() or spawn() with an explicit argument array and shell: false.",
    ),
    StaticRule(
        rule_id="JS-XSS-HTML",
        title="Direct HTML injection sink (innerHTML / dangerouslySetInnerHTML)",
        description="Writing unsanitized strings to HTML sinks can introduce Cross-Site Scripting (XSS).",
        severity=Severity.HIGH,
        cwe="CWE-79",
        extensions=(".js", ".jsx", ".ts", ".tsx"),
        pattern=re.compile(r"(?:\.innerHTML\s*=|dangerouslySetInnerHTML)"),
        recommendation="Use textContent/safe JSX rendering or sanitize HTML with DOMPurify before rendering.",
    ),
    StaticRule(
        rule_id="JS-TLS-DISABLED",
        title="TLS verification disabled (rejectUnauthorized: false)",
        description="Disabling rejectUnauthorized allows invalid or spoofed TLS certificates.",
        severity=Severity.HIGH,
        cwe="CWE-295",
        extensions=(".js", ".ts", ".mjs", ".cjs"),
        pattern=re.compile(r"\brejectUnauthorized\s*:\s*false\b"),
        recommendation="Set rejectUnauthorized: true and trust the proper CA certificate.",
        fix_strategy=FixStrategy.DETERMINISTIC,
    ),
    # --- Go ---
    StaticRule(
        rule_id="GO-TLS-INSECURE",
        title="TLS verification disabled (InsecureSkipVerify: true)",
        description="InsecureSkipVerify bypasses TLS certificate verification.",
        severity=Severity.HIGH,
        cwe="CWE-295",
        extensions=(".go",),
        pattern=re.compile(r"\bInsecureSkipVerify\s*:\s*true\b"),
        recommendation="Set InsecureSkipVerify: false and configure RootCAs properly.",
        fix_strategy=FixStrategy.DETERMINISTIC,
    ),
    StaticRule(
        rule_id="GO-SHELL-CMD",
        title="Shell invocation via exec.Command",
        description="Invoking sh -c via exec.Command increases command injection risk.",
        severity=Severity.MEDIUM,
        cwe="CWE-78",
        extensions=(".go",),
        pattern=re.compile(r"""exec\.Command\s*\(\s*["'](?:sh|bash)["']\s*,\s*["']-c["']"""),
        recommendation="Pass the binary and arguments directly to exec.Command without a shell wrapper.",
    ),
    # --- Rust ---
    StaticRule(
        rule_id="RS-UNSAFE-BLOCK",
        title="Unsafe Rust block requires memory-safety audit",
        description="unsafe blocks bypass Rust's compile-time memory safety guarantees.",
        severity=Severity.LOW,
        cwe="CWE-119",
        extensions=(".rs",),
        pattern=re.compile(r"\bunsafe\s*\{"),
        recommendation="Document safety invariants or replace with safe Rust abstractions.",
        skip_test_files=True,
    ),
    StaticRule(
        rule_id="RS-SHELL-CMD",
        title="Shell invocation via std::process::Command",
        description="Running sh -c inside Command::new can lead to command injection if args include user input.",
        severity=Severity.MEDIUM,
        cwe="CWE-78",
        extensions=(".rs",),
        pattern=re.compile(r"""Command::new\s*\(\s*["'](?:sh|bash)["']\s*\)"""),
        recommendation="Invoke the target executable directly via Command::new(bin).args([...]).",
    ),
    # --- GitHub Actions CI ---
    StaticRule(
        rule_id="CI-GHA-SCRIPT-INJECTION",
        title="GitHub Actions untrusted event context in run block",
        description="Interpolating github.event.* directly inside run scripts enables CI command injection.",
        severity=Severity.HIGH,
        cwe="CWE-78",
        extensions=(".yml", ".yaml"),
        pattern=re.compile(r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|head_commit)\."),
        recommendation="Pass untrusted values via step env variables and double-quote them in shell commands.",
    ),
]


def _is_test_file(rel_path: str) -> bool:
    lowered = rel_path.lower()
    return (
        "/tests/" in f"/{lowered}"
        or "/test/" in f"/{lowered}"
        or lowered.startswith("test_")
        or lowered.endswith(("_test.py", "_test.go", ".test.js", ".test.ts", ".spec.js", ".spec.ts"))
    )


def _call_name(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return None


def _kwarg(call: ast.Call, name: str) -> Optional[ast.AST]:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _is_true_const(node: Optional[ast.AST]) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _is_false_const(node: Optional[ast.AST]) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


class _PythonAstVisitor(ast.NodeVisitor):
    """AST-accurate Python vulnerability visitor (avoids string/comment false positives)."""

    def __init__(self, rel_path: str, lines: List[str], unit_name: str, analyzer_name: str) -> None:
        self.rel_path = rel_path
        self.lines = lines
        self.unit_name = unit_name
        self.analyzer_name = analyzer_name
        self.findings: List[Finding] = []

    def _add(
        self,
        node: ast.AST,
        rule_id: str,
        title: str,
        description: str,
        severity: Severity,
        cwe: str,
        recommendation: str,
        fix_strategy: FixStrategy = FixStrategy.AI_WITH_VERIFICATION,
    ) -> None:
        lineno = getattr(node, "lineno", 1)
        raw_line = self.lines[lineno - 1] if 0 < lineno <= len(self.lines) else ""
        if "appguard:ignore" in raw_line:
            return
        self.findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                description=description,
                severity=severity,
                file_path=self.rel_path,
                line=lineno,
                analyzer=self.analyzer_name,
                cwe=cwe,
                snippet=raw_line.strip()[:200],
                recommendation=recommendation,
                fix_strategy=fix_strategy,
                unit_name=self.unit_name,
                confidence="high",
            )
        )

    def visit_Call(self, node: ast.Call) -> None:
        name = _call_name(node.func) or ""

        if name in {"eval", "exec"}:
            self._add(
                node,
                "PY-EXEC-EVAL",
                "Dynamic code execution via eval/exec",
                "eval() and exec() execute arbitrary Python code and are unsafe on untrusted input.",
                Severity.HIGH,
                "CWE-94",
                "Use ast.literal_eval() for data literals or explicit dispatch tables.",
            )

        elif name in {"subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output", "subprocess.check_call"}:
            if _is_true_const(_kwarg(node, "shell")):
                self._add(
                    node,
                    "PY-SUBPROCESS-SHELL",
                    "Command execution with shell=True",
                    "Running subprocess with shell=True enables command injection if any argument includes user input.",
                    Severity.HIGH,
                    "CWE-78",
                    "Pass an argument list with shell=False instead of invoking a shell.",
                )

        elif name == "yaml.load":
            loader = _kwarg(node, "Loader")
            loader_name = _call_name(loader) if loader else ""
            if loader_name not in {"SafeLoader", "yaml.SafeLoader", "CSafeLoader", "yaml.CSafeLoader"}:
                self._add(
                    node,
                    "PY-YAML-UNSAFE",
                    "Unsafe yaml.load() call",
                    "yaml.load() without SafeLoader can instantiate arbitrary Python objects during deserialization.",
                    Severity.HIGH,
                    "CWE-502",
                    "Replace yaml.load(...) with yaml.safe_load(...).",
                    FixStrategy.DETERMINISTIC,
                )

        elif name in {"pickle.load", "pickle.loads"}:
            self._add(
                node,
                "PY-PICKLE-LOAD",
                "Untrusted deserialization with pickle",
                "pickle.load/loads can execute arbitrary code when fed untrusted bytes.",
                Severity.HIGH,
                "CWE-502",
                "Use JSON or another data-only serialization format for untrusted inputs.",
            )

        elif name.startswith("requests.") and _is_false_const(_kwarg(node, "verify")):
            self._add(
                node,
                "PY-TLS-VERIFY-FALSE",
                "TLS certificate verification disabled",
                "Setting verify=False disables TLS certificate checks and exposes traffic to MITM attacks.",
                Severity.HIGH,
                "CWE-295",
                "Remove verify=False or set verify=True / provide a valid CA bundle.",
                FixStrategy.DETERMINISTIC,
            )

        elif name in {"hashlib.md5", "hashlib.sha1"} and not _is_false_const(_kwarg(node, "usedforsecurity")):
            self._add(
                node,
                "PY-WEAK-HASH",
                "Weak cryptographic hash (MD5/SHA1)",
                "MD5 and SHA-1 are collision-vulnerable and unsuitable for passwords or integrity signatures.",
                Severity.MEDIUM,
                "CWE-328",
                "Use hashlib.sha256() for digests or argon2/bcrypt/scrypt for password hashing.",
                FixStrategy.DETERMINISTIC,
            )

        elif name.endswith(".execute") or name.endswith(".executemany") or name in {"execute", "executemany"}:
            if node.args and isinstance(node.args[0], ast.JoinedStr):
                self._add(
                    node,
                    "PY-SQL-FSTRING",
                    "Possible SQL injection via formatted query string",
                    "Interpolating variables into SQL f-strings risks SQL injection.",
                    Severity.CRITICAL,
                    "CWE-89",
                    "Use parameterized queries with bound placeholders instead of string interpolation.",
                )

        self.generic_visit(node)


class StaticRulesAnalyzer:
    """Scans source, CI, and container files for common vulnerabilities and misconfigurations."""

    name = "static_rules"

    def analyze(self, profile: ProjectProfile, unit: ScanUnit, files: List[Path]) -> List[Finding]:
        root = Path(profile.root)
        findings: List[Finding] = []
        seen: Set[str] = set()

        for file_path in files:
            lines = read_text_safely(file_path)
            if lines is None:
                continue

            rel_path = file_path.relative_to(root).as_posix()
            ext = file_path.suffix.lower()
            is_test = _is_test_file(rel_path)

            if file_path.name == "Dockerfile" or file_path.name.startswith("Dockerfile."):
                for f in self._check_dockerfile(rel_path, lines, unit.name):
                    if f.fingerprint not in seen:
                        seen.add(f.fingerprint)
                        findings.append(f)
                continue

            if ext == ".py":
                for f in self._analyze_python_ast(rel_path, lines, unit.name):
                    if f.fingerprint not in seen:
                        seen.add(f.fingerprint)
                        findings.append(f)
                continue

            is_gha = rel_path.startswith(".github/workflows/")

            for rule in STATIC_RULES:
                if rule.rule_id.startswith("CI-GHA") and not is_gha:
                    continue
                if ext not in rule.extensions:
                    continue
                if rule.skip_test_files and is_test:
                    continue

                for idx, line in enumerate(lines, start=1):
                    if "appguard:ignore" in line:
                        continue
                    if rule.pattern.search(line):
                        finding = Finding(
                            rule_id=rule.rule_id,
                            title=rule.title,
                            description=rule.description,
                            severity=rule.severity,
                            file_path=rel_path,
                            line=idx,
                            analyzer=self.name,
                            cwe=rule.cwe,
                            snippet=line.strip()[:200],
                            recommendation=rule.recommendation,
                            fix_strategy=rule.fix_strategy,
                            unit_name=unit.name,
                            confidence="medium",
                        )
                        if finding.fingerprint not in seen:
                            seen.add(finding.fingerprint)
                            findings.append(finding)

        return findings

    def _analyze_python_ast(self, rel_path: str, lines: List[str], unit_name: str) -> List[Finding]:
        source = "\n".join(lines)
        try:
            tree = ast.parse(source, filename=rel_path)
        except SyntaxError:
            return []
        visitor = _PythonAstVisitor(rel_path, lines, unit_name, self.name)
        visitor.visit(tree)
        return visitor.findings

    def _check_dockerfile(self, rel_path: str, lines: List[str], unit_name: str) -> List[Finding]:
        results: List[Finding] = []
        has_non_root_user = False

        for idx, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            if stripped.upper().startswith("FROM ") and ":latest" in stripped.lower():
                results.append(
                    Finding(
                        rule_id="DOCKER-UNPINNED-LATEST",
                        title="Dockerfile uses unpinned :latest base image",
                        description="Using :latest breaks reproducible builds and can pull unexpected breaking or vulnerable images.",
                        severity=Severity.MEDIUM,
                        file_path=rel_path,
                        line=idx,
                        analyzer=self.name,
                        cwe="CWE-829",
                        snippet=stripped[:200],
                        recommendation="Pin base images to an explicit version tag or immutable SHA256 digest.",
                        unit_name=unit_name,
                        confidence="high",
                    )
                )

            if stripped.upper().startswith("USER "):
                user_val = stripped[5:].strip().lower()
                if user_val not in {"root", "0"}:
                    has_non_root_user = True

        if not has_non_root_user and lines:
            results.append(
                Finding(
                    rule_id="DOCKER-ROOT-USER",
                    title="Dockerfile does not switch to a non-root USER",
                    description="Containers running as root increase blast radius if an application vulnerability is exploited.",
                    severity=Severity.MEDIUM,
                    file_path=rel_path,
                    line=1,
                    analyzer=self.name,
                    cwe="CWE-250",
                    snippet=lines[0].strip()[:200],
                    recommendation="Create and switch to a non-root user (e.g., USER appuser) before ENTRYPOINT/CMD.",
                    unit_name=unit_name,
                    confidence="high",
                )
            )

        return results
