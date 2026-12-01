---
name: crack-injection
description: >-
  Audit playbook for SQL injection, OS command injection, SSTI, XXE, and DOM/stored XSS.
  Use when reviewing database queries, subprocess calls, template rendering, XML parsers, or HTML sinks.
---

# Injection Audit Playbook (SQLi / Command / SSTI / XXE / XSS)

Patterns: `sqli-orm-raw`, `cmd-injection`, `ssti-template`, `xxe-xml-parser`, `xss-stored-dom`.

## White-Box Checklist

1. **SQLi (CWE-89):** Flag f-strings, `%`, or concatenation in `execute()`, `text()`, `raw()`, and dynamic `ORDER BY` / column names. Require bound parameters and explicit column allowlist maps.
2. **Command Injection (CWE-78/88):** Flag `shell=True`, `os.system`, `child_process.exec`. Require `shell=False` argument lists with `--` before user positional arguments.
3. **SSTI (CWE-1336):** Flag `Template(user_input)` / `render_template_string`. Require static templates or `SandboxedEnvironment`.
4. **XXE (CWE-611):** Flag `xml.etree`, `lxml`, or SAML/SVG XML parsers without `defusedxml` or `resolve_entities=False`.
5. **XSS (CWE-79):** Flag `dangerouslySetInnerHTML`, `v-html`, `innerHTML`, `|safe`, and unvalidated `href`/`src` accepting `javascript:` URLs.
6. **Verification Test:** Pass metacharacters (`' OR 1=1--`, `; id`, `{{7*7}}`, `<!ENTITY>`, `<img onerror=...>`) in unit tests and assert safe literal handling or rejection.
