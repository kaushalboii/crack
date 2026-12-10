"""Professional report generator exporting assessment data to JSON, CSV, HTML, and PDF."""

from __future__ import annotations

import csv
import html
import io
import json
from datetime import datetime, timezone
from typing import List

from app.models import Assessment, Asset, Finding


# ─── Compliance Frameworks ───

COMPLIANCE_MATRIX = {
    "OWASP_TOP_10_2021": {
        "A01:2021 – Broken Access Control": ["access-control", "authorization", "privilege-escalation", "idor", "path-traversal"],
        "A02:2021 – Cryptographic Failures": ["tls", "ssl", "certificate", "encryption", "hashing", "weak-crypto"],
        "A03:2021 – Injection": ["sql-injection", "nosql-injection", "command-injection", "ldap-injection", "xpath-injection"],
        "A04:2021 – Insecure Design": ["insecure-design", "missing-auth", "missing-rate-limit", "business-logic"],
        "A05:2021 – Security Misconfiguration": ["misconfiguration", "default-credentials", "exposed-admin", "debug-enabled", "directory-listing"],
        "A06:2021 – Vulnerable and Outdated Components": ["outdated", "cve", "vulnerable-component", "dependency"],
        "A07:2021 – Identification and Authentication Failures": ["auth-bypass", "weak-password", "session-fixation", "credential-stuffing", "mfa"],
        "A08:2021 – Software and Data Integrity Failures": ["supply-chain", "integrity", "deserialization", "ci-cd"],
        "A09:2021 – Security Logging and Monitoring Failures": ["logging", "monitoring", "audit", "alerting"],
        "A10:2021 – Server-Side Request Forgery": ["ssrf", "server-side-request-forgery"],
    },
    "NIST_800_53": {
        "AC – Access Control": ["access-control", "authorization", "privilege-escalation", "least-privilege"],
        "AU – Audit and Accountability": ["logging", "audit", "monitoring", "audit-trail"],
        "CM – Configuration Management": ["misconfiguration", "baseline", "configuration-drift"],
        "IA – Identification and Authentication": ["auth", "mfa", "password", "session", "credential"],
        "SC – System and Communications Protection": ["tls", "encryption", "network-segmentation", "boundary-protection"],
        "SI – System and Information Integrity": ["integrity", "malware", "vulnerability-scanning", "patch-management"],
    },
    "ISO_27001": {
        "A.5 – Information Security Policies": ["policy", "governance"],
        "A.6 – Organization of Information Security": ["roles", "responsibilities", "segregation"],
        "A.8 – Asset Management": ["inventory", "classification", "handling"],
        "A.9 – Access Control": ["access-control", "privilege", "authentication"],
        "A.10 – Cryptography": ["encryption", "key-management", "certificate"],
        "A.12 – Operations Security": ["logging", "monitoring", "backup", "vulnerability-management"],
        "A.13 – Communications Security": ["network", "transfer", "email"],
        "A.14 – System Acquisition, Development and Maintenance": ["sdlc", "secure-coding", "testing"],
        "A.16 – Information Security Incident Management": ["incident-response", "reporting"],
        "A.18 – Compliance": ["compliance", "audit", "review"],
    },
    "PCI_DSS_4_0": {
        "Requirement 1 – Firewall Configuration": ["firewall", "network-segmentation", "dmz"],
        "Requirement 2 – Default Passwords": ["default-credentials", "hardcoded-secrets"],
        "Requirement 3 – Stored Cardholder Data": ["data-protection", "encryption-at-rest", "data-retention"],
        "Requirement 4 – Encrypted Transmission": ["tls", "encryption-in-transit", "certificate"],
        "Requirement 5 – Anti-Virus": ["malware", "antivirus"],
        "Requirement 6 – Secure Systems": ["patch-management", "secure-coding", "vulnerability-scanning"],
        "Requirement 7 – Access Control": ["access-control", "need-to-know", "least-privilege"],
        "Requirement 8 – Authentication": ["auth", "mfa", "password-policy", "session"],
        "Requirement 10 – Logging": ["logging", "audit", "log-retention", "log-review"],
        "Requirement 11 – Testing": ["penetration-testing", "vulnerability-scanning", "ids"],
        "Requirement 12 – Policy": ["policy", "incident-response", "risk-assessment"],
    },
}


def _map_findings_to_compliance(findings: List[Finding]) -> dict:
    """Map findings to compliance framework controls."""
    mapped = {}
    for framework, controls in COMPLIANCE_MATRIX.items():
        mapped[framework] = {}
        for control_name, keywords in controls.items():
            matched_findings = []
            for f in findings:
                finding_text = f"{f.title} {f.category} {f.cwe or ''} {f.technical_explanation}".lower()
                if any(kw.lower() in finding_text for kw in keywords):
                    matched_findings.append({
                        "id": f.id,
                        "title": f.title,
                        "severity": f.severity,
                        "status": f.validation_status,
                    })
            mapped[framework][control_name] = {
                "compliant": len(matched_findings) == 0,
                "findings": matched_findings,
                "finding_count": len(matched_findings),
            }
    return mapped


def _calculate_risk_summary(findings: List[Finding]) -> dict:
    """Calculate risk summary statistics."""
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev = f.severity.lower()
        if sev in counts:
            counts[sev] += 1
    total = sum(counts.values())
    risk_score = 0
    if total > 0:
        risk_score = round(
            (counts["critical"] * 10 + counts["high"] * 7 + counts["medium"] * 4 + counts["low"] * 1) / total * 10
        )
    return {
        "total": total,
        "by_severity": counts,
        "risk_score": min(max(risk_score, 0), 100),
        "highest_severity": next((s for s in severity_order if counts[s] > 0), "none"),
    }


def _generate_executive_summary(assessment: Assessment, asset: Asset, findings: List[Finding]) -> str:
    """Generate executive summary text."""
    risk_summary = _calculate_risk_summary(findings)
    total = risk_summary["total"]

    if total == 0:
        return (
            f"The security assessment of <strong>{html.escape(asset.name)}</strong> "
            f"({html.escape(asset.target)}) completed on {assessment.completed_at.strftime('%B %d, %Y') if assessment.completed_at else 'recently'} "
            f"revealed <strong>no security findings</strong>. The asset demonstrates a strong security posture "
            f"with no identified vulnerabilities at this time."
        )

    critical_high = risk_summary["by_severity"]["critical"] + risk_summary["by_severity"]["high"]

    if critical_high > 0:
        risk_level = "HIGH"
        risk_desc = "immediate attention required"
    elif risk_summary["by_severity"]["medium"] > 0:
        risk_level = "MODERATE"
        risk_desc = "remediation recommended within 30 days"
    else:
        risk_level = "LOW"
        risk_desc = "remediation recommended within 90 days"

    return (
        f"The security assessment of <strong>{html.escape(asset.name)}</strong> "
        f"({html.escape(asset.target)}) completed on {assessment.completed_at.strftime('%B %d, %Y') if assessment.completed_at else 'recently'} "
        f"identified <strong>{total} findings</strong> across the attack surface. "
        f"Overall risk level: <strong>{risk_level}</strong> — {risk_desc}. "
        f"Critical/High: {critical_high}, Medium: {risk_summary['by_severity']['medium']}, "
        f"Low/Informational: {risk_summary['by_severity']['low'] + risk_summary['by_severity']['info']}."
    )


def _get_severity_badge_class(severity: str) -> str:
    """Get CSS class for severity badge."""
    return {
        "critical": "badge-critical",
        "high": "badge-high",
        "medium": "badge-medium",
        "low": "badge-low",
        "info": "badge-info",
    }.get(severity.lower(), "badge-info")


def _get_status_badge_class(status: str) -> str:
    """Get CSS class for status badge."""
    status_lower = status.lower().replace(" ", "-")
    return {
        "confirmed": "badge-confirmed",
        "high-confidence": "badge-high-confidence",
        "potential": "badge-potential",
        "informational": "badge-informational",
        "false-positive": "badge-false-positive",
        "not-validated": "badge-not-validated",
        "open": "badge-open",
        "in-progress": "badge-in-progress",
        "fixed": "badge-fixed",
        "verified": "badge-verified",
        "accepted-risk": "badge-accepted-risk",
    }.get(status_lower, "badge-default")


def render_report(assessment: Assessment, asset: Asset, findings: List[Finding], fmt: str) -> str:
    """Render persisted assessment findings into json, csv, html, or pdf."""
    if fmt == "json":
        payload = {
            "assessment_id": assessment.id,
            "assessment_type": assessment.assessment_type,
            "status": assessment.status,
            "asset": {
                "id": asset.id,
                "name": asset.name,
                "target": asset.target,
                "environment": asset.environment,
                "security_score": asset.security_score,
                "risk_level": asset.risk_level,
            },
            "summary": assessment.summary,
            "findings": [
                {
                    "id": f.id,
                    "title": f.title,
                    "category": f.category,
                    "severity": f.severity,
                    "confidence": f.confidence,
                    "validation_status": f.validation_status,
                    "remediation_status": f.remediation_status,
                    "affected_component": f.affected_component,
                    "cwe": f.cwe,
                    "technical_explanation": f.technical_explanation,
                    "reproducible_observation": f.reproducible_observation,
                    "remediation_instructions": f.remediation_instructions,
                    "compliance": {
                        "owasp_asvs": f.owasp_asvs,
                        "nist_800_53": f.nist_800_53,
                        "pci_dss": f.pci_dss,
                    },
                    "evidence": [
                        {"type": e.evidence_type, "label": e.label, "data": e.data}
                        for e in f.evidence_items
                    ],
                }
                for f in findings
            ],
        }
        return json.dumps(payload, indent=2)

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "id",
                "severity",
                "validation_status",
                "remediation_status",
                "category",
                "cwe",
                "title",
                "affected_component",
                "remediation_instructions",
                "owasp_asvs",
                "nist_800_53",
                "pci_dss",
            ]
        )
        for f in findings:
            writer.writerow(
                [
                    f.id,
                    f.severity,
                    f.validation_status,
                    f.remediation_status,
                    f.category,
                    f.cwe or "",
                    f.title,
                    f.affected_component,
                    f.remediation_instructions,
                    "; ".join(f.owasp_asvs) if f.owasp_asvs else "",
                    "; ".join(f.nist_800_53) if f.nist_800_53 else "",
                    "; ".join(f.pci_dss) if f.pci_dss else "",
                ]
            )
        return buf.getvalue()

    # Compute data for HTML/PDF
    risk_summary = _calculate_risk_summary(findings)
    compliance_matrix = _map_findings_to_compliance(findings)
    executive_summary = _generate_executive_summary(assessment, asset, findings)
    generated_at = datetime.now(timezone.utc).strftime("%B %d, %Y at %H:%M UTC")

    # Sort findings by severity
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    sorted_findings = sorted(findings, key=lambda f: severity_order.get(f.severity.lower(), 5))

    # Build findings table rows
    findings_rows = ""
    for f in sorted_findings:
        severity_class = _get_severity_badge_class(f.severity)
        validation_class = _get_status_badge_class(f.validation_status)
        remediation_class = _get_status_badge_class(f.remediation_status)

        evidence_html = ""
        if f.evidence_items:
            evidence_html = "<details><summary>Evidence</summary><ul>"
            for e in f.evidence_items:
                evidence_html += f"<li><strong>{html.escape(e.label)}</strong> ({html.escape(e.evidence_type)})<br><pre>{html.escape(json.dumps(e.data, indent=2))}</pre></li>"
            evidence_html += "</ul></details>"

        compliance_badges = []
        if f.owasp_asvs:
            compliance_badges.append(f"ASVS: {html.escape(', '.join(f.owasp_asvs))}")
        if f.nist_800_53:
            compliance_badges.append(f"NIST: {html.escape(', '.join(f.nist_800_53))}")
        if f.pci_dss:
            compliance_badges.append(f"PCI: {html.escape(', '.join(f.pci_dss))}")
        compliance_cell = "<br>".join(compliance_badges) if compliance_badges else "—"

        findings_rows += f"""
        <tr>
            <td><span class="badge {severity_class}">{html.escape(f.severity.upper())}</span></td>
            <td><span class="badge {validation_class}">{html.escape(f.validation_status)}</span></td>
            <td><span class="badge {remediation_class}">{html.escape(f.remediation_status)}</span></td>
            <td>
                <strong>{html.escape(f.title)}</strong><br>
                <small class="component">{html.escape(f.affected_component)}</small>
                {f'<br><small class="cwe">CWE-{html.escape(f.cwe)}</small>' if f.cwe else ''}
            </td>
            <td>{html.escape(f.reproducible_observation)}</td>
            <td>{html.escape(f.remediation_instructions)}</td>
            <td><small>{compliance_cell}</small></td>
            <td>{evidence_html}</td>
        </tr>
        """

    if not findings_rows:
        findings_rows = '<tr><td colspan="8">No findings recorded during this assessment.</td></tr>'

    # Build compliance matrix HTML
    compliance_html = ""
    for framework, controls in compliance_matrix.items():
        framework_name = framework.replace("_", " ")
        compliance_html += f'<h3 class="compliance-framework">{html.escape(framework_name)}</h3>'
        compliance_html += '<table class="compliance-table"><thead><tr><th>Control</th><th>Status</th><th>Findings</th></tr></thead><tbody>'
        for control_name, data in controls.items():
            status_class = "compliant" if data["compliant"] else "non-compliant"
            status_text = "Compliant" if data["compliant"] else "Non-Compliant"
            findings_list = ""
            if data["findings"]:
                findings_list = "<ul>"
                for mf in data["findings"][:3]:  # Limit to 3 findings per control
                    findings_list += f'<li><span class="badge {_get_severity_badge_class(mf["severity"])}">{mf["severity"].upper()}</span> {html.escape(mf["title"])}</li>'
                if len(data["findings"]) > 3:
                    findings_list += f'<li>+{len(data["findings"]) - 3} more...</li>'
                findings_list += "</ul>"
            else:
                findings_list = "—"
            compliance_html += f'<tr><td>{html.escape(control_name)}</td><td><span class="badge {status_class}">{status_text}</span></td><td>{findings_list}</td></tr>'
        compliance_html += '</tbody></table>'

    # HTML Report (professional, print-to-PDF ready)
    html_report = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>CRACK Security Lab Report — {html.escape(asset.name)}</title>
  <style>
    @page {{
      size: A4;
      margin: 2cm 1.5cm;
      @top-center {{
        content: "CRACK Security Lab — Confidential";
        font-size: 8pt;
        color: #64748b;
      }}
      @bottom-center {{
        content: "Page " counter(page) " of " counter(pages);
        font-size: 8pt;
        color: #64748b;
      }}
    }}

    * {{ box-sizing: border-box; }}

    body {{
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
      margin: 0;
      padding: 24px;
      color: #0f172a;
      line-height: 1.6;
      font-size: 11pt;
    }}

    /* Header */
    .report-header {{
      border-bottom: 3px solid #0f172a;
      padding-bottom: 24px;
      margin-bottom: 32px;
    }}

    .report-title {{
      font-size: 28pt;
      font-weight: 700;
      margin: 0 0 8px 0;
      color: #0f172a;
    }}

    .report-subtitle {{
      font-size: 13pt;
      color: #475569;
      margin: 0;
    }}

    .report-meta {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 16px;
      margin-top: 24px;
      padding: 16px;
      background: #f8fafc;
      border-radius: 8px;
      border: 1px solid #e2e8f0;
    }}

    .meta-item {{
      display: flex;
      flex-direction: column;
    }}

    .meta-label {{
      font-size: 9pt;
      text-transform: uppercase;
      letter-spacing: 0.5px;
      color: #64748b;
      font-weight: 600;
    }}

    .meta-value {{
      font-size: 11pt;
      color: #0f172a;
      font-weight: 500;
    }}

    /* Risk Score Card */
    .risk-score-card {{
      display: inline-flex;
      align-items: center;
      gap: 16px;
      padding: 16px 24px;
      background: #f8fafc;
      border-radius: 12px;
      border: 1px solid #e2e8f0;
      margin-top: 16px;
    }}

    .risk-score-circle {{
      width: 64px;
      height: 64px;
      border-radius: 50%;
      display: flex;
      align-items: center;
      justify-content: center;
      font-size: 20pt;
      font-weight: 700;
      color: white;
    }}

    .risk-score-circle.critical {{ background: linear-gradient(135deg, #dc2626, #991b1b); }}
    .risk-score-circle.high {{ background: linear-gradient(135deg, #ea580c, #c2410c); }}
    .risk-score-circle.medium {{ background: linear-gradient(135deg, #ca8a04, #a16207); }}
    .risk-score-circle.low {{ background: linear-gradient(135deg, #16a34a, #15803d); }}
    .risk-score-circle.info {{ background: linear-gradient(135deg, #2563eb, #1d4ed8); }}

    .risk-score-info h3 {{ margin: 0 0 4px 0; font-size: 11pt; color: #475569; }}
    .risk-score-info p {{ margin: 0; font-size: 14pt; font-weight: 700; color: #0f172a; }}

    /* Section Headers */
    .section {{
      margin-bottom: 40px;
      page-break-inside: avoid;
    }}

    .section-title {{
      font-size: 16pt;
      font-weight: 600;
      color: #0f172a;
      border-bottom: 2px solid #e2e8f0;
      padding-bottom: 8px;
      margin-bottom: 20px;
    }}

    .section-title::before {{
      content: "";
      display: inline-block;
      width: 4px;
      height: 24px;
      background: #2563eb;
      margin-right: 12px;
      vertical-align: middle;
      border-radius: 2px;
    }}

    /* Executive Summary */
    .executive-summary {{
      background: #f8fafc;
      border-left: 4px solid #2563eb;
      padding: 24px;
      border-radius: 0 8px 8px 0;
      font-size: 11.5pt;
      line-height: 1.7;
    }}

    .executive-summary strong {{
      color: #0f172a;
    }}

    /* Tables */
    table {{
      width: 100%;
      border-collapse: collapse;
      margin-top: 12px;
      font-size: 9.5pt;
    }}

    th, td {{
      border: 1px solid #e2e8f0;
      padding: 10px 12px;
      text-align: left;
      vertical-align: top;
    }}

    th {{
      background: #0f172a;
      color: #f8fafc;
      font-weight: 600;
      font-size: 9pt;
      text-transform: uppercase;
      letter-spacing: 0.3px;
    }}

    tr:nth-child(even) td {{
      background: #f8fafc;
    }}

    tr:hover td {{
      background: #f1f5f9;
    }}

    /* Badges */
    .badge {{
      display: inline-block;
      padding: 2px 8px;
      border-radius: 9999px;
      font-size: 7.5pt;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.3px;
      white-space: nowrap;
    }}

    .badge-critical {{ background: #fef2f2; color: #991b1b; }}
    .badge-high {{ background: #fff7ed; color: #c2410c; }}
    .badge-medium {{ background: #fefce8; color: #a16207; }}
    .badge-low {{ background: #f0fdf4; color: #166534; }}
    .badge-info {{ background: #eff6ff; color: #1e40af; }}

    .badge-confirmed {{ background: #fef2f2; color: #991b1b; }}
    .badge-high-confidence {{ background: #fff7ed; color: #c2410c; }}
    .badge-potential {{ background: #fefce8; color: #a16207; }}
    .badge-informational {{ background: #eff6ff; color: #1e40af; }}
    .badge-false-positive {{ background: #f3f4f6; color: #374151; }}
    .badge-not-validated {{ background: #fafafa; color: #525252; }}

    .badge-open {{ background: #fef2f2; color: #991b1b; }}
    .badge-in-progress {{ background: #fff7ed; color: #c2410c; }}
    .badge-fixed {{ background: #f0fdf4; color: #166534; }}
    .badge-verified {{ background: #eff6ff; color: #1e40af; }}
    .badge-accepted-risk {{ background: #f3f4f6; color: #374151; }}
    .badge-default {{ background: #f1f5f9; color: #475569; }}

    .compliant {{ background: #f0fdf4; color: #166534; }}
    .non-compliant {{ background: #fef2f2; color: #991b1b; }}

    /* Compliance Table */
    .compliance-framework {{
      font-size: 12pt;
      font-weight: 600;
      color: #0f172a;
      margin-top: 24px;
      margin-bottom: 12px;
      padding-bottom: 4px;
      border-bottom: 1px solid #e2e8f0;
    }}

    .compliance-table th {{
      background: #1e293b;
    }}

    .compliance-table td {{
      font-size: 9pt;
    }}

    /* Component and CWE */
    .component {{
      color: #64748b;
      font-family: 'SF Mono', 'Fira Code', monospace;
    }}

    .cwe {{
      color: #2563eb;
    }}

    /* Evidence */
    details {{
      margin-top: 8px;
    }}

    details summary {{
      cursor: pointer;
      font-weight: 600;
      color: #2563eb;
      font-size: 9pt;
    }}

    details pre {{
      background: #0f172a;
      color: #e2e8f0;
      padding: 12px;
      border-radius: 6px;
      font-size: 7.5pt;
      overflow-x: auto;
      margin: 8px 0 0 0;
      white-space: pre-wrap;
      word-wrap: break-word;
    }}

    /* Severity Summary Cards */
    .severity-summary {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(100px, 1fr));
      gap: 12px;
      margin-bottom: 24px;
    }}

    .severity-card {{
      padding: 16px;
      border-radius: 8px;
      text-align: center;
      border: 1px solid #e2e8f0;
    }}

    .severity-card.critical {{ border-color: #fecaca; background: #fef2f2; }}
    .severity-card.high {{ border-color: #fed7aa; background: #fff7ed; }}
    .severity-card.medium {{ border-color: #fef08a; background: #fefce8; }}
    .severity-card.low {{ border-color: #bbf7d0; background: #f0fdf4; }}
    .severity-card.info {{ border-color: #bfdbfe; background: #eff6ff; }}

    .severity-count {{
      font-size: 24pt;
      font-weight: 700;
      line-height: 1;
    }}

    .severity-card.critical .severity-count {{ color: #991b1b; }}
    .severity-card.high .severity-count {{ color: #c2410c; }}
    .severity-card.medium .severity-count {{ color: #a16207; }}
    .severity-card.low .severity-count {{ color: #166534; }}
    .severity-card.info .severity-count {{ color: #1e40af; }}

    .severity-label {{
      font-size: 8pt;
      text-transform: uppercase;
      letter-spacing: 0.5px;
      color: #64748b;
      margin-top: 4px;
    }}

    /* Footer */
    .report-footer {{
      margin-top: 48px;
      padding-top: 24px;
      border-top: 1px solid #e2e8f0;
      font-size: 9pt;
      color: #64748b;
      text-align: center;
    }}

    .confidential-notice {{
      background: #fef2f2;
      border: 1px solid #fecaca;
      border-radius: 8px;
      padding: 16px;
      margin-top: 24px;
      text-align: center;
      font-weight: 600;
      color: #991b1b;
    }}

    /* Print styles */
    @media print {{
      body {{ padding: 0; }}
      .report-header {{ page-break-after: avoid; }}
      .section {{ page-break-inside: avoid; }}
      table {{ page-break-inside: auto; }}
      tr {{ page-break-inside: avoid; page-break-after: auto; }}
      thead {{ display: table-header-group; }}
      .no-print {{ display: none; }}
    }}
  </style>
</head>
<body>
  <div class="report-header">
    <h1 class="report-title">CRACK Security Lab</h1>
    <p class="report-subtitle">Professional Security Assessment Report</p>

    <div class="report-meta">
      <div class="meta-item">
        <span class="meta-label">Asset</span>
        <span class="meta-value">{html.escape(asset.name)}</span>
      </div>
      <div class="meta-item">
        <span class="meta-label">Target</span>
        <span class="meta-value"><code>{html.escape(asset.target)}</code></span>
      </div>
      <div class="meta-item">
        <span class="meta-label">Type</span>
        <span class="meta-value">{html.escape(asset.asset_type.title())}</span>
      </div>
      <div class="meta-item">
        <span class="meta-label">Environment</span>
        <span class="meta-value">{html.escape(asset.environment)}</span>
      </div>
      <div class="meta-item">
        <span class="meta-label">Assessment Type</span>
        <span class="meta-value">{html.escape(assessment.assessment_type.title())}</span>
      </div>
      <div class="meta-item">
        <span class="meta-label">Assessment Date</span>
        <span class="meta-value">{assessment.completed_at.strftime('%B %d, %Y') if assessment.completed_at else 'N/A'}</span>
      </div>
      <div class="meta-item">
        <span class="meta-label">Report Generated</span>
        <span class="meta-value">{generated_at}</span>
      </div>
      <div class="meta-item">
        <span class="meta-label">Security Score</span>
        <span class="meta-value">{asset.security_score if asset.security_score is not None else 'N/A'}</span>
      </div>
    </div>

    <div class="risk-score-card">
      <div class="risk-score-circle {risk_summary['highest_severity'].lower() if risk_summary['highest_severity'] != 'none' else 'info'}">
        {risk_summary['risk_score']}
      </div>
      <div class="risk-score-info">
        <h3>Overall Risk Score</h3>
        <p>{risk_summary['highest_severity'].upper() if risk_summary['highest_severity'] != 'none' else 'NONE'} RISK</p>
      </div>
    </div>
  </div>

  <!-- Severity Summary -->
  <div class="severity-summary">
    <div class="severity-card critical">
      <div class="severity-count">{risk_summary['by_severity']['critical']}</div>
      <div class="severity-label">Critical</div>
    </div>
    <div class="severity-card high">
      <div class="severity-count">{risk_summary['by_severity']['high']}</div>
      <div class="severity-label">High</div>
    </div>
    <div class="severity-card medium">
      <div class="severity-count">{risk_summary['by_severity']['medium']}</div>
      <div class="severity-label">Medium</div>
    </div>
    <div class="severity-card low">
      <div class="severity-count">{risk_summary['by_severity']['low']}</div>
      <div class="severity-label">Low</div>
    </div>
    <div class="severity-card info">
      <div class="severity-count">{risk_summary['by_severity']['info']}</div>
      <div class="severity-label">Informational</div>
    </div>
  </div>

  <!-- Executive Summary -->
  <div class="section">
    <h2 class="section-title">Executive Summary</h2>
    <div class="executive-summary">
      {executive_summary}
    </div>
  </div>

  <!-- Technical Findings -->
  <div class="section">
    <h2 class="section-title">Technical Findings</h2>
    <table>
      <thead>
        <tr>
          <th style="width: 8%;">Severity</th>
          <th style="width: 9%;">Validation</th>
          <th style="width: 9%;">Remediation</th>
          <th style="width: 20%;">Finding &amp; Component</th>
          <th style="width: 18%;">Observation</th>
          <th style="width: 18%;">Remediation</th>
          <th style="width: 10%;">Compliance</th>
          <th style="width: 8%;">Evidence</th>
        </tr>
      </thead>
      <tbody>
        {findings_rows}
      </tbody>
    </table>
  </div>

  <!-- Compliance Matrix -->
  <div class="section">
    <h2 class="section-title">Compliance Matrix</h2>
    <p style="color: #64748b; margin-bottom: 20px;">
      This matrix maps identified findings to major compliance frameworks.
      A "Non-Compliant" status indicates findings that violate the control requirements.
    </p>
    {compliance_html}
  </div>

  <!-- Footer -->
  <div class="report-footer">
    <p>Generated by CRACK Security Lab — {generated_at}</p>
    <p>Assessment ID: {assessment.id} | Report ID: {assessment.id}-{fmt}</p>
    <div class="confidential-notice">
      CONFIDENTIAL — This report contains sensitive security information.
      Distribution should be limited to authorized personnel only.
    </div>
  </div>
</body>
</html>
"""

    if fmt == "html":
        return html_report

    if fmt == "pdf":
        try:
            from weasyprint import HTML, CSS
            from weasyprint.text.fonts import FontConfiguration

            font_config = FontConfiguration()

            # Additional PDF-specific CSS
            pdf_css = CSS(string="""
                @page {
                  size: A4;
                  margin: 2cm 1.5cm;
                  @top-center {
                    content: "CRACK Security Lab — Confidential";
                    font-size: 8pt;
                    color: #64748b;
                  }
                  @bottom-center {
                    content: "Page " counter(page) " of " counter(pages);
                    font-size: 8pt;
                    color: #64748b;
                  }
                }
                body { padding: 0; }
                .section { page-break-inside: avoid; }
                table { page-break-inside: auto; }
                tr { page-break-inside: avoid; page-break-after: auto; }
                thead { display: table-header-group; }
                .no-print { display: none; }
                details { display: block; }
                details summary { display: none; }
                details > *:not(summary) { display: block; }
            """, font_config=font_config)

            html_doc = HTML(string=html_report)
            pdf_bytes = html_doc.write_pdf(stylesheets=[pdf_css], font_config=font_config)

            # Return base64 encoded PDF for transport
            import base64
            return base64.b64encode(pdf_bytes).decode('ascii')
        except ImportError:
            # Fallback if weasyprint not available
            return html_report
        except Exception as e:
            # Return HTML with error note
            return html_report + f"\n<!-- PDF generation error: {html.escape(str(e))} -->"

    return html_report