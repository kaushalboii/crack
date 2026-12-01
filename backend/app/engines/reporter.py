"""Report generator exporting real assessment data to JSON, CSV, and HTML."""

from __future__ import annotations

import csv
import html
import io
import json
from typing import List

from app.models import Assessment, Asset, Finding


def render_report(assessment: Assessment, asset: Asset, findings: List[Finding], fmt: str) -> str:
    """Render persisted assessment findings into json, csv, or html."""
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
                ]
            )
        return buf.getvalue()

    # HTML report (self-contained, print-to-PDF ready)
    rows_html = "\n".join(
        f"<tr>"
        f"<td><strong>{html.escape(f.severity.upper())}</strong></td>"
        f"<td>{html.escape(f.validation_status)}</td>"
        f"<td>{html.escape(f.remediation_status)}</td>"
        f"<td>{html.escape(f.title)}<br><small>{html.escape(f.affected_component)}</small></td>"
        f"<td>{html.escape(f.reproducible_observation)}</td>"
        f"<td>{html.escape(f.remediation_instructions)}</td>"
        f"</tr>"
        for f in findings
    )
    if not rows_html:
        rows_html = "<tr><td colspan='6'>No findings recorded during this assessment.</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>CRACK Security Lab Report — {html.escape(asset.name)}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; margin: 32px; color: #0f172a; }}
    h1 {{ margin-bottom: 4px; }}
    .meta {{ color: #475569; margin-bottom: 24px; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 16px; }}
    th, td {{ border: 1px solid #cbd5e1; padding: 10px; text-align: left; vertical-align: top; font-size: 13px; }}
    th {{ background: #0f172a; color: #f8fafc; }}
  </style>
</head>
<body>
  <h1>CRACK Security Lab — Assessment Report</h1>
  <div class="meta">
    <strong>Asset:</strong> {html.escape(asset.name)} ({html.escape(asset.target)}) |
    <strong>Type:</strong> {html.escape(assessment.assessment_type)} |
    <strong>Status:</strong> {html.escape(assessment.status)} |
    <strong>Security Score:</strong> {asset.security_score if asset.security_score is not None else 'N/A'} |
    <strong>Findings:</strong> {len(findings)}
  </div>
  <table>
    <thead>
      <tr>
        <th>Severity</th>
        <th>Validation</th>
        <th>Status</th>
        <th>Finding &amp; Component</th>
        <th>Observation</th>
        <th>Remediation</th>
      </tr>
    </thead>
    <tbody>
      {rows_html}
    </tbody>
  </table>
</body>
</html>
"""
