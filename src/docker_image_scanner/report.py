"""Render a ScanReport as text, JSON, or SARIF-lite for CI tooling."""

import json
from dataclasses import asdict

from .service import report_dict


def render_text(report, title="scan"):
    lines = [f"== {title} ==",
             f"score: {report.score}/100  grade: {report.grade}  "
             f"findings: {len(report.findings)}"]
    if report.layer_count:
        lines.append(f"layers: {report.layer_count}  "
                     f"total: {report.total_bytes / 1024 / 1024:.1f} MiB")
    for f in report.findings:
        where = f" (line {f.line})" if f.line else ""
        lines.append(f"  [{f.severity.upper():8}] {f.code}{where}: {f.message}")
        if f.remediation:
            lines.append(f"             fix: {f.remediation}")
    if not report.findings:
        lines.append("  no findings")
    return "\n".join(lines)


def render_json(report):
    return json.dumps(report_dict(report), indent=2)


def render_sarif(report, source="Dockerfile"):
    """Minimal SARIF 2.1.0 so GitHub code scanning can ingest results."""
    level = {"critical": "error", "high": "error",
             "medium": "warning", "low": "note"}
    rules = []
    seen = set()
    results = []
    for finding in report.findings:
        if finding.code not in seen:
            seen.add(finding.code)
            rules.append({"id": finding.code,
                          "shortDescription": {"text": finding.code},
                          "help": {"text": finding.remediation or finding.message}})
        results.append({
            "ruleId": finding.code,
            "level": level[finding.severity],
            "message": {"text": finding.message},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": source},
                "region": {"startLine": finding.line or 1}}}],
        })
    return json.dumps({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{"tool": {"driver": {"name": "docker-image-scanner",
                                      "rules": rules}},
                  "results": results}],
    }, indent=2)
