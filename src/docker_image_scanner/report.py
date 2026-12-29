"""Render a ScanReport as text or JSON."""
import json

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
    if not report.findings:
        lines.append("  no findings")
    return "\n".join(lines)

def render_json(report):
    return json.dumps({
        "score": report.score, "grade": report.grade,
        "layer_count": report.layer_count, "total_bytes": report.total_bytes,
        "findings": [{"code": f.code, "severity": f.severity,
                      "message": f.message, "line": f.line}
                     for f in report.findings]}, indent=2)
