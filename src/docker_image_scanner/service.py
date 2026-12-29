"""Service layer: scan text/files/directories, compare, and gate on policy."""

from __future__ import annotations

import logging
from dataclasses import asdict
from pathlib import Path

from .config import AppConfig
from .errors import ValidationError
from .scanner import DEDUCTIONS, RULES, ScanReport, scan
from .storage import ScanRepository

logger = logging.getLogger("docker_image_scanner.service")
_SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def report_dict(report: ScanReport, *, source: str = "",
                scan_id: int | None = None) -> dict:
    return {
        "scan_id": scan_id, "source": source, "image": report.image,
        "score": report.score, "grade": report.grade,
        "layer_count": report.layer_count, "total_bytes": report.total_bytes,
        "worst_severity": report.worst_severity(),
        "findings": [asdict(f) for f in report.findings],
    }


def compare_reports(before: ScanReport, after: ScanReport) -> dict:
    """What changed between two scans: score delta and finding codes."""
    before_codes, after_codes = before.codes(), after.codes()
    return {
        "score_before": before.score, "score_after": after.score,
        "score_delta": after.score - before.score,
        "new_findings": sorted(after_codes - before_codes),
        "fixed_findings": sorted(before_codes - after_codes),
        "unchanged_findings": sorted(before_codes & after_codes),
        "regressed": after.score < before.score,
    }


def rule_catalog() -> list[dict]:
    return [{"code": code, "severity": severity, "summary": summary,
             "remediation": remediation, "deduction": DEDUCTIONS[severity]}
            for code, (severity, summary, remediation) in sorted(RULES.items())]


class ScanService:
    def __init__(self, config: AppConfig | None = None,
                 repository: ScanRepository | None = None):
        self.config = (config or AppConfig()).validate()
        self.repository = repository

    def scan_text(self, dockerfile_text: str, manifest=None, *,
                  source: str = "inline", persist: bool = True) -> dict:
        if not isinstance(dockerfile_text, str) or not dockerfile_text.strip():
            raise ValidationError("dockerfile text must be a non-empty string")
        try:
            report = scan(dockerfile_text, manifest, config=self.config.scan)
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValidationError(f"invalid manifest: {exc}") from exc
        scan_id = None
        if persist and self.repository is not None:
            scan_id = self.repository.save_scan(report, source=source)
        logger.info("scan complete", extra={
            "source": source, "score": report.score,
            "findings": len(report.findings), "scan_id": scan_id})
        payload = report_dict(report, source=source, scan_id=scan_id)
        payload["policy"] = self.evaluate_policy(report)
        return payload

    def scan_file(self, path: str | Path, manifest_path: str | Path | None = None,
                  **kwargs) -> dict:
        path = Path(path)
        if not path.is_file():
            raise ValidationError(f"Dockerfile not found: {path}")
        manifest = None
        if manifest_path:
            manifest_file = Path(manifest_path)
            if not manifest_file.is_file():
                raise ValidationError(f"manifest not found: {manifest_path}")
            manifest = manifest_file.read_text(encoding="utf-8")
        return self.scan_text(path.read_text(encoding="utf-8"), manifest,
                              source=str(path), **kwargs)

    def scan_directory(self, root: str | Path) -> list[dict]:
        """Scan every Dockerfile / *.dockerfile under a directory tree."""
        root = Path(root)
        if not root.is_dir():
            raise ValidationError(f"directory not found: {root}")
        candidates = sorted(
            p for p in root.rglob("*")
            if p.is_file() and (p.name == "Dockerfile"
                                or p.name.startswith("Dockerfile.")
                                or p.suffix == ".dockerfile"))
        return [self.scan_file(path) for path in candidates]

    def evaluate_policy(self, report: ScanReport) -> dict:
        reasons = []
        if report.score < self.config.min_score:
            reasons.append(
                f"score {report.score} below minimum {self.config.min_score}")
        if self.config.fail_on:
            threshold = _SEVERITY_RANK[self.config.fail_on]
            offenders = [f.code for f in report.findings
                         if _SEVERITY_RANK[f.severity] >= threshold]
            if offenders:
                reasons.append(
                    f"findings at or above {self.config.fail_on}: "
                    f"{sorted(set(offenders))}")
        return {"passed": not reasons, "reasons": reasons,
                "min_score": self.config.min_score,
                "fail_on": self.config.fail_on}
