"""CLI with subcommands, plus the original one-shot form.

    python -m docker_image_scanner Dockerfile --manifest m.json --min-score 80
    python -m docker_image_scanner scan Dockerfile --policy policy.json --db scans.db
    python -m docker_image_scanner scan-dir ./services --json
    python -m docker_image_scanner history --db scans.db
    python -m docker_image_scanner rules
    python -m docker_image_scanner seed --db scans.db   # synthetic demo scans
    python -m docker_image_scanner serve --port 8080
    python -m docker_image_scanner demo

Exit 1 when the score/policy gate fails, 2 on usage/config/input errors.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import replace
from pathlib import Path

from .config import load_config
from .errors import ScannerError
from .logging_setup import configure_logging
from .report import render_json, render_sarif, render_text
from .scanner import Finding, ScanReport
from .scanner import scan as scan_dockerfile
from .service import ScanService, rule_catalog
from .storage import ScanRepository

_SUBCOMMANDS = {"scan", "scan-dir", "history", "rules", "seed", "serve", "demo"}


def _legacy(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="docker-image-scanner")
    parser.add_argument("dockerfile")
    parser.add_argument("--manifest", help="layer manifest JSON file")
    parser.add_argument("--min-score", type=int, default=0)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    manifest = Path(args.manifest).read_text() if args.manifest else None
    report = scan_dockerfile(Path(args.dockerfile).read_text(), manifest)
    print(render_json(report) if args.json else render_text(report, args.dockerfile))
    return 0 if report.score >= args.min_score else 1


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] not in _SUBCOMMANDS:
        try:
            return _legacy(args)
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    parser = argparse.ArgumentParser(prog="docker-image-scanner")
    sub = parser.add_subparsers(dest="command", required=True)
    p_scan = sub.add_parser("scan", help="scan one Dockerfile")
    p_scan.add_argument("dockerfile")
    p_scan.add_argument("--manifest")
    p_scan.add_argument("--policy", help="JSON policy/config file")
    p_scan.add_argument("--db", help="persist the scan to this SQLite file")
    p_scan.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    p_scan.add_argument("--min-score", type=int)
    p_scan.add_argument("--fail-on", choices=["low", "medium", "high", "critical"])
    p_dir = sub.add_parser("scan-dir", help="scan every Dockerfile in a tree")
    p_dir.add_argument("root")
    p_dir.add_argument("--policy")
    p_dir.add_argument("--db")
    p_dir.add_argument("--json", action="store_true")
    p_hist = sub.add_parser("history", help="list stored scans")
    p_hist.add_argument("--db", default="docker-image-scanner.db")
    p_hist.add_argument("--source")
    p_hist.add_argument("--page", type=int, default=1)
    p_hist.add_argument("--page-size", type=int, default=20)
    sub.add_parser("rules", help="list the rule catalog as JSON")
    p_seed = sub.add_parser("seed", help="store synthetic demo scans (labelled)")
    p_seed.add_argument("--db", default="docker-image-scanner.db")
    p_serve = sub.add_parser("serve", help="run the HTTP API")
    p_serve.add_argument("--host")
    p_serve.add_argument("--port", type=int)
    p_serve.add_argument("--db")
    sub.add_parser("demo", help="run the bad-vs-fixed demo")
    parsed = parser.parse_args(args)

    try:
        if parsed.command == "demo":
            from .demo import run_demo
            run_demo()
            return 0
        if parsed.command == "rules":
            print(json.dumps({"rules": rule_catalog()}, indent=2))
            return 0
        if parsed.command == "history":
            repository = ScanRepository(parsed.db)
            print(json.dumps(repository.list_scans(
                page=parsed.page, page_size=parsed.page_size,
                source=parsed.source), indent=2))
            return 0
        if parsed.command == "seed":
            from .demo import BAD, GOOD, MANIFEST
            config = load_config(env={})
            configure_logging(config.log_level)
            service = ScanService(config, ScanRepository(parsed.db))
            bad = service.scan_text(BAD, MANIFEST, source="synthetic-seed-bad")
            good = service.scan_text(
                GOOD, {"image": "demo-app:1.0.0", "layers": MANIFEST["layers"][:1]},
                source="synthetic-seed-good")
            print(json.dumps({"seeded": "synthetic",
                              "bad_score": bad["score"],
                              "good_score": good["score"]}, indent=2))
            return 0
        config = load_config(config_file=getattr(parsed, "policy", None))
        configure_logging(config.log_level)
        if parsed.command == "serve":
            from .server import serve
            overrides = {}
            if parsed.host:
                overrides["host"] = parsed.host
            if parsed.port:
                overrides["port"] = parsed.port
            if parsed.db:
                overrides["database_path"] = parsed.db
            serve(replace(config, **overrides).validate())
            return 0
        if getattr(parsed, "min_score", None) is not None:
            config = replace(config, min_score=parsed.min_score).validate()
        if getattr(parsed, "fail_on", None):
            config = replace(config, fail_on=parsed.fail_on).validate()
        repository = ScanRepository(parsed.db) if parsed.db else None
        service = ScanService(config, repository)
        if parsed.command == "scan-dir":
            results = service.scan_directory(parsed.root)
            if parsed.json:
                print(json.dumps({"scans": results}, indent=2))
            else:
                for result in results:
                    print(f"{result['source']}: {result['score']}/100 "
                          f"grade {result['grade']} "
                          f"findings {len(result['findings'])}")
            return 0 if all(r["policy"]["passed"] for r in results) else 1
        # scan
        payload = service.scan_file(parsed.dockerfile, parsed.manifest)
        if parsed.format == "json":
            print(json.dumps(payload, indent=2))
        else:
            # Rebuild the report from the service payload: one scan, one
            # persisted row, rendered three ways.
            report = ScanReport(
                findings=[Finding(**f) for f in payload["findings"]],
                layer_count=payload["layer_count"],
                total_bytes=payload["total_bytes"], image=payload["image"])
            if parsed.format == "sarif":
                print(render_sarif(report, source=parsed.dockerfile))
            else:
                print(render_text(report, parsed.dockerfile))
            if not payload["policy"]["passed"]:
                print("policy: FAIL " + "; ".join(payload["policy"]["reasons"]))
        return 0 if payload["policy"]["passed"] else 1
    except ScannerError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
