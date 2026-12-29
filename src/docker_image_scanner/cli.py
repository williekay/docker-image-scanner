"""CLI: scan a Dockerfile and optional manifest, exit 1 below a score floor."""
import argparse, sys
from pathlib import Path
from .scanner import scan
from .report import render_text, render_json

def main(argv=None):
    p = argparse.ArgumentParser(prog="docker-image-scanner")
    p.add_argument("dockerfile")
    p.add_argument("--manifest", help="layer manifest JSON file")
    p.add_argument("--min-score", type=int, default=0)
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    manifest = Path(args.manifest).read_text() if args.manifest else None
    report = scan(Path(args.dockerfile).read_text(), manifest)
    print(render_json(report) if args.json else render_text(report, args.dockerfile))
    return 0 if report.score >= args.min_score else 1

if __name__ == "__main__":
    sys.exit(main())
