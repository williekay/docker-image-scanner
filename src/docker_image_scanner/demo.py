"""Offline demo: scan a deliberately bad Dockerfile and a fixed one."""
import json, time
from .scanner import scan
from .report import render_text

BAD = """FROM python:latest
ENV API_KEY=demo-not-a-real-key-12345 APP_ENV=production
RUN curl -fsSL https://example.invalid/install.sh | sh
COPY . /app
CMD ["python", "/app/main.py"]
"""
GOOD = """FROM python:3.12-slim@sha256:demo000000000000000000000000000000000000000000000000000000000000
ENV APP_ENV=production
WORKDIR /app
COPY . /app
USER 10001
EXPOSE 8080
HEALTHCHECK --interval=30s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health')"
CMD ["python", "/app/main.py"]
"""
MANIFEST = {"image": "demo-app:latest", "layers": [
    {"digest": "sha256:aaa111", "size_bytes": 45 * 1024 * 1024, "created_by": "base"},
    {"digest": "sha256:bbb222", "size_bytes": 180 * 1024 * 1024, "created_by": "RUN pip install"},
    {"digest": "sha256:ccc333", "size_bytes": 2 * 1024 * 1024, "created_by": "COPY . /app"},
]}

def run_demo():
    bad = scan(BAD, MANIFEST)
    good = scan(GOOD, {"image": "demo-app:1.0.0", "layers": MANIFEST["layers"][:1]})
    print(render_text(bad, "bad Dockerfile + manifest"))
    print()
    print(render_text(good, "fixed Dockerfile"))
    rounds = 2000
    start = time.perf_counter()
    for _ in range(rounds):
        scan(BAD, MANIFEST)
    elapsed = time.perf_counter() - start
    print()
    print(f"measured: bad score {bad.score}/100 ({len(bad.findings)} findings), "
          f"fixed score {good.score}/100 ({len(good.findings)} findings)")
    print(f"measured: {rounds} scans in {elapsed:.3f}s "
          f"({rounds / elapsed:,.0f} scans/sec), no Docker daemon involved")

if __name__ == "__main__":
    run_demo()
