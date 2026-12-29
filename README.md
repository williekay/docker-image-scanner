# Docker Image Scanner

I built this because most container problems I see are visible before the
image ever runs: a `latest` tag nobody can reproduce, a process running as
root, a secret baked into an `ENV`, one giant layer that makes every pull
slow. This tool reads a Dockerfile and an image layer manifest and scores
them, statically. No Docker daemon, no registry access, no network.

It started as a rule engine with a CLI. It is now a small layered service
around that engine: a catalogued rule set with remediation text, policy
files (score floor, fail-on severity, disabled rules), scan history in
SQLite so regressions are visible, directory scanning, SARIF output for
code-scanning tools, and an HTTP API. Python 3.11+, standard library only.

## Architecture

```mermaid
flowchart TD
    CLI["cli.py<br/>scan / scan-dir / history / rules / seed / serve / demo"] --> SVC
    API["api.py + server.py<br/>POST /scan, /scans, /rules, /health, /metrics"] --> SVC
    SVC["service.py<br/>ScanService: policy gate, compare, directory scans"] --> CORE
    CORE["parser.py + scanner.py + manifest.py<br/>25 catalogued rules -> findings -> score"] --> SVC
    SVC --> REPO["storage.py<br/>ScanRepository (SQLite)"]
    CFG["config.py<br/>env / policy JSON, validated"] --> SVC
```

## What it checks (25 rules)

Security: unpinned/`latest` base image, secrets in `ENV` and in `ARG`
defaults, pipe-to-shell installs, downloads without checksum verification,
remote `ADD`, root final stage, `chmod 777`, sudo in the image.
Correctness: missing or `NONE` healthcheck, shell-form `CMD`/`ENTRYPOINT`
(signals never reach the process), no command at all, invalid or
privileged `EXPOSE` ports, `ADD` where `COPY` is meant.
Size/hygiene: apt lists not cleaned, pip cache not disabled, compiler
toolchain in the final stage, large layers, too many layers, total image
size, duplicate layer digests, `latest` tag in the manifest.

Multi-stage builds are judged on the stage that actually ships for
USER/HEALTHCHECK/EXPOSE/CMD/toolchain rules. Each finding deducts points
by severity (critical 25, high 15, medium 8, low 3) from 100, carries a
line number where one applies, and includes a one-line fix. `rules`
prints the whole catalog as JSON.

The manifest format is the layer list shape you get from registry or
`docker manifest inspect` style output: `{"image": ..., "layers":
[{"digest": ..., "size_bytes": ..., "created_by": ...}]}`. Fixtures are in
`examples/`.

## Quickstart

```bash
python scripts/demo.py
PYTHONPATH=src python -m docker_image_scanner examples/Dockerfile.bad --manifest examples/manifest.json
PYTHONPATH=src python -m docker_image_scanner examples/Dockerfile.good --min-score 90
echo $?   # 0 = pass, 1 = below the score floor, so CI can gate on it
PYTHONPATH=src python -m docker_image_scanner scan Dockerfile --policy policy.example.json --db scans.db
PYTHONPATH=src python -m docker_image_scanner scan-dir ./services --json
PYTHONPATH=src python -m docker_image_scanner scan Dockerfile --format sarif
PYTHONPATH=src python -m docker_image_scanner history --db scans.db
PYTHONPATH=src python -m docker_image_scanner rules
PYTHONPATH=src python -m docker_image_scanner seed --db scans.db   # synthetic demo scans
PYTHONPATH=src python -m docker_image_scanner serve --port 8080
PYTHONPATH=src python -m unittest discover -s tests -v            # or: make test
docker compose up --build
```

Docker build and run verified Dec 29, 2026: image `williekay/docker-image-scanner:local` built from this Dockerfile and the container health endpoint returned 200.

Config: env vars (`SCANNER_*`, see `.env.example`) or a policy JSON file
(see `policy.example.json`): `min_score`, `fail_on` severity,
`disabled_rules`, and the layer/size thresholds. Unknown rule codes in a
policy are a startup error, not a silent no-op, because a typo'd disabled
rule that quietly does nothing is how gates rot.

## Examples (real output)

```bash
$ python -m docker_image_scanner examples/Dockerfile.bad --manifest examples/manifest.json
== examples/Dockerfile.bad ==
score: 18/100  grade: F  findings: 7
layers: 2  total: 225.0 MiB
  [HIGH    ] unpinned-base-image (line 1): Base image 'python:latest' uses no tag or 'latest'; builds are not reproducible.
             fix: Pin a specific tag, ideally with a digest.
  [CRITICAL] secret-in-env (line 2): ENV API_KEY looks like a hardcoded secret baked into the image.
             fix: Pass secrets at runtime or via build secret mounts.
  ... (runs-as-root, missing-healthcheck, no-expose, manifest-latest-tag, large-layer)

$ python -m docker_image_scanner scan Dockerfile --min-score 90   # this repo's own Dockerfile
== Dockerfile ==
score: 100/100  grade: A  findings: 0
  no findings
```

Yes, the scanner's own Dockerfile passes its own scanner at 100. That felt
like the minimum bar for shipping it.

## Demo, measured

The demo scans a deliberately bad Dockerfile (latest tag, hardcoded demo
key, pipe-to-shell, root, no healthcheck) plus a manifest with a 180 MiB
layer and a `latest` image tag, then a fixed version. Real output from my
latest run:

- Bad: **3/100, grade F, 8 findings**, each with a line number where one applies.
- Fixed: **100/100, grade A, 0 findings**.
- Throughput on my machine: 2,000 scans in 0.219s, about **9,148 scans/sec**
  (more rules than the first version, so slower than the original number;
  still fast enough to scan a monorepo in a pre-commit hook).

45 tests cover the parser (continuations, legacy `ENV`, registry ports in
image refs), every rule including the final-stage-only ones, disabled
rules, policy files and gates, SARIF shape, SQLite history with filtering
and pagination, directory scanning, report comparison, every API route,
and CLI exit codes.

## Design decisions and tradeoffs

- **Catalogued rules, not scattered ifs.** Severity, summary, and
  remediation live in one table; the scanner, the `rules` command, SARIF
  output, and policy validation all read from it. Adding a rule is one
  table entry plus one check.
- **Score plus policy gate.** A single number is easy to game and hard to
  argue with; `fail_on: high` says "no high findings, whatever the score"
  which is the gate I actually want in CI.
- **History in SQLite.** A one-shot linter cannot answer "did this image
  get worse since Tuesday?" Stored scans with source labels can, and
  `compare_reports` diffs two scans by finding code.

## Honest limitations

- This is a static checker, not a vulnerability scanner. It does not look
  inside layers, check CVEs, or verify a digest exists in a registry.
- The Dockerfile parser handles continuations and comments but is not a
  full BuildKit parser: heredocs and build-arg substitution in `FROM` are
  treated as plain text.
- Secret detection is name-based. A secret in a file copied into the image
  will not be caught here; that is what a real secret scanner is for.
- No API authentication. Put it behind your own proxy if you expose it.

## Roadmap

- `.dockerignore` awareness for `COPY .` context-size warnings.
- Base-image end-of-life table with dated entries.
- Baseline files: accept known findings, fail only on new ones.
