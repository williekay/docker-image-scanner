# Docker Image Scanner

I built this because most container problems I see are visible before the
image ever runs: a `latest` tag nobody can reproduce, a process running as
root, a secret baked into an `ENV`, one giant layer that makes every pull
slow. This tool reads a Dockerfile and an image layer manifest and scores
them, statically. No Docker daemon, no registry access, no network.

Python 3.11+, standard library only. No dependencies to install.

## What it checks

- Base image pinned: no tag or `latest` is flagged, a digest pin passes.
- Final stage runs as a non-root `USER` (multi-stage builds are judged on
  the stage that actually ships).
- Secrets-like `ENV` keys (`API_KEY`, `DB_PASSWORD`, `TOKEN`, ...) with a
  literal value. `${VAR}` placeholders pass.
- Missing `HEALTHCHECK`, missing `EXPOSE`.
- `curl ... | sh` style pipe-to-shell installs and remote `ADD` with no
  checksum.
- From the layer manifest: layers over a size threshold (100 MiB by
  default), total image size, and layer count.

Each finding deducts points by severity (critical 25, high 15, medium 8,
low 3) from 100, with a letter grade.

## Architecture

```
Dockerfile text --> parser.py    instructions, line numbers, ENV pairs
manifest JSON   --> manifest.py  layers, total size, largest layer
                         |
                    scanner.py   rules -> findings -> score/grade
                         |
                    report.py    text or JSON output
                    cli.py       --manifest, --min-score, --json
```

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
```

## Demo, measured

The demo scans a deliberately bad Dockerfile (latest tag, hardcoded demo
key, pipe-to-shell, root, no healthcheck) plus a manifest with a 180 MiB
layer, then a fixed version:

- Bad: **11/100, grade F, 7 findings**, each with a line number where one applies.
- Fixed: **100/100, grade A, 0 findings**.
- Throughput on my machine: 2,000 scans in 0.147s, about **13,600 scans/sec**.

## Tests

14 tests, standard library `unittest`:

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

They cover the parser (continuations, legacy `ENV`, registry ports in image
refs), every rule above, multi-stage final-stage judging, and the CLI exit
code.

## Honest limitations

- This is a static checker, not a vulnerability scanner. It does not look
  inside layers, check CVEs, or verify a digest exists in a registry.
- The Dockerfile parser handles continuations and comments but is not a
  full BuildKit parser: heredocs and build-arg substitution in `FROM` are
  treated as plain text.
- Secret detection is name-based. A secret in a file copied into the image
  will not be caught here; that is what a real secret scanner is for.
