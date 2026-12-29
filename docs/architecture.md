# Architecture

| Layer | Modules | Knows about |
|---|---|---|
| Interface | `cli.py`, `api.py`, `server.py` | HTTP shapes, argparse, exit codes, output formats |
| Service | `service.py` | Policy gate, directory scans, report comparison |
| Domain core | `parser.py`, `scanner.py`, `manifest.py` | Dockerfile syntax, 25 rules, layer stats |
| Storage | `storage.py` | SQLite scan history |
| Cross-cutting | `config.py`, `errors.py`, `logging_setup.py` | Env/policy config, typed errors, JSON logs |

## Rule engine invariants

1. Final-stage rules (USER, HEALTHCHECK, EXPOSE, CMD, toolchain) judge
   only the last stage; earlier stages are build scaffolding.
2. Every finding code exists in `RULES` with severity and remediation;
   a test enforces this, so reports never show a bare code.
3. Disabled rules are validated against the catalog at config load.
4. Score floors at 0; grades are A>=90, B>=75, C>=50, D>=25, else F.
5. Placeholders (`${VAR}`, `<...>`, `changeme`) never count as secrets.
