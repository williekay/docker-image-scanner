# Changelog

## 0.2.0

- Rule catalog grows 11 -> 25 rules, each with remediation text:
  secret-in-arg, download-without-checksum, shell-form-command,
  no-command, healthcheck-disabled, invalid/privileged EXPOSE,
  chmod-777, sudo-in-image, apt/pip cache hygiene, build tools in final
  stage, add-instead-of-copy, image-too-large, duplicate-layer,
  manifest-latest-tag.
- Layered architecture: service layer, SQLite scan history, socket-free
  API layer with http.server wrapper.
- Policy files: min score, fail-on severity, disabled rules (validated),
  thresholds. Directory scanning, report comparison, SARIF output.
- CLI subcommands; legacy positional form kept. Structured JSON logging,
  typed errors, Dockerfile/compose/Makefile/.env.example/docs.
- Demo bad score is now 3/100 with 8 findings (new manifest-latest-tag
  rule); fixed stays 100/100.
- Tests: 14 -> 45.

## 0.1.0

- Dockerfile parser, 11 scoring rules, layer manifest checks, text/JSON
  reports, bad-vs-fixed demo, CI.
