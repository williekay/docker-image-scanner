# API

Base: `python -m docker_image_scanner serve --port 8080`. JSON in and out.
Errors are `{"error": "..."}` with 400/404/405/413 as appropriate.

| Route | Description |
|---|---|
| `GET /health` | Liveness |
| `GET /metrics` | Stored scans, average score, scans by grade |
| `GET /rules` | Full rule catalog with severities and remediations |
| `POST /scan` | Body `{"dockerfile": "...", "manifest"?, "source"?}`; 201 with score, findings, policy verdict |
| `GET /scans` | Paginated history; filters `source`, `min_score` |
| `GET /scans/{id}` | One stored scan with findings |

CLI: legacy positional form, plus `scan` (text/json/sarif, policy, db),
`scan-dir`, `history`, `rules`, `seed` (synthetic, labelled), `serve`,
`demo`. Exit 1 on policy/score gate failure, 2 on usage/config errors.
