"""HTTP-shaped API layer, testable without a socket."""

from __future__ import annotations

from .errors import NotFoundError, ValidationError
from .service import ScanService, rule_catalog
from .storage import ScanRepository


def _int_param(query: dict, name: str, default: int) -> int:
    raw = query.get(name, [None])[0]
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ValidationError(f"{name} must be an integer") from exc


def handle_request(service: ScanService, repository: ScanRepository | None,
                   method: str, path: str, query: dict | None = None,
                   body: dict | None = None) -> tuple[int, dict]:
    query = query or {}
    body = body or {}
    parts = [p for p in path.split("/") if p]
    try:
        if method == "GET" and parts == ["health"]:
            return 200, {"status": "ok", "service": "docker-image-scanner"}
        if method == "GET" and parts == ["metrics"]:
            if repository is None:
                return 200, {"scans": 0}
            return 200, repository.metrics()
        if method == "GET" and parts == ["rules"]:
            return 200, {"rules": rule_catalog()}
        if method == "POST" and parts == ["scan"]:
            dockerfile = body.get("dockerfile")
            if not isinstance(dockerfile, str):
                raise ValidationError("provide 'dockerfile' as a string")
            return 201, service.scan_text(
                dockerfile, body.get("manifest"),
                source=str(body.get("source", "api")))
        if method == "GET" and parts == ["scans"]:
            if repository is None:
                raise ValidationError("scan history needs a database")
            min_score_raw = query.get("min_score", [None])[0]
            return 200, repository.list_scans(
                page=_int_param(query, "page", 1),
                page_size=_int_param(query, "page_size", 20),
                source=query.get("source", [None])[0],
                min_score=int(min_score_raw) if min_score_raw is not None else None)
        if method == "GET" and len(parts) == 2 and parts[0] == "scans":
            if repository is None:
                raise ValidationError("scan history needs a database")
            try:
                scan_id = int(parts[1])
            except ValueError as exc:
                raise ValidationError("scan id must be an integer") from exc
            return 200, repository.get_scan(scan_id)
        if parts and parts[0] in {"health", "metrics", "rules", "scan", "scans"}:
            return 405, {"error": f"method {method} not allowed for {path}"}
        return 404, {"error": f"no route for {method} {path}"}
    except NotFoundError as exc:
        return 404, {"error": str(exc)}
    except ValidationError as exc:
        return 400, {"error": str(exc)}
