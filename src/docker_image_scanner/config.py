"""Configuration and scan policy from env vars and/or a JSON file.

Policy file shape (every key optional):

    {"min_score": 80, "fail_on": "high",
     "large_layer_bytes": 104857600, "max_layers": 25,
     "max_total_bytes": 1073741824, "disabled_rules": ["no-expose"]}

Precedence, lowest to highest: defaults < JSON file < environment.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from .errors import ConfigError
from .scanner import DEDUCTIONS, ScanConfig

_PREFIX = "SCANNER_"


@dataclass(frozen=True)
class AppConfig:
    host: str = "127.0.0.1"
    port: int = 8080
    database_path: str = "docker-image-scanner.db"
    log_level: str = "INFO"
    min_score: int = 0
    fail_on: str | None = None
    scan: ScanConfig = field(default_factory=ScanConfig)

    def validate(self) -> "AppConfig":
        problems = []
        if not 1 <= self.port <= 65535:
            problems.append("port must be between 1 and 65535")
        if not 0 <= self.min_score <= 100:
            problems.append("min_score must be between 0 and 100")
        if self.fail_on is not None and self.fail_on not in DEDUCTIONS:
            problems.append(f"fail_on must be one of {sorted(DEDUCTIONS)}")
        if self.log_level.upper() not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            problems.append(f"unknown log_level: {self.log_level}")
        if problems:
            raise ConfigError("; ".join(problems))
        self.scan.validate()
        return self


def _coerce(name: str, raw, kind):
    try:
        return kind(raw)
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"invalid value for {name}: {raw!r}") from exc


def load_config(env: dict | None = None, config_file: str | Path | None = None) -> AppConfig:
    env = os.environ if env is None else env
    file_values: dict = {}
    path = config_file or env.get(_PREFIX + "CONFIG_FILE")
    if path:
        try:
            file_values = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ConfigError(f"cannot read config file {path}: {exc}") from exc
        if not isinstance(file_values, dict):
            raise ConfigError("config file must contain a JSON object")

    def pick(name: str, default, kind):
        env_key = _PREFIX + name.upper()
        if env_key in env:
            return _coerce(env_key, env[env_key], kind)
        if name in file_values:
            return _coerce(name, file_values[name], kind)
        return default

    disabled = file_values.get("disabled_rules", [])
    if not isinstance(disabled, list) or not all(isinstance(x, str) for x in disabled):
        raise ConfigError("disabled_rules must be a list of rule codes")
    if _PREFIX + "DISABLED_RULES" in env:
        disabled = [x.strip() for x in env[_PREFIX + "DISABLED_RULES"].split(",") if x.strip()]

    fail_on = pick("fail_on", None, str)
    return AppConfig(
        host=pick("host", "127.0.0.1", str),
        port=pick("port", 8080, int),
        database_path=pick("database_path", "docker-image-scanner.db", str),
        log_level=pick("log_level", "INFO", str),
        min_score=pick("min_score", 0, int),
        fail_on=fail_on.lower() if isinstance(fail_on, str) else None,
        scan=ScanConfig(
            large_layer_bytes=pick("large_layer_bytes", 100 * 1024 * 1024, int),
            max_layers=pick("max_layers", 25, int),
            max_total_bytes=pick("max_total_bytes", 1024 * 1024 * 1024, int),
            disabled_rules=frozenset(disabled),
        ),
    ).validate()
