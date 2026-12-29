"""Static Dockerfile and layer-manifest scanner."""

from .config import AppConfig, load_config
from .errors import (
    ConfigError, NotFoundError, ScannerError, StorageError, ValidationError,
)
from .parser import Instruction, parse_dockerfile, parse_image_ref
from .scanner import RULES, Finding, ScanConfig, ScanReport, scan
from .service import ScanService, compare_reports, rule_catalog
from .storage import ScanRepository

__all__ = [
    "AppConfig", "ConfigError", "Finding", "Instruction", "NotFoundError",
    "RULES", "ScanConfig", "ScanReport", "ScanRepository", "ScanService",
    "ScannerError", "StorageError", "ValidationError", "compare_reports",
    "load_config", "parse_dockerfile", "parse_image_ref", "rule_catalog",
    "scan",
]
__version__ = "0.2.0"
