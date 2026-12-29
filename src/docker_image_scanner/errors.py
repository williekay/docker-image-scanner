"""Typed errors so callers can distinguish bad input from storage failures."""


class ScannerError(Exception):
    """Base class for every error this package raises on purpose."""


class ConfigError(ScannerError):
    """Invalid configuration or policy value."""


class ValidationError(ScannerError):
    """A request, manifest, or argument failed validation."""


class NotFoundError(ScannerError):
    """The requested scan does not exist."""


class StorageError(ScannerError):
    """The SQLite repository could not complete an operation."""
