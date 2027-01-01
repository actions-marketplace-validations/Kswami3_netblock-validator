"""Offline DNS blocklist checks and comparisons."""

from .validator import Finding, Report, validate

__version__ = "0.2.1"
__all__ = ["Finding", "Report", "__version__", "validate"]
