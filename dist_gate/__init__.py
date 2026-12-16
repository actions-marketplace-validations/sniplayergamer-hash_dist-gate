"""dist-gate: Offline Python wheel & sdist supply-chain security and diff gate."""

from .comparator import diff_distributions, verify_pair
from .models import ComparisonReport, Finding, ScanReport, Severity
from .scanner import scan_distribution

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "Severity",
    "Finding",
    "ScanReport",
    "ComparisonReport",
    "scan_distribution",
    "verify_pair",
    "diff_distributions",
]
