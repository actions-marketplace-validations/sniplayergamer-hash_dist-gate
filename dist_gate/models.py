"""Core data models for dist-gate."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Finding severity ordered from lowest to highest."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER[self]

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank >= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank > other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank <= other.rank

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank


_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(frozen=True)
class Finding:
    """Single security or diff finding."""

    rule_id: str
    severity: Severity
    title: str
    message: str
    path: str = ""
    line: int | None = None
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "title": self.title,
            "message": self.message,
        }
        if self.path:
            data["path"] = self.path
        if self.line is not None:
            data["line"] = self.line
        if self.evidence:
            data["evidence"] = self.evidence
        return data


@dataclass
class ArchiveMember:
    """Metadata and optional bounded bytes for an archive member."""

    raw_name: str
    size: int
    compressed_size: int
    is_dir: bool = False
    is_symlink: bool = False
    is_hardlink: bool = False
    is_special_device: bool = False
    link_target: str = ""
    mode: int = 0
    content: bytes | None = None
    truncated: bool = False


@dataclass
class ArchiveData:
    """Loaded archive structure without extracting to disk."""

    source_path: str
    archive_type: str  # "wheel" | "sdist-tar" | "sdist-zip"
    members: list[ArchiveMember] = field(default_factory=list)
    total_compressed_bytes: int = 0
    total_uncompressed_bytes: int = 0
    duplicate_names: list[str] = field(default_factory=list)
    limit_violations: list[str] = field(default_factory=list)


@dataclass
class ScanReport:
    """Result of scanning a single Python distribution archive."""

    target: str
    archive_type: str
    member_count: int
    total_uncompressed_bytes: int
    findings: list[Finding] = field(default_factory=list)

    @property
    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max(f.severity for f in self.findings)

    def counts_by_severity(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def exceeds(self, threshold: Severity | None) -> bool:
        if threshold is None:
            return False
        return any(f.severity >= threshold for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": "scan",
            "target": self.target,
            "archive_type": self.archive_type,
            "member_count": self.member_count,
            "total_uncompressed_bytes": self.total_uncompressed_bytes,
            "summary": self.counts_by_severity(),
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class ComparisonReport:
    """Result of verify-pair (sdist vs wheel) or diff (old vs new)."""

    mode: str  # "verify-pair" | "diff"
    left_target: str
    right_target: str
    findings: list[Finding] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)

    @property
    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max(f.severity for f in self.findings)

    def counts_by_severity(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def exceeds(self, threshold: Severity | None) -> bool:
        if threshold is None:
            return False
        return any(f.severity >= threshold for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "left_target": self.left_target,
            "right_target": self.right_target,
            "stats": self.stats,
            "summary": self.counts_by_severity(),
            "findings": [f.to_dict() for f in self.findings],
        }
