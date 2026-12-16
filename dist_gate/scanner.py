"""Single-archive security scanner (rules DG001-DG007)."""

from __future__ import annotations

import os
import posixpath
import stat

from .archive import (
    DEFAULT_MAX_COMPRESSION_RATIO,
    DEFAULT_MAX_MEMBER_BYTES,
    DEFAULT_MAX_MEMBERS,
    DEFAULT_MAX_TOTAL_BYTES,
    NATIVE_EXTENSIONS,
    TEXT_LIKE_EXTENSIONS,
    detect_magic,
    is_path_unsafe,
    load_archive,
)
from .ast_audit import (
    analyze_python_ast,
    scan_invisible_unicode,
    scan_pth_file,
    verify_wheel_record,
)
from .models import ArchiveData, Finding, ScanReport, Severity

INSTALL_TIME_FILENAMES = {"setup.py", "setup.cfg", "pyproject.toml"}


def _ext_lower(path: str) -> str:
    _, ext = posixpath.splitext(path.lower())
    return ext


def _is_install_time_python(path: str) -> bool:
    base = posixpath.basename(path).lower()
    # setup.py at root or top-level sdist directory (pkg-1.0/setup.py)
    parts = [p for p in path.split("/") if p]
    return base == "setup.py" and len(parts) <= 2


def scan_archive_data(archive: ArchiveData) -> ScanReport:
    """Run all DG001-DG007 checks against a loaded ArchiveData object."""
    findings: list[Finding] = []

    # DG007: Archive bomb / resource safety limit violations
    for violation in archive.limit_violations:
        findings.append(
            Finding(
                rule_id="DG007",
                severity=Severity.HIGH,
                title="Archive safety limit triggered",
                message=violation,
                path=archive.source_path,
            )
        )

    # DG003 (duplicate entries / ZIP parser differential)
    for dup in archive.duplicate_names:
        findings.append(
            Finding(
                rule_id="DG003",
                severity=Severity.CRITICAL,
                title="Duplicate archive entry (parser differential risk)",
                message=(
                    f"Member '{dup}' appears multiple times in the archive, which can cause "
                    "different tools to inspect and install different payloads."
                ),
                path=dup,
            )
        )

    # DG003 (PEP 427 RECORD verification for wheels)
    if archive.archive_type == "wheel":
        findings.extend(verify_wheel_record(archive))

    for member in archive.members:
        # DG001: Path traversal, special device/FIFO, and symlink/hardlink escapes
        unsafe_reason = is_path_unsafe(member.raw_name)
        if unsafe_reason is not None:
            findings.append(
                Finding(
                    rule_id="DG001",
                    severity=Severity.CRITICAL,
                    title="Unsafe archive member path",
                    message=f"Archive member path is unsafe ({unsafe_reason}).",
                    path=member.raw_name,
                )
            )

        if member.is_special_device:
            findings.append(
                Finding(
                    rule_id="DG001",
                    severity=Severity.CRITICAL,
                    title="Archive contains special device or FIFO entry",
                    message=f"Member '{member.raw_name}' is a special device or FIFO node.",
                    path=member.raw_name,
                )
            )

        if member.is_symlink or member.is_hardlink:
            link_kind = "symlink" if member.is_symlink else "hardlink"
            target_reason = is_path_unsafe(member.link_target) if member.link_target else None
            sev = Severity.CRITICAL if target_reason else Severity.HIGH
            findings.append(
                Finding(
                    rule_id="DG001",
                    severity=sev,
                    title=f"Archive contains {link_kind}",
                    message=(
                        f"Member '{member.raw_name}' is a {link_kind} pointing to "
                        f"'{member.link_target or '<empty>'}'."
                    ),
                    path=member.raw_name,
                    evidence=member.link_target[:120],
                )
            )

        if member.is_dir:
            continue

        # DG006: SUID/SGID bits on Unix permissions
        if member.mode and (member.mode & (stat.S_ISUID | stat.S_ISGID)):
            findings.append(
                Finding(
                    rule_id="DG006",
                    severity=Severity.CRITICAL,
                    title="SUID/SGID permission bit set",
                    message=f"Member carries privileged mode {oct(member.mode)}.",
                    path=member.raw_name,
                )
            )

        ext = _ext_lower(member.raw_name)
        content = member.content

        # DG006: Binary executable magic hidden inside text-like extension
        if content is not None:
            magic_label = detect_magic(content[:16])
            if magic_label is not None and ext in TEXT_LIKE_EXTENSIONS:
                findings.append(
                    Finding(
                        rule_id="DG006",
                        severity=Severity.CRITICAL,
                        title="Binary executable disguised as text/source file",
                        message=(
                            f"File '{member.raw_name}' has extension '{ext}' but begins with "
                            f"{magic_label} magic bytes."
                        ),
                        path=member.raw_name,
                        evidence=magic_label,
                    )
                )
            elif magic_label is not None and ext not in NATIVE_EXTENSIONS:
                findings.append(
                    Finding(
                        rule_id="DG006",
                        severity=Severity.HIGH,
                        title="Unexpected executable binary in distribution",
                        message=(
                            f"File '{member.raw_name}' contains {magic_label} without a "
                            "standard native extension."
                        ),
                        path=member.raw_name,
                        evidence=magic_label,
                    )
                )

        if content is None:
            continue

        # Text-based security checks for .pth and .py files
        if ext == ".pth":
            text = content.decode("utf-8", errors="replace")
            findings.extend(scan_pth_file(member.raw_name, text))
            findings.extend(scan_invisible_unicode(member.raw_name, text))
        elif ext == ".py":
            text = content.decode("utf-8", errors="replace")
            findings.extend(scan_invisible_unicode(member.raw_name, text))
            audit = analyze_python_ast(text)
            if audit.parse_error:
                findings.append(
                    Finding(
                        rule_id="DG004",
                        severity=Severity.LOW,
                        title="Python source could not be parsed by AST",
                        message=f"AST parser failed ({audit.parse_error}); manual review advised.",
                        path=member.raw_name,
                    )
                )
                continue

            cats = audit.categories
            is_install_script = _is_install_time_python(member.raw_name)

            if is_install_script:
                high_risk = [
                    c
                    for c in audit.capabilities
                    if c.category in {"dynamic_exec", "subprocess", "network", "obfuscation"}
                ]
                if high_risk:
                    first = high_risk[0]
                    sev = (
                        Severity.CRITICAL
                        if ("obfuscation" in cats and ("dynamic_exec" in cats or "subprocess" in cats))
                        or ("network" in cats and ("subprocess" in cats or "dynamic_exec" in cats))
                        else Severity.HIGH
                    )
                    summary_targets = ", ".join(sorted({c.target for c in high_risk})[:6])
                    findings.append(
                        Finding(
                            rule_id="DG004",
                            severity=sev,
                            title="Dangerous install-time capability in setup.py",
                            message=(
                                f"setup.py invokes high-risk capability ({summary_targets}) "
                                "which executes during sdist installation."
                            ),
                            path=member.raw_name,
                            line=first.line,
                            evidence=summary_targets,
                        )
                    )
            else:
                # Attack-chain correlation for regular Python modules to minimize noise
                if "obfuscation" in cats and ("dynamic_exec" in cats or "subprocess" in cats):
                    first = next(
                        c for c in audit.capabilities if c.category in {"dynamic_exec", "subprocess"}
                    )
                    summary_targets = ", ".join(sorted({c.target for c in audit.capabilities})[:6])
                    findings.append(
                        Finding(
                            rule_id="DG004",
                            severity=Severity.CRITICAL,
                            title="Obfuscated code execution chain",
                            message=(
                                "Module combines decoding/obfuscation with dynamic execution "
                                f"or subprocess invocation ({summary_targets})."
                            ),
                            path=member.raw_name,
                            line=first.line,
                            evidence=summary_targets,
                        )
                    )
                elif "network" in cats and ("dynamic_exec" in cats or "subprocess" in cats):
                    first = next(
                        c for c in audit.capabilities if c.category in {"dynamic_exec", "subprocess"}
                    )
                    summary_targets = ", ".join(sorted({c.target for c in audit.capabilities})[:6])
                    findings.append(
                        Finding(
                            rule_id="DG004",
                            severity=Severity.HIGH,
                            title="Combined network and execution capability",
                            message=(
                                "Module combines network access with dynamic execution or "
                                f"subprocess calls ({summary_targets})."
                            ),
                            path=member.raw_name,
                            line=first.line,
                            evidence=summary_targets,
                        )
                    )
                elif "env_access" in cats and "network" in cats:
                    first = next(c for c in audit.capabilities if c.category == "network")
                    summary_targets = ", ".join(
                        sorted(
                            {
                                c.target
                                for c in audit.capabilities
                                if c.category in {"env_access", "network"}
                            }
                        )[:6]
                    )
                    findings.append(
                        Finding(
                            rule_id="DG004",
                            severity=Severity.MEDIUM,
                            title="Environment access combined with network capability",
                            message=(
                                "Module reads environment variables and performs network calls "
                                f"({summary_targets}); verify no credential exfiltration."
                            ),
                            path=member.raw_name,
                            line=first.line,
                            evidence=summary_targets,
                        )
                    )

    findings.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.path, f.line or 0))
    return ScanReport(
        target=archive.source_path,
        archive_type=archive.archive_type,
        member_count=len(archive.members),
        total_uncompressed_bytes=archive.total_uncompressed_bytes,
        findings=findings,
    )


def scan_distribution(
    path: str | os.PathLike[str],
    *,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_member_bytes: int = DEFAULT_MAX_MEMBER_BYTES,
    max_members: int = DEFAULT_MAX_MEMBERS,
    max_compression_ratio: float = DEFAULT_MAX_COMPRESSION_RATIO,
) -> ScanReport:
    """Load and scan a Python distribution (.whl, .tar.gz, .tgz, .zip) offline."""
    archive = load_archive(
        path,
        max_total_bytes=max_total_bytes,
        max_member_bytes=max_member_bytes,
        max_members=max_members,
        max_compression_ratio=max_compression_ratio,
    )
    return scan_archive_data(archive)
