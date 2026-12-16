"""Wheel-vs-sdist ghost-code verifier (DG101-DG103) and version-diff gate (DG201-DG204)."""

from __future__ import annotations

import hashlib
import os
import posixpath

from .archive import (
    DEFAULT_MAX_COMPRESSION_RATIO,
    DEFAULT_MAX_MEMBER_BYTES,
    DEFAULT_MAX_MEMBERS,
    DEFAULT_MAX_TOTAL_BYTES,
    NATIVE_EXTENSIONS,
    load_archive,
)
from .ast_audit import analyze_python_ast
from .models import ArchiveData, ArchiveMember, ComparisonReport, Finding, Severity


def _strip_leading_dot_slash(raw_name: str) -> str:
    """Safely strip leading './' prefixes without stripping dotfile names like '.env'."""
    cleaned = raw_name
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def _strip_sdist_root(raw_name: str) -> str:
    """Strip leading top-level directory (e.g. 'pkg-1.0.0/' or './pkg-1.0.0/') from sdist paths."""
    cleaned = _strip_leading_dot_slash(raw_name)
    parts = [p for p in cleaned.split("/") if p]
    if len(parts) <= 1:
        return cleaned
    return "/".join(parts[1:])


def _normalize_member_path(member: ArchiveMember, archive_type: str) -> str:
    """Normalize archive paths so sdist (with src/ or top-level dir) matches wheel paths."""
    if archive_type == "wheel":
        path = _strip_leading_dot_slash(member.raw_name)
    else:
        path = _strip_sdist_root(member.raw_name)
    # Common src-layout normalization: 'src/mypkg/foo.py' -> 'mypkg/foo.py'
    if path.startswith("src/"):
        path = path[4:]
    return path


def _is_dist_metadata(path: str) -> bool:
    parts = path.split("/")
    if not parts:
        return False
    first = parts[0]
    return first.endswith((".dist-info", ".egg-info")) or first in {"PKG-INFO", "setup.cfg"}


def _content_sha256(content: bytes | None) -> str:
    if content is None:
        return ""
    return hashlib.sha256(content).hexdigest()


def _normalize_newlines(content: bytes) -> bytes:
    return content.replace(b"\r\n", b"\n")


def _build_file_map(archive: ArchiveData) -> dict[str, ArchiveMember]:
    """Map normalized relative paths to non-directory archive members."""
    mapping: dict[str, ArchiveMember] = {}
    for member in archive.members:
        if member.is_dir:
            continue
        norm = _normalize_member_path(member, archive.archive_type)
        if not norm or _is_dist_metadata(norm):
            continue
        mapping[norm] = member
    return mapping


def _extract_capabilities_by_file(
    file_map: dict[str, ArchiveMember],
) -> dict[str, set[tuple[str, str]]]:
    """Return {norm_path: {(category, target), ...}} for all .py files."""
    out: dict[str, set[tuple[str, str]]] = {}
    for path, member in file_map.items():
        if not path.lower().endswith(".py") or member.content is None:
            continue
        text = member.content.decode("utf-8", errors="replace")
        audit = analyze_python_ast(text)
        out[path] = {(c.category, c.target) for c in audit.capabilities}
    return out


def verify_pair(
    sdist_path: str | os.PathLike[str],
    wheel_path: str | os.PathLike[str],
    *,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_member_bytes: int = DEFAULT_MAX_MEMBER_BYTES,
    max_members: int = DEFAULT_MAX_MEMBERS,
    max_compression_ratio: float = DEFAULT_MAX_COMPRESSION_RATIO,
) -> ComparisonReport:
    """Compare an sdist (.tar.gz/.zip) and a wheel (.whl) to detect ghost code or tampering."""
    sdist = load_archive(
        sdist_path,
        max_total_bytes=max_total_bytes,
        max_member_bytes=max_member_bytes,
        max_members=max_members,
        max_compression_ratio=max_compression_ratio,
    )
    wheel = load_archive(
        wheel_path,
        max_total_bytes=max_total_bytes,
        max_member_bytes=max_member_bytes,
        max_members=max_members,
        max_compression_ratio=max_compression_ratio,
    )

    sdist_map = _build_file_map(sdist)
    wheel_map = _build_file_map(wheel)

    findings: list[Finding] = []
    for dup in wheel.duplicate_names:
        findings.append(
            Finding(
                rule_id="DG102",
                severity=Severity.CRITICAL,
                title="Duplicate member in wheel archive",
                message=(
                    f"Wheel contains duplicate entry '{dup}', which can hide tampered code "
                    "during sdist-vs-wheel inspection."
                ),
                path=dup,
            )
        )

    ghost_py_count = 0
    modified_py_count = 0
    wheel_only_binaries = 0

    for path, w_member in sorted(wheel_map.items()):
        ext = posixpath.splitext(path.lower())[1]
        if path not in sdist_map:
            if ext == ".pth":
                ghost_py_count += 1
                findings.append(
                    Finding(
                        rule_id="DG101",
                        severity=Severity.CRITICAL,
                        title="Ghost .pth file present only in wheel",
                        message=(
                            f"Wheel contains '{path}' which does not exist in the sdist archive."
                        ),
                        path=path,
                    )
                )
            elif ext == ".py":
                ghost_py_count += 1
                extra_caps: list[str] = []
                if w_member.content is not None:
                    audit = analyze_python_ast(w_member.content.decode("utf-8", errors="replace"))
                    extra_caps = sorted({c.target for c in audit.capabilities})
                sev = Severity.CRITICAL if extra_caps else Severity.HIGH
                findings.append(
                    Finding(
                        rule_id="DG101",
                        severity=sev,
                        title="Ghost Python module present only in wheel",
                        message=(
                            f"Wheel ships '{path}' which is absent from the source distribution."
                        ),
                        path=path,
                        evidence=", ".join(extra_caps[:6]),
                    )
                )
            elif ext in NATIVE_EXTENSIONS:
                wheel_only_binaries += 1
                findings.append(
                    Finding(
                        rule_id="DG103",
                        severity=Severity.INFO,
                        title="Compiled native binary present only in wheel",
                        message=(
                            f"Wheel includes compiled artifact '{path}' not present in sdist "
                            "(expected for C/Rust extensions; verify provenance)."
                        ),
                        path=path,
                    )
                )
            continue

        # Present in both: compare .py and .pth byte-for-byte (LF-normalized)
        if ext in {".py", ".pth"}:
            s_member = sdist_map[path]
            if s_member.content is None or w_member.content is None:
                continue
            s_norm = _normalize_newlines(s_member.content)
            w_norm = _normalize_newlines(w_member.content)
            if s_norm != w_norm:
                modified_py_count += 1
                s_hash = _content_sha256(s_norm)[:12]
                w_hash = _content_sha256(w_norm)[:12]
                new_caps: list[str] = []
                if ext == ".py":
                    s_audit = analyze_python_ast(s_norm.decode("utf-8", errors="replace"))
                    w_audit = analyze_python_ast(w_norm.decode("utf-8", errors="replace"))
                    s_set = {(c.category, c.target) for c in s_audit.capabilities}
                    w_set = {(c.category, c.target) for c in w_audit.capabilities}
                    new_caps = sorted({t for _, t in (w_set - s_set)})
                sev = Severity.CRITICAL if (ext == ".pth" or new_caps) else Severity.HIGH
                detail = (
                    f" New AST capabilities in wheel: {', '.join(new_caps[:6])}."
                    if new_caps
                    else ""
                )
                findings.append(
                    Finding(
                        rule_id="DG102",
                        severity=sev,
                        title="Source mismatch between sdist and wheel",
                        message=(
                            f"'{path}' differs between sdist ({s_hash}) and wheel ({w_hash})."
                            f"{detail}"
                        ),
                        path=path,
                        evidence=", ".join(new_caps[:6]) if new_caps else f"{s_hash}->{w_hash}",
                    )
                )

    findings.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.path))
    return ComparisonReport(
        mode="verify-pair",
        left_target=str(sdist_path),
        right_target=str(wheel_path),
        findings=findings,
        stats={
            "sdist_files": len(sdist_map),
            "wheel_files": len(wheel_map),
            "ghost_code_files": ghost_py_count,
            "modified_source_files": modified_py_count,
            "wheel_only_binaries": wheel_only_binaries,
        },
    )


def diff_distributions(
    old_path: str | os.PathLike[str],
    new_path: str | os.PathLike[str],
    *,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_member_bytes: int = DEFAULT_MAX_MEMBER_BYTES,
    max_members: int = DEFAULT_MAX_MEMBERS,
    max_compression_ratio: float = DEFAULT_MAX_COMPRESSION_RATIO,
) -> ComparisonReport:
    """Compare an older and newer distribution for newly introduced supply-chain risks."""
    old_arc = load_archive(
        old_path,
        max_total_bytes=max_total_bytes,
        max_member_bytes=max_member_bytes,
        max_members=max_members,
        max_compression_ratio=max_compression_ratio,
    )
    new_arc = load_archive(
        new_path,
        max_total_bytes=max_total_bytes,
        max_member_bytes=max_member_bytes,
        max_members=max_members,
        max_compression_ratio=max_compression_ratio,
    )

    old_map = _build_file_map(old_arc)
    new_map = _build_file_map(new_arc)

    findings: list[Finding] = []
    for dup in new_arc.duplicate_names:
        findings.append(
            Finding(
                rule_id="DG202",
                severity=Severity.CRITICAL,
                title="Duplicate member introduced in new release",
                message=f"New archive contains duplicate entry '{dup}' (parser differential risk).",
                path=dup,
            )
        )

    added_files = sorted(set(new_map) - set(old_map))
    removed_files = sorted(set(old_map) - set(new_map))

    # DG201: Newly added .pth files
    for path in added_files:
        ext = posixpath.splitext(path.lower())[1]
        if ext == ".pth":
            findings.append(
                Finding(
                    rule_id="DG201",
                    severity=Severity.CRITICAL,
                    title="New .pth file introduced in upgrade",
                    message=f"Upgrade adds startup path file '{path}' not present in previous version.",
                    path=path,
                )
            )
        elif ext in NATIVE_EXTENSIONS:
            findings.append(
                Finding(
                    rule_id="DG203",
                    severity=Severity.HIGH,
                    title="New native binary introduced in upgrade",
                    message=f"Upgrade introduces compiled binary '{path}'.",
                    path=path,
                )
            )

    # DG202: Newly introduced AST capabilities (package-wide and per-file)
    old_caps_map = _extract_capabilities_by_file(old_map)
    new_caps_map = _extract_capabilities_by_file(new_map)

    old_global_caps: set[tuple[str, str]] = set()
    for caps in old_caps_map.values():
        old_global_caps.update(caps)

    for path, new_caps in sorted(new_caps_map.items()):
        prev_caps = old_caps_map.get(path, set())
        added_in_file = new_caps - prev_caps
        if not added_in_file:
            continue

        # Escalate if this capability never existed anywhere in the previous release
        truly_new_categories = {
            cat for cat, _ in (added_in_file - old_global_caps)
        }
        added_categories = {cat for cat, _ in added_in_file}
        targets_str = ", ".join(sorted({t for _, t in added_in_file})[:6])

        if (
            "dynamic_exec" in truly_new_categories
            or "subprocess" in truly_new_categories
            or "obfuscation" in truly_new_categories
        ):
            sev = Severity.HIGH
        elif "network" in truly_new_categories:
            sev = Severity.HIGH
        elif added_categories & {"dynamic_exec", "subprocess", "obfuscation", "network"}:
            sev = Severity.MEDIUM
        else:
            sev = Severity.LOW

        findings.append(
            Finding(
                rule_id="DG202",
                severity=sev,
                title="New security-sensitive capability introduced in upgrade",
                message=(
                    f"'{path}' introduces new capability call(s): {targets_str}."
                ),
                path=path,
                evidence=targets_str,
            )
        )

    # DG204: Build script (setup.py / pyproject.toml) changes
    for build_name in ("setup.py", "pyproject.toml"):
        if build_name in new_map:
            new_bytes = new_map[build_name].content
            old_bytes = old_map[build_name].content if build_name in old_map else None
            if old_bytes is None and new_bytes is not None:
                findings.append(
                    Finding(
                        rule_id="DG204",
                        severity=Severity.MEDIUM,
                        title=f"New build file '{build_name}' added in upgrade",
                        message=f"Upgrade introduces '{build_name}'.",
                        path=build_name,
                    )
                )
            elif (
                old_bytes is not None
                and new_bytes is not None
                and _normalize_newlines(old_bytes) != _normalize_newlines(new_bytes)
            ):
                findings.append(
                    Finding(
                        rule_id="DG204",
                        severity=Severity.LOW,
                        title=f"Build configuration '{build_name}' modified",
                        message=f"'{build_name}' changed between releases; review build hooks.",
                        path=build_name,
                    )
                )

    findings.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.path))
    return ComparisonReport(
        mode="diff",
        left_target=str(old_path),
        right_target=str(new_path),
        findings=findings,
        stats={
            "old_files": len(old_map),
            "new_files": len(new_map),
            "added_files": len(added_files),
            "removed_files": len(removed_files),
        },
    )
