"""Safe zero-extraction reader for Python .whl, .zip, and .tar.gz/.tgz/.tar archives."""

from __future__ import annotations

import os
import posixpath
import stat
import tarfile
import zipfile
from pathlib import Path

from .models import ArchiveData, ArchiveMember

DEFAULT_MAX_TOTAL_BYTES = 100 * 1024 * 1024  # 100 MiB uncompressed budget
DEFAULT_MAX_MEMBER_BYTES = 10 * 1024 * 1024  # 10 MiB per member
DEFAULT_MAX_MEMBERS = 10_000
DEFAULT_MAX_COMPRESSION_RATIO = 100.0
MIN_RATIO_CHECK_BYTES = 64 * 1024  # ignore ratio checks for tiny files (<64 KiB)

# Binary executable magic headers
BINARY_MAGICS: list[tuple[bytes, str]] = [
    (b"\x7fELF", "ELF binary"),
    (b"MZ", "PE/Windows executable"),
    (b"\xfe\xed\xfa\xce", "Mach-O 32-bit binary"),
    (b"\xfe\xed\xfa\xcf", "Mach-O 64-bit binary"),
    (b"\xce\xfa\xed\xfe", "Mach-O 32-bit (LE) binary"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit (LE) binary"),
    (b"\xca\xfe\xba\xbe", "Mach-O Universal / Java class"),
]

NATIVE_EXTENSIONS = {".so", ".pyd", ".dll", ".dylib", ".exe", ".bin"}
TEXT_LIKE_EXTENSIONS = {
    ".py",
    ".pyi",
    ".pth",
    ".txt",
    ".md",
    ".rst",
    ".toml",
    ".cfg",
    ".ini",
    ".json",
    ".yaml",
    ".yml",
    ".csv",
}


class ArchiveError(Exception):
    """Raised when an archive cannot be opened or is not a valid supported format."""


def detect_magic(data: bytes) -> str | None:
    """Detect known executable binary headers from leading bytes."""
    if not data:
        return None
    for magic, label in BINARY_MAGICS:
        if data.startswith(magic):
            return label
    return None


def is_path_unsafe(raw_name: str) -> str | None:
    """Return a reason string if an archive member path is a traversal or unsafe path."""
    if "\x00" in raw_name:
        return "contains null byte"
    if raw_name.startswith(("/", "\\")):
        return "absolute path"
    # Windows drive letter like C:/... or C:\...
    if len(raw_name) >= 2 and raw_name[0].isalpha() and raw_name[1] == ":":
        return "Windows drive-qualified path"
    # Backslashes in POSIX archive paths
    if "\\" in raw_name:
        return "backslash path separator"
    parts = raw_name.split("/")
    if ".." in parts:
        return "parent directory traversal ('..')"
    normalized = posixpath.normpath(raw_name)
    if normalized.startswith("..") or normalized.startswith("/"):
        return "normalized path escapes archive root"
    return None


def _bounded_read(stream, limit: int) -> tuple[bytes, bool]:
    """Read at most `limit` bytes from stream; return (data, was_truncated)."""
    chunk = stream.read(limit + 1)
    if len(chunk) > limit:
        return chunk[:limit], True
    return chunk, False


def load_archive(
    path: str | os.PathLike[str],
    *,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_member_bytes: int = DEFAULT_MAX_MEMBER_BYTES,
    max_members: int = DEFAULT_MAX_MEMBERS,
    max_compression_ratio: float = DEFAULT_MAX_COMPRESSION_RATIO,
) -> ArchiveData:
    """Inspect a .whl, .zip, or .tar/.tar.gz/.tgz/.tar.bz2/.tar.xz archive in memory."""
    file_path = Path(path)
    if not file_path.exists():
        raise ArchiveError(f"Archive not found: {file_path}")
    if not file_path.is_file():
        raise ArchiveError(f"Path is not a regular file: {file_path}")

    lower_name = file_path.name.lower()
    if lower_name.endswith(".whl"):
        return _load_zip(
            file_path,
            archive_type="wheel",
            max_total_bytes=max_total_bytes,
            max_member_bytes=max_member_bytes,
            max_members=max_members,
            max_compression_ratio=max_compression_ratio,
        )
    if lower_name.endswith(".zip"):
        return _load_zip(
            file_path,
            archive_type="sdist-zip",
            max_total_bytes=max_total_bytes,
            max_member_bytes=max_member_bytes,
            max_members=max_members,
            max_compression_ratio=max_compression_ratio,
        )
    if lower_name.endswith((".tar.gz", ".tgz", ".tar", ".tar.bz2", ".tar.xz")):
        return _load_tar(
            file_path,
            max_total_bytes=max_total_bytes,
            max_member_bytes=max_member_bytes,
            max_members=max_members,
            max_compression_ratio=max_compression_ratio,
        )

    # Fallback by magic signature
    if zipfile.is_zipfile(file_path):
        return _load_zip(
            file_path,
            archive_type="sdist-zip",
            max_total_bytes=max_total_bytes,
            max_member_bytes=max_member_bytes,
            max_members=max_members,
            max_compression_ratio=max_compression_ratio,
        )
    if tarfile.is_tarfile(file_path):
        return _load_tar(
            file_path,
            max_total_bytes=max_total_bytes,
            max_member_bytes=max_member_bytes,
            max_members=max_members,
            max_compression_ratio=max_compression_ratio,
        )
    raise ArchiveError(
        f"Unsupported archive format (expected .whl, .tar.gz, .tgz, or .zip): {file_path.name}"
    )


def _load_zip(
    file_path: Path,
    *,
    archive_type: str,
    max_total_bytes: int,
    max_member_bytes: int,
    max_members: int,
    max_compression_ratio: float,
) -> ArchiveData:
    data = ArchiveData(source_path=str(file_path), archive_type=archive_type)
    seen_names: set[str] = set()
    budget_remaining = max_total_bytes

    try:
        zf = zipfile.ZipFile(file_path, "r")
    except (zipfile.BadZipFile, OSError) as exc:
        raise ArchiveError(f"Invalid zip/wheel archive '{file_path.name}': {exc}") from exc

    with zf:
        infos = zf.infolist()
        if len(infos) > max_members:
            data.limit_violations.append(
                f"Member count {len(infos)} exceeds safety limit {max_members}."
            )
            infos = infos[:max_members]

        for info in infos:
            raw_name = info.filename
            if raw_name in seen_names:
                if raw_name not in data.duplicate_names:
                    data.duplicate_names.append(raw_name)
            else:
                seen_names.add(raw_name)

            unix_mode = (info.external_attr >> 16) & 0xFFFF
            is_symlink = stat.S_ISLNK(unix_mode)
            is_dir = info.is_dir()

            data.total_compressed_bytes += info.compress_size
            data.total_uncompressed_bytes += info.file_size

            if (
                info.file_size >= MIN_RATIO_CHECK_BYTES
                and info.compress_size > 0
                and (info.file_size / info.compress_size) > max_compression_ratio
            ):
                ratio = info.file_size / info.compress_size
                data.limit_violations.append(
                    f"Suspicious compression ratio ({ratio:.1f}x) on member '{raw_name}'."
                )

            if data.total_uncompressed_bytes > max_total_bytes:
                if not any("Total uncompressed size" in v for v in data.limit_violations):
                    data.limit_violations.append(
                        f"Total uncompressed size exceeds safety limit ({max_total_bytes} bytes)."
                    )

            content: bytes | None = None
            truncated = False
            link_target = ""

            if not is_dir and budget_remaining > 0:
                read_limit = min(max_member_bytes, budget_remaining)
                try:
                    with zf.open(info, "r") as stream:
                        content, truncated = _bounded_read(stream, read_limit)
                    budget_remaining -= len(content)
                    if truncated:
                        data.limit_violations.append(
                            f"Member '{raw_name}' exceeded safety read limit ({read_limit} bytes) and was truncated."
                        )
                    if is_symlink and content is not None:
                        link_target = content.decode("utf-8", errors="replace")
                except (zipfile.BadZipFile, RuntimeError, OSError) as exc:
                    data.limit_violations.append(
                        f"Failed to read zip member '{raw_name}': {exc}"
                    )

            data.members.append(
                ArchiveMember(
                    raw_name=raw_name,
                    size=info.file_size,
                    compressed_size=info.compress_size,
                    is_dir=is_dir,
                    is_symlink=is_symlink,
                    link_target=link_target,
                    mode=unix_mode,
                    content=content,
                    truncated=truncated,
                )
            )

    return data


def _load_tar(
    file_path: Path,
    *,
    max_total_bytes: int,
    max_member_bytes: int,
    max_members: int,
    max_compression_ratio: float,
) -> ArchiveData:
    data = ArchiveData(source_path=str(file_path), archive_type="sdist-tar")
    archive_file_size = file_path.stat().st_size
    data.total_compressed_bytes = archive_file_size
    seen_names: set[str] = set()
    budget_remaining = max_total_bytes

    try:
        tf = tarfile.open(file_path, "r:*")
    except (tarfile.TarError, OSError) as exc:
        raise ArchiveError(f"Invalid tar archive '{file_path.name}': {exc}") from exc

    with tf:
        count = 0
        for member in tf:
            count += 1
            if count > max_members:
                data.limit_violations.append(
                    f"Member count exceeds safety limit {max_members}."
                )
                break

            raw_name = member.name
            if raw_name in seen_names:
                if raw_name not in data.duplicate_names:
                    data.duplicate_names.append(raw_name)
            else:
                seen_names.add(raw_name)

            is_dir = member.isdir()
            is_symlink = member.issym()
            is_hardlink = member.islnk()
            is_special_device = (
                member.isdev() or member.ischr() or member.isblk() or member.isfifo()
            )
            link_target = member.linkname if (is_symlink or is_hardlink) else ""

            data.total_uncompressed_bytes += max(member.size, 0)
            if data.total_uncompressed_bytes > max_total_bytes:
                if not any("Total uncompressed size" in v for v in data.limit_violations):
                    data.limit_violations.append(
                        f"Total uncompressed size exceeds safety limit ({max_total_bytes} bytes)."
                    )

            content: bytes | None = None
            truncated = False
            if member.isfile() and budget_remaining > 0:
                read_limit = min(max_member_bytes, budget_remaining)
                try:
                    extracted = tf.extractfile(member)
                    if extracted is not None:
                        with extracted:
                            content, truncated = _bounded_read(extracted, read_limit)
                        budget_remaining -= len(content)
                        if truncated:
                            data.limit_violations.append(
                                f"Member '{raw_name}' exceeded safety read limit ({read_limit} bytes) and was truncated."
                            )
                except (tarfile.TarError, OSError) as exc:
                    data.limit_violations.append(
                        f"Failed to read tar member '{raw_name}': {exc}"
                    )

            data.members.append(
                ArchiveMember(
                    raw_name=raw_name,
                    size=max(member.size, 0),
                    compressed_size=0,
                    is_dir=is_dir,
                    is_symlink=is_symlink,
                    is_hardlink=is_hardlink,
                    is_special_device=is_special_device,
                    link_target=link_target,
                    mode=member.mode,
                    content=content,
                    truncated=truncated,
                )
            )

    if (
        data.total_uncompressed_bytes >= MIN_RATIO_CHECK_BYTES
        and archive_file_size > 0
        and (data.total_uncompressed_bytes / archive_file_size) > max_compression_ratio
    ):
        ratio = data.total_uncompressed_bytes / archive_file_size
        data.limit_violations.append(
            f"Suspicious archive compression ratio ({ratio:.1f}x)."
        )

    return data
