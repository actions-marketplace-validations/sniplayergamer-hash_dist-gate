"""AST capability analysis, .pth hook detection, Bidi Unicode scan, and wheel RECORD verification."""

from __future__ import annotations

import ast
import base64
import csv
import hashlib
import io
from dataclasses import dataclass, field

from .models import ArchiveData, ArchiveMember, Finding, Severity

# Trojan Source / Bidirectional override & hidden control characters
BIDI_CHARS: dict[str, str] = {
    "\u202a": "LRE (U+202A)",
    "\u202b": "RLE (U+202B)",
    "\u202c": "PDF (U+202C)",
    "\u202d": "LRO (U+202D)",
    "\u202e": "RLO (U+202E)",
    "\u2066": "LRI (U+2066)",
    "\u2067": "RLI (U+2067)",
    "\u2068": "FSI (U+2068)",
    "\u2069": "PDI (U+2069)",
    "\u200e": "LRM (U+200E)",
    "\u200f": "RLM (U+200F)",
    "\u061c": "ALM (U+061C)",
}

ZERO_WIDTH_CHARS: dict[str, str] = {
    "\u200b": "ZWSP (U+200B)",
    "\u200c": "ZWNJ (U+200C)",
    "\u200d": "ZWJ (U+200D)",
    "\ufeff": "BOM/ZWNBSP (U+FEFF)",
}

# Capability rules: fully-qualified or builtin call targets
DYNAMIC_EXEC_TARGETS = {
    "eval",
    "exec",
    "compile",
    "__import__",
    "builtins.eval",
    "builtins.exec",
    "builtins.compile",
    "builtins.__import__",
    "importlib.import_module",
}

SUBPROCESS_TARGETS = {
    "subprocess.Popen",
    "subprocess.run",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
    "subprocess.getoutput",
    "subprocess.getstatusoutput",
    "os.system",
    "os.popen",
    "os.execl",
    "os.execle",
    "os.execlp",
    "os.execlpe",
    "os.execv",
    "os.execve",
    "os.execvp",
    "os.execvpe",
    "os.spawnl",
    "os.spawnle",
    "os.spawnv",
    "os.spawnve",
    "pty.spawn",
}

NETWORK_TARGETS = {
    "urllib.request.urlopen",
    "urllib.request.urlretrieve",
    "urllib.request.Request",
    "http.client.HTTPConnection",
    "http.client.HTTPSConnection",
    "socket.socket",
    "socket.create_connection",
    "requests.get",
    "requests.post",
    "requests.put",
    "requests.request",
    "requests.Session",
    "httpx.get",
    "httpx.post",
    "httpx.Client",
    "httpx.AsyncClient",
    "aiohttp.ClientSession",
}

OBFUSCATION_TARGETS = {
    "base64.b64decode",
    "base64.b85decode",
    "base64.b32decode",
    "base64.urlsafe_b64decode",
    "zlib.decompress",
    "marshal.loads",
    "pickle.loads",
    "codecs.decode",
    "bytes.fromhex",
}

ENV_TARGETS = {
    "os.getenv",
    "os.environ",
    "os.environ.get",
}

INDIRECT_EXEC_ATTRS = {"eval", "exec", "compile", "__import__"}
INDIRECT_SUBPROCESS_ATTRS = {"system", "popen", "Popen"}


@dataclass(frozen=True)
class CapabilityHit:
    """Single AST-detected capability occurrence."""

    category: str  # dynamic_exec | subprocess | network | obfuscation | env_access
    target: str
    line: int


@dataclass
class PythonAuditResult:
    """Summary of AST capabilities extracted from one Python source file."""

    capabilities: list[CapabilityHit] = field(default_factory=list)
    parse_error: str | None = None

    @property
    def categories(self) -> set[str]:
        return {c.category for c in self.capabilities}


def _resolve_dotted_name(node: ast.AST, aliases: dict[str, str]) -> str | None:
    """Resolve an AST Name or Attribute chain to a canonical dotted name."""
    parts: list[str] = []
    cur: ast.AST = node
    depth = 0
    while isinstance(cur, ast.Attribute) and depth < 16:
        parts.append(cur.attr)
        cur = cur.value
        depth += 1
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    else:
        return None
    parts.reverse()
    root = parts[0]
    if root in aliases:
        resolved_root = aliases[root]
        if len(parts) == 1:
            return resolved_root
        return f"{resolved_root}.{'.'.join(parts[1:])}"
    return ".".join(parts)


def analyze_python_ast(source_text: str) -> PythonAuditResult:
    """Parse Python source with stdlib ast and extract security-relevant capabilities."""
    result = PythonAuditResult()
    try:
        tree = ast.parse(source_text)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        result.parse_error = f"{type(exc).__name__}: {exc}"
        return result

    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local_name = alias.asname or alias.name.split(".")[0]
                if alias.asname:
                    aliases[local_name] = alias.name
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for alias in node.names:
                if alias.name == "*":
                    continue
                local_name = alias.asname or alias.name
                aliases[local_name] = f"{mod}.{alias.name}" if mod else alias.name

    seen: set[tuple[str, str, int]] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            target = _resolve_dotted_name(node.func, aliases)
            line = getattr(node, "lineno", 1)

            # Detect indirect getattr(builtins, "exec") / getattr(os, "system") evasion
            if target in {"getattr", "builtins.getattr"} and len(node.args) >= 2:
                attr_arg = node.args[1]
                if isinstance(attr_arg, ast.Constant) and isinstance(attr_arg.value, str):
                    attr_name = attr_arg.value
                    if attr_name in INDIRECT_EXEC_ATTRS:
                        key = ("dynamic_exec", f"getattr(..., '{attr_name}')", line)
                        if key not in seen:
                            seen.add(key)
                            result.capabilities.append(
                                CapabilityHit(
                                    category="dynamic_exec",
                                    target=f"getattr(..., '{attr_name}')",
                                    line=line,
                                )
                            )
                    elif attr_name in INDIRECT_SUBPROCESS_ATTRS:
                        key = ("subprocess", f"getattr(..., '{attr_name}')", line)
                        if key not in seen:
                            seen.add(key)
                            result.capabilities.append(
                                CapabilityHit(
                                    category="subprocess",
                                    target=f"getattr(..., '{attr_name}')",
                                    line=line,
                                )
                            )
                continue

            if not target:
                continue
            category: str | None = None
            if target in DYNAMIC_EXEC_TARGETS:
                category = "dynamic_exec"
            elif target in SUBPROCESS_TARGETS:
                category = "subprocess"
            elif target in NETWORK_TARGETS:
                category = "network"
            elif target in OBFUSCATION_TARGETS:
                category = "obfuscation"
            elif target in ENV_TARGETS:
                category = "env_access"

            if category is not None:
                key = (category, target, line)
                if key not in seen:
                    seen.add(key)
                    result.capabilities.append(
                        CapabilityHit(category=category, target=target, line=line)
                    )
        elif isinstance(node, (ast.Attribute, ast.Name)):
            target = _resolve_dotted_name(node, aliases)
            if target == "os.environ":
                line = getattr(node, "lineno", 1)
                key = ("env_access", "os.environ", line)
                if key not in seen:
                    seen.add(key)
                    result.capabilities.append(
                        CapabilityHit(category="env_access", target="os.environ", line=line)
                    )

    result.capabilities.sort(key=lambda h: (h.line, h.category, h.target))
    return result


def scan_pth_file(member_path: str, text: str) -> list[Finding]:
    """Detect executable 'import' hooks and unsafe paths in .pth files (CPython site.py)."""
    findings: list[Finding] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        clean_bom = raw_line.lstrip("\ufeff")
        stripped = clean_bom.strip()
        if not stripped or stripped.startswith("#"):
            continue
        # CPython site.py executes any line starting with "import " or "import\t"
        if clean_bom.startswith(("import ", "import\t")) or stripped.startswith(
            ("import ", "import\t")
        ):
            findings.append(
                Finding(
                    rule_id="DG002",
                    severity=Severity.CRITICAL,
                    title="Executable .pth startup hook",
                    message=(
                        "Python executes 'import' lines in .pth files automatically on every "
                        "interpreter startup (high-risk supply-chain persistence vector)."
                    ),
                    path=member_path,
                    line=lineno,
                    evidence=stripped[:160],
                )
            )
        elif ".." in stripped or stripped.startswith(("/", "\\")):
            findings.append(
                Finding(
                    rule_id="DG002",
                    severity=Severity.HIGH,
                    title="Suspicious .pth sys.path manipulation",
                    message="Path entry in .pth escapes package directory or uses an absolute path.",
                    path=member_path,
                    line=lineno,
                    evidence=stripped[:160],
                )
            )
    return findings


def scan_invisible_unicode(member_path: str, text: str) -> list[Finding]:
    """Detect Trojan Source Bidi overrides and hidden zero-width characters."""
    findings: list[Finding] = []
    found_bidi: list[tuple[int, str]] = []
    found_zw: list[tuple[int, str]] = []

    for lineno, line in enumerate(text.splitlines(), start=1):
        for col, ch in enumerate(line):
            if ch in BIDI_CHARS:
                found_bidi.append((lineno, BIDI_CHARS[ch]))
            elif ch in ZERO_WIDTH_CHARS:
                # Ignore standard UTF-8 BOM at the very start of file
                if ch == "\ufeff" and lineno == 1 and col == 0:
                    continue
                found_zw.append((lineno, ZERO_WIDTH_CHARS[ch]))

    if found_bidi:
        first_line, first_label = found_bidi[0]
        findings.append(
            Finding(
                rule_id="DG005",
                severity=Severity.HIGH,
                title="Bidirectional Unicode control character (Trojan Source)",
                message=(
                    f"Detected {len(found_bidi)} bidirectional control character(s) "
                    f"(first: {first_label}), which can visually disguise malicious code."
                ),
                path=member_path,
                line=first_line,
                evidence=first_label,
            )
        )
    if found_zw:
        first_line, first_label = found_zw[0]
        findings.append(
            Finding(
                rule_id="DG005",
                severity=Severity.MEDIUM,
                title="Hidden zero-width Unicode character",
                message=(
                    f"Detected {len(found_zw)} invisible zero-width character(s) "
                    f"(first: {first_label}) in source file."
                ),
                path=member_path,
                line=first_line,
                evidence=first_label,
            )
        )
    return findings


def verify_wheel_record(archive: ArchiveData) -> list[Finding]:
    """Verify PEP 427 RECORD file integrity across every member copy (anti-differential)."""
    findings: list[Finding] = []
    record_members = [
        m
        for m in archive.members
        if not m.is_dir and m.raw_name.endswith(".dist-info/RECORD")
    ]
    if not record_members:
        findings.append(
            Finding(
                rule_id="DG003",
                severity=Severity.HIGH,
                title="Missing wheel RECORD manifest",
                message="Wheel archive does not contain a .dist-info/RECORD integrity file.",
                path=archive.source_path,
            )
        )
        return findings

    if len(record_members) > 1:
        findings.append(
            Finding(
                rule_id="DG003",
                severity=Severity.HIGH,
                title="Multiple wheel RECORD manifests",
                message=f"Found {len(record_members)} RECORD files in a single wheel.",
                path=record_members[0].raw_name,
            )
        )

    record_member = record_members[0]
    if record_member.content is None:
        return findings

    record_text = record_member.content.decode("utf-8", errors="replace")
    recorded: dict[str, list[tuple[str, str]]] = {}
    reader = csv.reader(io.StringIO(record_text))
    for row in reader:
        if not row or not row[0].strip():
            continue
        entry_path = row[0]
        entry_hash = row[1] if len(row) > 1 else ""
        entry_size = row[2] if len(row) > 2 else ""
        recorded.setdefault(entry_path, []).append((entry_hash, entry_size))

    actual_files: dict[str, list[ArchiveMember]] = {}
    for m in archive.members:
        if not m.is_dir:
            actual_files.setdefault(m.raw_name, []).append(m)

    # Check unlisted files
    for name in sorted(actual_files):
        if name == record_member.raw_name:
            continue
        if name not in recorded:
            findings.append(
                Finding(
                    rule_id="DG003",
                    severity=Severity.CRITICAL,
                    title="Unlisted file in wheel archive",
                    message=f"File '{name}' is present in the wheel but missing from RECORD.",
                    path=name,
                )
            )

    # Check hashes and sizes for every RECORD entry and every member copy
    for entry_path, rec_entries in recorded.items():
        if entry_path == record_member.raw_name:
            continue
        if len(rec_entries) > 1:
            findings.append(
                Finding(
                    rule_id="DG003",
                    severity=Severity.HIGH,
                    title="Duplicate entry in wheel RECORD",
                    message=(
                        f"File '{entry_path}' is listed {len(rec_entries)} times in RECORD."
                    ),
                    path=entry_path,
                )
            )

        members_for_path = actual_files.get(entry_path)
        if not members_for_path:
            findings.append(
                Finding(
                    rule_id="DG003",
                    severity=Severity.MEDIUM,
                    title="RECORD references missing file",
                    message=f"File '{entry_path}' is listed in RECORD but absent from the wheel.",
                    path=entry_path,
                )
            )
            continue

        # Validate every member copy against every RECORD entry for this path
        tamper_reported = False
        size_reported = False
        for entry_hash, entry_size in rec_entries:
            for member in members_for_path:
                if entry_size and not size_reported:
                    try:
                        expected_size = int(entry_size)
                    except ValueError:
                        findings.append(
                            Finding(
                                rule_id="DG003",
                                severity=Severity.HIGH,
                                title="Invalid size in wheel RECORD",
                                message=f"Non-integer size '{entry_size}' recorded for '{entry_path}'.",
                                path=entry_path,
                            )
                        )
                        size_reported = True
                    else:
                        if expected_size != member.size:
                            findings.append(
                                Finding(
                                    rule_id="DG003",
                                    severity=Severity.CRITICAL,
                                    title="Wheel RECORD size mismatch",
                                    message=(
                                        f"Recorded size ({expected_size}) does not match actual size "
                                        f"({member.size}) for '{entry_path}'."
                                    ),
                                    path=entry_path,
                                )
                            )
                            size_reported = True

                if entry_hash and member.content is not None and not member.truncated and not tamper_reported:
                    if "=" not in entry_hash:
                        findings.append(
                            Finding(
                                rule_id="DG003",
                                severity=Severity.HIGH,
                                title="Malformed hash in wheel RECORD",
                                message=f"Hash entry '{entry_hash}' is malformed for '{entry_path}'.",
                                path=entry_path,
                            )
                        )
                        tamper_reported = True
                        continue
                    algo, expected_b64 = entry_hash.split("=", 1)
                    algo_lower = algo.lower()
                    if algo_lower not in {"sha256", "sha384", "sha512"}:
                        findings.append(
                            Finding(
                                rule_id="DG003",
                                severity=Severity.MEDIUM,
                                title="Weak or unsupported hash algorithm in RECORD",
                                message=f"RECORD uses '{algo}' for '{entry_path}' instead of sha256+.",
                                path=entry_path,
                            )
                        )
                        tamper_reported = True
                        continue
                    digest = hashlib.new(algo_lower, member.content).digest()
                    actual_b64 = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
                    if actual_b64 != expected_b64.rstrip("="):
                        findings.append(
                            Finding(
                                rule_id="DG003",
                                severity=Severity.CRITICAL,
                                title="Wheel RECORD hash tampering detected",
                                message=(
                                    f"Actual {algo_lower} digest of '{entry_path}' does not match "
                                    "the digest recorded in .dist-info/RECORD."
                                ),
                                path=entry_path,
                                evidence=f"expected={expected_b64[:24]}... actual={actual_b64[:24]}...",
                            )
                        )
                        tamper_reported = True

    return findings
