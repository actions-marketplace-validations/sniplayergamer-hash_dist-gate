# dist-gate

**Zero-dependency offline Python wheel (`.whl`) and sdist (`.tar.gz`/`.zip`) supply-chain security scanner, wheel-vs-sdist ghost-code verifier, and version-diff CI gate.**

`dist-gate` inspects Python distribution archives **in memory without extracting them to disk**, using only the Python 3.10+ standard library (`ast`, `zipfile`, `tarfile`, `hashlib`, `csv`). It catches malicious `.pth` startup hooks, tampered PEP 427 `RECORD` manifests, ZIP/tar parser differentials, obfuscated AST execution chains, **ghost code shipped in a wheel that is absent from its sdist**, and newly introduced capabilities between package releases.

## Install

Requires Python 3.10+. Zero external runtime dependencies.

```bash
pip install git+https://github.com/sniplayergamer-hash/dist-gate.git
```

Or run directly from a local clone without installing:

```bash
git clone https://github.com/sniplayergamer-hash/dist-gate.git
cd dist-gate
python3 -m dist_gate --help
```

## Quickstart & Verified CLI Output

### 1. Scan a wheel or sdist offline (`scan`)

```bash
dist-gate scan acme-1.0.0-py3-none-any.whl
```

Verified output (exit code `1` because a `critical` finding exceeds default `--fail-on high`):

```text
dist-gate scan: acme-1.0.0-py3-none-any.whl (wheel, 5 members, 575 bytes)
Summary: critical=1
  [CRITICAL] DG002 Executable .pth startup hook (acme_startup.pth:1)
    Python executes 'import' lines in .pth files automatically on every interpreter startup (high-risk supply-chain persistence vector).
    Evidence: import acme
```

### 2. Catch wheel-vs-sdist ghost code (`verify-pair`)

Auditing a repository or `.tar.gz` sdist does not guarantee the published `.whl` contains the same Python code. `verify-pair` normalizes `src/` layouts and CRLF/LF newlines, then flags any `.py`/`.pth` file present only in the wheel or modified with new AST capabilities:

```bash
dist-gate verify-pair acme-1.0.0.tar.gz acme-1.0.0-py3-none-any.whl
```

Verified output (exit code `1`):

```text
dist-gate verify-pair: acme-1.0.0.tar.gz -> acme-1.0.0-py3-none-any.whl
Summary: critical=2
  [CRITICAL] DG101 Ghost .pth file present only in wheel (acme_startup.pth)
    Wheel contains 'acme_startup.pth' which does not exist in the sdist archive.
  [CRITICAL] DG102 Source mismatch between sdist and wheel (acme/__init__.py)
    'acme/__init__.py' differs between sdist (1108b1436af4) and wheel (afb04160853c). New AST capabilities in wheel: urllib.request.urlopen.
    Evidence: urllib.request.urlopen
```

### 3. Diff capabilities between two versions (`diff`)

```bash
dist-gate diff demo-1.0.0-py3-none-any.whl demo-1.1.0-py3-none-any.whl --format markdown
```

Flags newly added `.pth` files (`DG201`), newly introduced AST capabilities such as `subprocess`, `network`, `eval`/`exec`, or `obfuscation` (`DG202`), newly added native binaries (`DG203`), and modified `setup.py`/`pyproject.toml` build hooks (`DG204`).

## Detection Rules

| Rule | Command | Severity | What it catches |
| --- | --- | --- | --- |
| `DG001` | `scan` | CRITICAL / HIGH | Path traversal (`..`, absolute/Windows/backslash/null-byte paths), symlinks, hardlinks, tar special devices/FIFOs |
| `DG002` | `scan` | CRITICAL / HIGH | Executable `import` hooks in `.pth` files (including BOM-prefixed lines) and unsafe `.pth` path escapes |
| `DG003` | `scan` | CRITICAL / HIGH | PEP 427 `RECORD` tampering (SHA-256/size mismatch across all duplicate copies), unlisted files, duplicate ZIP/tar entries |
| `DG004` | `scan` | CRITICAL–LOW | AST-based dangerous install-time `setup.py` calls, import-alias & `getattr` evasion, obfuscation+exec attack chains |
| `DG005` | `scan` | HIGH / MEDIUM | Trojan Source bidirectional Unicode overrides (RLO/LRO/LRI/RLI) and hidden zero-width characters (ignores leading UTF-8 BOM) |
| `DG006` | `scan` | CRITICAL / HIGH | ELF/PE/Mach-O executable magic bytes disguised under `.py`/`.txt` extensions, unexpected binaries, SUID/SGID bits |
| `DG007` | `scan` | HIGH | Zip/tar bombs (excessive compression ratio), member count overflow, truncated reads exceeding safety byte budgets |
| `DG101` | `verify-pair` | CRITICAL / HIGH | Ghost `.pth` or `.py` files shipped inside a wheel that do not exist in the corresponding sdist |
| `DG102` | `verify-pair` | CRITICAL / HIGH | Byte-level `.py`/`.pth` source mismatch between sdist and wheel, escalated when wheel adds new AST capabilities |
| `DG103` | `verify-pair` | INFO | Compiled native binary (`.so`/`.pyd`/`.dll`/`.dylib`) present only in wheel |
| `DG201` | `diff` | CRITICAL | New `.pth` startup file introduced in an upgrade |
| `DG202` | `diff` | HIGH–LOW | New security-sensitive AST capabilities (`subprocess`, `network`, `dynamic_exec`, `obfuscation`) introduced in an upgrade |
| `DG203` | `diff` | HIGH | New compiled native binary introduced in an upgrade |
| `DG204` | `diff` | MEDIUM / LOW | Added or modified `setup.py` / `pyproject.toml` build configuration |

## Output Formats & Exit Codes

- `--format`: `text` (default), `json`, `markdown` (escaped for PR comments), or `github` (workflow-command-escaped `::error::` / `::warning::` annotations)
- `--fail-on`: `critical`, `high` (default), `medium`, `low`, `info`, or `none`
- Exit codes: `0` (clean / below threshold), `1` (finding meets or exceeds `--fail-on`), `2` (invalid input, missing/corrupt archive, or invalid CLI flag)

## Comparison with Existing Tools

| Feature | `dist-gate` | [DataDog/guarddog](https://github.com/DataDog/guarddog) | [kriskimmerle/wheelaudit](https://github.com/kriskimmerle/wheelaudit) | `pip-audit` |
| --- | --- | --- | --- | --- |
| Runtime dependencies | **0 (stdlib only)** | YARA, Semgrep/Poetry stack | 0 (stdlib only) | Multiple |
| Works 100% offline on local archives | Yes (`.whl`, `.tar.gz`, `.zip`) | Local archive & registry | `.whl` only | Needs advisory DB |
| Zero-extraction inspection | Yes | Extracts to sandbox temp dir | Yes | N/A (metadata/CVE) |
| Wheel-vs-sdist ghost-code verifier (`verify-pair`) | **Yes** | No | No | No |
| Version-to-version AST capability diff (`diff`) | **Yes** | No | No | No |
| `.pth` startup hook + AST alias/`getattr` analysis | **Yes** | YARA + metadata heuristics | Regex patterns | No |
| Known CVE database lookup | No | No | No | **Yes** |

## When to Use / When NOT to Use

**Use `dist-gate` when:**
- You build or mirror internal wheels/sdists and want a zero-dependency CI gate before publishing or installing.
- You want to verify that a downloaded `.whl` actually matches the `.tar.gz` sdist you reviewed (`verify-pair`).
- You review dependency bumps in air-gapped or security-sensitive pipelines and want to see newly added `.pth` hooks, native binaries, or `subprocess`/network capabilities (`diff`).

**Do NOT use `dist-gate` as your only control when:**
- You need known CVE vulnerability matching against OSV/PyPA advisories — pair `dist-gate` with `pip-audit`.
- You need dynamic runtime sandboxing or decompilation of compiled C/Rust `.so`/`.pyd` extensions — `dist-gate` flags new/unexpected native binaries statically, but does not disassemble machine code.

## GitHub Action Usage

```yaml
- name: Gate built wheel against sdist
  uses: sniplayergamer-hash/dist-gate@main
  with:
    command: verify-pair
    target: dist/my_package-1.0.0.tar.gz
    secondary: dist/my_package-1.0.0-py3-none-any.whl
    format: github
    fail-on: high
```

## Python API

```python
from dist_gate import diff_distributions, scan_distribution, verify_pair

scan_report = scan_distribution("dist/pkg-1.0.0-py3-none-any.whl")
pair_report = verify_pair("dist/pkg-1.0.0.tar.gz", "dist/pkg-1.0.0-py3-none-any.whl")
diff_report = diff_distributions("old/pkg-1.0.0-py3-none-any.whl", "new/pkg-1.1.0-py3-none-any.whl")
```

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
