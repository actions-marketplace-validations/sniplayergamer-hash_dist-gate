"""End-to-end CLI, malformed input, large archive, Unicode, and adversarial security tests."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from pathlib import Path

from tests.test_core import build_sdist_tar, build_wheel

REPO_ROOT = Path(__file__).resolve().parent.parent


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT)
    return subprocess.run(
        [sys.executable, "-m", "dist_gate", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        timeout=30,
    )


class TestE2EAndSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_cli_scan_clean_and_malicious_exit_codes(self) -> None:
        clean = build_wheel(
            self.root / "clean-1.0.0-py3-none-any.whl",
            {"clean/__init__.py": b"VERSION = '1.0.0'\n"},
        )
        res_clean = run_cli("scan", str(clean), "--format", "json")
        self.assertEqual(res_clean.returncode, 0, res_clean.stderr)
        payload = json.loads(res_clean.stdout)
        self.assertEqual(payload["mode"], "scan")
        self.assertEqual(payload["findings"], [])

        bad = build_wheel(
            self.root / "bad-1.0.0-py3-none-any.whl",
            {"bad.pth": b"import os; os.system('whoami')\n"},
        )
        res_bad = run_cli("scan", str(bad), "--format", "text", "--fail-on", "high")
        self.assertEqual(res_bad.returncode, 1)
        self.assertIn("DG002", res_bad.stdout)

        res_none = run_cli("scan", str(bad), "--format", "markdown", "--fail-on", "none")
        self.assertEqual(res_none.returncode, 0)
        self.assertIn("| CRITICAL | DG002 |", res_none.stdout)

    def test_cli_malformed_empty_missing_inputs(self) -> None:
        r_missing = run_cli("scan", str(self.root / "does_not_exist.whl"))
        self.assertEqual(r_missing.returncode, 2)

        empty_whl = self.root / "empty.whl"
        empty_whl.write_bytes(b"")
        r_empty = run_cli("scan", str(empty_whl))
        self.assertEqual(r_empty.returncode, 2)

        corrupt_tar = self.root / "corrupt.tar.gz"
        corrupt_tar.write_bytes(b"not a valid tar gz archive")
        r_corrupt = run_cli("scan", str(corrupt_tar))
        self.assertEqual(r_corrupt.returncode, 2)

        r_limit = run_cli("scan", str(empty_whl), "--max-total-bytes", "0")
        self.assertEqual(r_limit.returncode, 2)

    def test_turkish_and_unicode_filenames_and_content(self) -> None:
        whl = build_wheel(
            self.root / "türkçe_paket-1.0.0-py3-none-any.whl",
            {
                "paket/şirket_özel_çözüm.py": (
                    "# -*- coding: utf-8 -*-\n"
                    "MESAJ = 'Merhaba dünya! ğüşıöçĞÜŞİÖÇ 🚀'\n"
                ).encode("utf-8"),
            },
        )
        res = run_cli("scan", str(whl), "--format", "json")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["findings"], [])
        self.assertIn("türkçe_paket", data["target"])

    def test_large_archive_stress_performance(self) -> None:
        files = {
            f"bigpkg/mod_{i:03d}.py": f"def fn_{i}(x):\n    return x + {i}\n".encode("utf-8")
            for i in range(400)
        }
        whl = build_wheel(self.root / "bigpkg-1.0.0-py3-none-any.whl", files, pkg="bigpkg")
        sdist = build_sdist_tar(self.root / "bigpkg-1.0.0.tar.gz", files, root="bigpkg-1.0.0")

        t0 = time.monotonic()
        r1 = run_cli("scan", str(whl), "--format", "json")
        r2 = run_cli("verify-pair", str(sdist), str(whl), "--format", "json")
        elapsed = time.monotonic() - t0

        self.assertEqual(r1.returncode, 0, r1.stderr)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertLess(elapsed, 5.0, f"Stress test too slow: {elapsed:.2f}s")

    def test_adversarial_formatter_injection_escaping(self) -> None:
        evil_name = "pkg/a%0A::add-mask::secret|<b>x</b>.pth"
        whl = build_wheel(
            self.root / "inject-1.0.0-py3-none-any.whl",
            {evil_name: b"import os\n"},
        )
        r_gh = run_cli("scan", str(whl), "--format", "github")
        self.assertEqual(r_gh.returncode, 1)
        self.assertNotIn("\n::add-mask::", r_gh.stdout)
        self.assertIn("%250A%3A%3Aadd-mask", r_gh.stdout)

        r_md = run_cli("scan", str(whl), "--format", "markdown")
        self.assertEqual(r_md.returncode, 1)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;", r_md.stdout)
        self.assertIn("\\|", r_md.stdout)

    def test_adversarial_deep_nested_ast_does_not_crash(self) -> None:
        deep_expr = "(" * 400 + "1" + ")" * 400 + "\n"
        whl = build_wheel(
            self.root / "deep-1.0.0-py3-none-any.whl",
            {"deep/nested.py": deep_expr.encode("utf-8")},
        )
        res = run_cli("scan", str(whl), "--format", "json", "--fail-on", "high")
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_adversarial_getattr_obfuscation_and_bom_pth(self) -> None:
        whl = build_wheel(
            self.root / "evasion-1.0.0-py3-none-any.whl",
            {
                "evasion/sneaky.py": (
                    b"import builtins, base64\n"
                    b"fn = getattr(builtins, 'exec')\n"
                    b"fn(base64.b64decode('cHJpbnQoMSk='))\n"
                ),
                "bom_hook.pth": "\ufeffimport evasion\n".encode("utf-8"),
            },
        )
        res = run_cli("scan", str(whl), "--format", "json")
        self.assertEqual(res.returncode, 1)
        data = json.loads(res.stdout)
        rules = {f["rule_id"] for f in data["findings"]}
        self.assertIn("DG002", rules)
        self.assertIn("DG004", rules)

    def test_adversarial_truncated_member_and_tar_fifo(self) -> None:
        whl = build_wheel(
            self.root / "bigmember-1.0.0-py3-none-any.whl",
            {"big/data.txt": b"A" * 2048},
        )
        r_trunc = run_cli("scan", str(whl), "--max-member-bytes", "256", "--format", "json")
        self.assertEqual(r_trunc.returncode, 1)
        data = json.loads(r_trunc.stdout)
        self.assertTrue(any(f["rule_id"] == "DG007" for f in data["findings"]))

        fifo_tar = self.root / "fifo-1.0.0.tar.gz"
        with tarfile.open(fifo_tar, "w:gz") as tf:
            info = tarfile.TarInfo(name="fifo-1.0.0/pipe")
            info.type = tarfile.FIFOTYPE
            tf.addfile(info)
        r_fifo = run_cli("scan", str(fifo_tar), "--format", "json")
        self.assertEqual(r_fifo.returncode, 1)
        fifo_data = json.loads(r_fifo.stdout)
        self.assertTrue(
            any(f["rule_id"] == "DG001" and f["severity"] == "critical" for f in fifo_data["findings"])
        )

    def test_action_yml_marketplace_and_injection_compliance(self) -> None:
        action_text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
        desc_line = next(
            line for line in action_text.splitlines() if line.startswith("description:")
        )
        desc_val = desc_line.split(":", 1)[1].strip().strip('"').strip("'")
        self.assertLess(len(desc_val), 125, f"action.yml description too long: {len(desc_val)}")
        self.assertIn("branding:", action_text)
        self.assertIn("icon:", action_text)
        self.assertIn("color:", action_text)
        self.assertIn("DG_ACTION_PATH", action_text)
        run_section = action_text.split("run: |", 1)[1]
        self.assertNotIn("${{", run_section)


if __name__ == "__main__":
    unittest.main()
