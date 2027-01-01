"""End-to-end checks of the module entry point and the bundled sample lists."""

import hashlib
import json
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from netblock_validator import __version__

ROOT = Path(__file__).resolve().parents[1]


class CommandTests(unittest.TestCase):
    def invoke(self, *args, expected=0, data=b""):
        result = subprocess.run(
            [sys.executable, "-B", "-m", "netblock_validator", *args],
            cwd=ROOT,
            capture_output=True,
            input=data,
            timeout=20,
            check=False,
        )
        out = result.stdout.decode("utf-8")
        err = result.stderr.decode("utf-8")
        self.assertEqual(result.returncode, expected, out + err)
        self.assertNotIn("Traceback", err)
        if expected == 2:
            self.assertEqual(out, "")
            self.assertTrue(err)
            return err
        self.assertEqual(err, "")
        return out

    def test_project_and_cli_version(self):
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
        self.assertEqual(project["version"], __version__)
        self.assertEqual(self.invoke("--version").strip(), f"netblock-validator {__version__}")
        self.assertIn("--max-removed", self.invoke("--help"))

    def test_clean_update(self):
        result = self.invoke(
            "examples/clean.txt",
            "--baseline",
            "examples/baseline.txt",
            "--strict",
            "--max-removed",
            "0",
        )
        self.assertTrue(result.startswith("PASS"))
        self.assertIn("+1 / -0 blocks", result)
        self.assertIn("11 blocks, 1 exception,", result)

    def test_regression_report(self):
        args = ["examples/regression.txt", "--baseline", "examples/baseline.txt"]
        data = json.loads(self.invoke(*args, "--format", "json", expected=1))
        self.assertEqual(data["comparison"]["drop_percent"], 70)
        self.assertEqual(data["errors"], 3)
        self.assertEqual(data["warnings"], 1)
        self.assertEqual(data["candidate"]["blocks"], 3)
        self.assertFalse(data["passed"])
        self.assertEqual(
            [(x["code"], x["line"]) for x in data["findings"]],
            [("protected", 5), ("public-suffix", 6), ("size-drop", None), ("duplicate", 7)],
        )
        text = self.invoke(*args, "--max-findings=1", expected=1)
        self.assertIn("candidate:5", text)
        self.assertIn("3 more findings omitted", text)

    def test_reads_normalized_stdin_without_writing_or_reflecting_comments(self):
        raw = b"\xef\xbb\xbf# private memo\rAds.Example.Test\r\nother.example.test\n"
        data = json.loads(self.invoke("-", "--format=json", data=raw))
        self.assertTrue(data["passed"])
        self.assertEqual(data["candidate"]["blocks"], 2)
        self.assertNotIn("private memo", str(data))

    def test_stdin_as_baseline(self):
        out = self.invoke(
            "examples/clean.txt",
            "--baseline",
            "-",
            "--max-removed=0",
            data=b"missing.example.test\n",
            expected=1,
        )
        self.assertIn("[removed-limit]", out)
        self.assertIn("Net drop   0%", out)

    def test_duplicate_comparison_does_not_depend_on_displayed_findings(self):
        with TemporaryDirectory() as folder:
            baseline = Path(folder) / "before.txt"
            baseline.write_text("a.test\na.test\nb.test\nb.test\n", encoding="ascii")
            args = ("-", "--baseline", str(baseline), "--max-findings=0", "--strict")
            candidate = b"b.test\na.test\na.test\na.test\n"
            out = self.invoke(*args, "--format=json", data=candidate, expected=1)
            report = json.loads(out)
            self.assertEqual(report["findings"], [])
            self.assertEqual((report["errors"], report["warnings"], report["omitted"]), (0, 4, 4))
            self.assertEqual(report["comparison"]["duplicates_new"], 1)
            self.assertEqual(report["comparison"]["duplicates_existing"], 1)
            self.assertEqual(report["comparison"]["duplicates_resolved"], 1)
            text = self.invoke(*args, data=candidate, expected=1)
            self.assertIn("1 new, 1 existing, 1 resolved", text)

    def test_invalid_baseline_does_not_get_ignored(self):
        out = self.invoke("examples/clean.txt", "--baseline=-", data=b"# empty\n", expected=1)
        self.assertIn("baseline  error [empty-list]", out)
        self.assertIn("Comparison skipped", out)

    def test_protected_hosts_and_strict(self):
        self.invoke(
            "-",
            "--protect",
            "allowed.test",
            "--protect",
            "blocked.test",
            data=b"a.blocked.test\nother.test\n",
            expected=1,
        )
        warning = b"good.example.test\n||cdn.example.test^$script\n"
        self.assertIn("unsupported-rule", self.invoke("-", data=warning))
        self.invoke("-", "--strict", data=warning, expected=1)

    def test_bad_option_combinations(self):
        for args in (
            ("-", "--baseline", "-"),
            ("-", "--max-drop", "50"),
            ("-", "--max-removed", "30"),
            ("-", "--protect", "co.uk"),
            ("-", "--baseline", "examples/baseline.txt", "--max-drop", "-1"),
            ("-", "--max-findings", "1001"),
            ("-", "--max-findings", "NaN"),
        ):
            with self.subTest(args=args):
                self.invoke(*args, data=b"ok.example.test", expected=2)

    def test_input_errors(self):
        for path in (
            "examples",
            "examples/absent.txt",
            "https://example.test/list",
            r"\\example.test\share\list",
        ):
            with self.subTest(path=path):
                self.invoke(path, expected=2)
        self.assertIn("line 2", self.invoke("-", data=b"ok.test\n\xff", expected=2))
        self.assertIn("64 KiB", self.invoke("-", data=b"#" * 65537, expected=2))

    def test_stdin_line_limit_counts_utf8_bytes_and_crlf(self):
        comment = b"#" + ("é" * 32766).encode("utf-8") + b"x"
        at_limit = comment + b"\r\n"
        over_limit = comment + b"x\r\n"
        self.assertEqual(len(at_limit), 65536)
        self.assertEqual(len(over_limit), 65537)
        with TemporaryDirectory() as folder:
            other = Path(folder) / "keep.txt"
            other.write_bytes(b"keep.test\n")
            for source, args in (
                ("candidate", ("-", "--baseline", str(other))),
                ("baseline", (str(other), "--baseline", "-")),
            ):
                with self.subTest(source=source, size=len(at_limit)):
                    out = self.invoke(*args, data=b"keep.test\n" + at_limit)
                    self.assertTrue(out.startswith("PASS"))
                with self.subTest(source=source, size=len(over_limit)):
                    err = self.invoke(*args, expected=2, data=b"keep.test\n" + over_limit)
                    self.assertIn(f"{source} line 2 exceeds 64 KiB.", err)

    def test_input_contents_unchanged(self):
        with TemporaryDirectory() as folder:
            source = Path(folder) / "space in file name.txt"
            original = b"advert.example.test\nadvert.example.test\n"
            source.write_bytes(original)
            self.invoke(str(source), "--strict", expected=1)
            self.assertEqual(source.read_bytes(), original)
            self.assertEqual(list(Path(folder).iterdir()), [source])


class SnapshotTests(unittest.TestCase):
    def test_public_suffix_list_matches_notice(self):
        snapshot = ROOT / "netblock_validator" / "public_suffix_list.dat"
        digest = hashlib.sha256(snapshot.read_bytes()).hexdigest()
        self.assertEqual(digest, "1e517643606d13f3eff2f0b10e76e2617a257784f0737cd1e75e11134b6b52c7")
        self.assertIn(digest, (ROOT / "NOTICE.md").read_text(encoding="utf-8"))
