"""Exercise the composite action's isolated entry point without a GitHub runner."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / ".github" / "scripts" / "validate.py"


class ActionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.workspace = Path(temp.name) / "checkout"
        self.workspace.mkdir()
        (self.workspace / "list.txt").write_text("ads.example.test\n", encoding="ascii")

    def run_action(self, expected, **inputs):
        env = {
            **os.environ,
            "GITHUB_WORKSPACE": str(self.workspace),
            "PYTHONPATH": str(self.workspace),
            "NB_CANDIDATE": "list.txt",
            "NB_BASELINE": "",
            "NB_MAX_DROP": "50",
            "NB_MAX_REMOVED": "",
            "NB_FORMAT": "text",
            "NB_STRICT": "false",
            **inputs,
        }
        result = subprocess.run(
            [sys.executable, "-I", "-S", "-B", str(RUNNER)],
            cwd=self.workspace,
            env=env,
            text=True,
            check=False,
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return result.stdout

    def test_ignores_caller_modules_and_treats_file_name_as_data(self):
        (self.workspace / "netblock_validator.py").write_text("raise SystemExit(19)\n")
        name = "-list $(echo).txt"
        (self.workspace / "list.txt").rename(self.workspace / name)
        log = self.run_action(0, NB_CANDIDATE=name, NB_FORMAT="json")
        start, *body, end = log.splitlines()
        self.assertTrue(start.startswith("::stop-commands::"))
        self.assertEqual(end, f"::{start.split('::')[-1]}::")
        self.assertIsInstance(json.loads("\n".join(body)), dict)

    def test_applies_baseline_and_drop_limit(self):
        (self.workspace / "old.txt").write_text(
            "ads.example.test\nmetrics.example.test\n", encoding="ascii"
        )
        self.run_action(0, NB_BASELINE="old.txt", NB_MAX_DROP="75")
        self.run_action(1, NB_BASELINE="old.txt", NB_MAX_DROP="25")

    def test_optional_removed_limit_detects_replacements(self):
        (self.workspace / "old.txt").write_text("metrics.example.test\n", encoding="ascii")
        self.run_action(0, NB_BASELINE="old.txt")
        self.run_action(1, NB_BASELINE="old.txt", NB_MAX_REMOVED="0")
        self.run_action(2, NB_MAX_REMOVED="0")
        self.run_action(2, NB_BASELINE="old.txt", NB_MAX_REMOVED="101")

    def test_applies_strict_mode(self):
        (self.workspace / "list.txt").write_text(
            "ads.example.test\n||tracker.example.test^$script\n", encoding="ascii"
        )
        self.run_action(0)
        self.run_action(1, NB_STRICT="true")

    def test_duplicate_changes_in_action_reports(self):
        (self.workspace / "old.txt").write_text(
            "a.test\na.test\nb.test\nb.test\n", encoding="ascii"
        )
        (self.workspace / "list.txt").write_text(
            "a.test\nb.test\nA.TEST.\n0.0.0.0 a.test\n", encoding="ascii"
        )
        text = self.run_action(0, NB_BASELINE="old.txt")
        self.assertIn("1 new, 1 existing, 1 resolved", text)
        log = self.run_action(1, NB_BASELINE="old.txt", NB_STRICT="true", NB_FORMAT="json")
        report = json.loads("\n".join(log.splitlines()[1:-1]))
        self.assertFalse(report["passed"])
        self.assertEqual((report["errors"], report["warnings"]), (0, 4))
        diff = report["comparison"]
        self.assertEqual(diff["duplicates_new"], 1)
        self.assertEqual(diff["duplicates_existing"], 1)
        self.assertEqual(diff["duplicates_resolved"], 1)

    def test_rejects_invalid_inputs(self):
        outside = self.workspace.parent / "outside.txt"
        outside.write_text("outside.example.test\n", encoding="ascii")
        for inputs in (
            {"NB_CANDIDATE": ""},
            {"NB_CANDIDATE": "."},
            {"NB_CANDIDATE": str(outside)},
            {"NB_BASELINE": "../outside.txt"},
            {"NB_STRICT": "maybe"},
            {"NB_MAX_DROP": "--help"},
            {"NB_FORMAT": "--version"},
        ):
            with self.subTest(inputs=inputs):
                self.run_action(2, **inputs)

    def test_rejects_directory_link_escape(self):
        outside = self.workspace.parent / "outside"
        outside.mkdir()
        (outside / "list.txt").write_text("outside.example.test\n", encoding="ascii")
        link = self.workspace / "link"
        try:
            link.symlink_to(outside, target_is_directory=True)
        except OSError as exc:
            if sys.platform != "win32" or exc.winerror != 1314:
                raise
            # Windows without Developer Mode still allows NTFS directory junctions.
            import _winapi

            try:
                _winapi.CreateJunction(str(outside), str(link))
            except PermissionError:
                self.skipTest("Environment denied both directory symlinks and junctions.")
        self.assertTrue((link / "list.txt").is_file())
        self.run_action(2, NB_CANDIDATE="link/list.txt")
