"""Checks of the example that turns a JSON report into a CSV row."""

import copy
import csv
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from netblock_validator import validate

ROOT = Path(__file__).resolve().parents[1]
HEADER = (
    "verdict,errors,warnings,omitted,blocks,exceptions,duplicates,conflicts,"
    "baseline_blocks,added,removed,exceptions_added,exceptions_removed,"
    "duplicates_new,duplicates_existing,duplicates_resolved"
)


class ReportToCsvTests(unittest.TestCase):
    def convert(self, data, *args, expected=0):
        if not isinstance(data, bytes):
            data = json.dumps(data).encode()
        result = subprocess.run(
            [sys.executable, "-B", "examples/report_to_csv.py", *args],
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
        if expected:
            self.assertEqual(out, "")
            self.assertTrue(err)
            return err
        self.assertEqual(err, "")
        lines = out.splitlines()
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0], HEADER)
        return lines[1]

    def test_truncated_findings_without_a_comparison(self):
        report = validate("a.test\na.test\na.test\n", max_findings=1).as_dict()
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(self.convert(report), "pass,0,2,1,1,0,2,0,,,,,,,,")

    def test_comparison_keeps_zero_counts(self):
        before = "a.test\na.test\nb.test\n@@||x.test^\n"
        report = validate("a.test\nc.test\nd.test\n", baseline=before).as_dict()
        row = self.convert(report)
        self.assertEqual(row, "pass,0,1,0,3,0,0,0,2,2,1,0,1,0,0,1")
        columns = next(csv.DictReader(io.StringIO(f"{HEADER}\n{row}\n")))
        for name, value in report["comparison"].items():
            if name in columns:
                self.assertEqual(columns[name], str(value), name)

    def test_failed_reports_still_give_a_row(self):
        report = validate("a.test\n", baseline="a.test\nb.test\n", max_removed=0).as_dict()
        self.assertEqual(self.convert(report), "fail,1,0,0,1,0,0,0,2,0,1,0,0,0,0,0")
        # A baseline with errors is counted, but there is no comparison.
        report = validate("a.test\n", baseline="# empty\n").as_dict()
        self.assertIsNone(report["comparison"])
        self.assertEqual(self.convert(report), "fail,1,0,0,1,0,0,0,0,,,,,,,")

    def test_rejects_counts_that_are_not_nonnegative_integers(self):
        good = validate("a.test\n", baseline="b.test\n", max_drop=100).as_dict()
        places = (
            ("errors",),
            ("omitted",),
            ("candidate", "blocks"),
            ("baseline", "blocks"),
            ("comparison", "duplicates_new"),
        )
        for path in places:
            for value in ("=1+1", "1", True, 1.0, -1, None):
                with self.subTest(path=path, value=value):
                    report = copy.deepcopy(good)
                    parent = report if len(path) == 1 else report[path[0]]
                    parent[path[-1]] = value
                    err = self.convert(report, expected=2)
                    self.assertIn(f"{'.'.join(path)} must be a nonnegative integer", err)
                    self.assertNotIn("=1+1", err)

    def test_rejects_other_input(self):
        good = validate("a.test\n").as_dict()
        for change, message in (
            ({"schema_version": 2}, "schema_version must be 1"),
            ({"schema_version": True}, "schema_version must be 1"),
            ({"passed": "true"}, "passed must be true or false"),
            ({"candidate": None}, "candidate must be an object"),
            ({"comparison": []}, "comparison must be an object"),
        ):
            with self.subTest(change=change):
                self.assertIn(message, self.convert({**good, **change}, expected=2))
        for name in ("schema_version", "passed", "warnings", "candidate", "comparison"):
            with self.subTest(missing=name):
                report = {key: value for key, value in good.items() if key != name}
                self.assertIn(f"{name} is missing", self.convert(report, expected=2))
        for data in (b"", b"PASS", b"[]", b"\xff", b"[" * 200_000):
            with self.subTest(data=data[:4]):
                self.convert(data, expected=2)

    def test_reads_a_file(self):
        report = json.dumps(validate("a.test\n").as_dict())
        with TemporaryDirectory() as folder:
            source = Path(folder) / "report.json"
            # Windows PowerShell 5.1 saves redirected output as UTF-16.
            for encoding in ("utf-8", "utf-8-sig", "utf-16"):
                with self.subTest(encoding=encoding):
                    source.write_text(report, encoding=encoding)
                    self.assertEqual(self.convert(b"", str(source)), "pass,0,0,0,1,0,0,0,,,,,,,,")
            self.assertIn("Cannot read", self.convert(b"", str(source) + "x", expected=2))
        self.assertIn("Usage", self.convert(b"", "a", "b", expected=2))

    def test_legacy_comparison_has_no_duplicate_counts(self):
        report = validate("a.test\n", baseline="a.test\n").as_dict()
        for key in ("duplicates_new", "duplicates_existing", "duplicates_resolved"):
            del report["comparison"][key]
        self.assertEqual(self.convert(report, "-"), "pass,0,0,0,1,0,0,0,1,0,0,0,0,,,")
        # A partial group is neither a valid legacy nor a current comparison.
        report["comparison"]["duplicates_new"] = 0
        self.convert(report, expected=2)

    def test_comparison_requires_a_baseline(self):
        report = validate("a.test\n", baseline="a.test\n").as_dict()
        report["baseline"] = None
        self.convert(report, expected=2)

    def test_rejects_ambiguous_or_invalid_json(self):
        report = json.dumps(validate("a.test\n").as_dict()).encode()
        for extra in (
            b'"passed":false',
            b'"extra":{"private.test":1,"private.test":2}',
            b'"private.test":NaN',
            b'"private.test":Infinity',
            b'"private.test":-Infinity',
        ):
            with self.subTest(extra=extra):
                err = self.convert(b"{" + extra + b"," + report[1:], expected=2)
                self.assertNotIn("private.test", err)

    def test_private_fields_stay_out_of_csv(self):
        report = validate("private.test\nprivate.test\n").as_dict()
        report["extra"] = {"name": "=1+1", "path": "private.test"}
        self.assertEqual(self.convert(report), "pass,0,1,0,1,0,1,0,,,,,,,,")

    def test_rejects_large_files_without_disclosing_the_path(self):
        with TemporaryDirectory() as folder:
            source = Path(folder) / "private.test.json"
            with source.open("wb") as stream:
                stream.truncate(64 * 1024 * 1024 + 1)
            err = self.convert(b"", str(source), expected=2)
            self.assertIn("Cannot read", err)
            self.assertNotIn(source.name, err)


if __name__ == "__main__":
    unittest.main()
