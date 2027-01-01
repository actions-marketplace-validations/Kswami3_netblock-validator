"""Compare full browser reports to the installed project's Python API without network access."""

import json
import random
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from netblock_validator import __version__, validate

RUNNER = """
const fs = require("node:fs");
require("./site/rules.js");
require("./site/engine.js");
const { version, validate } = globalThis.NetBlockDemo;
const cases = JSON.parse(fs.readFileSync(0, "utf8"));
const reports = cases.map(([candidate, options]) => {
  try { return validate(candidate, options); }
  catch (e) { return { error: e.message }; }
});
process.stdout.write(JSON.stringify({ version, reports }));
"""


def run_js(cases):
    result = subprocess.run(
        ["node", "-e", RUNNER],
        input=json.dumps(cases),
        capture_output=True,
        cwd=ROOT,
        encoding="utf-8",
        timeout=30,
        check=True,
    )
    return json.loads(result.stdout)


def python_report(text, options):
    return validate(
        text,
        baseline=options.get("baseline"),
        max_drop=options.get("maxDrop", 50),
        max_removed=options.get("maxRemoved"),
        max_findings=options.get("maxFindings", 100),
        strict=options.get("strict", False),
    ).as_dict()


class BrowserTests(unittest.TestCase):
    def check_parity(self, cases):
        data = run_js(cases)
        self.assertEqual(data["version"], __version__)
        for i, ((text, options), report) in enumerate(zip(cases, data["reports"], strict=True)):
            with self.subTest(case=i):
                self.assertEqual(report, python_report(text, options))

    def test_project_examples(self):
        def example(name):
            return (ROOT / "examples" / f"{name}.txt").read_text(encoding="utf-8")

        self.check_parity([
            (example(candidate), {"baseline": example("baseline"), "strict": strict})
            for candidate in ("clean", "regression")
            for strict in (True, False)
        ])

    def test_formats_boundaries_and_policy(self):
        maximum = ".".join(["a" * 63] * 3 + ["z" * 61])
        self.check_parity([
            (text, {}) for text in (
                "", "\ufeff", "\n\n", "# comment\r; local\r\n[Rule]\n## Heading",
                "\ufeffDOMAIN-SUFFIX,ADS.Test.,reject # 日本語\r\n@@||ok.test^\n||new.test^",
                "0.0.0.0 a.test bad..example\n192.0.2.1 abc.test\n::1 localhost a.test",
                "255.255.255.255 a.test b.test\n127.0.0.1 ads.test\n0 tracker.test",
                "2001:db8::1 foo.test\n::1%zone bad.test\nff02::1 ip6-allnodes",
                "localhost\n127.1\n999.0.0.0 ads.test\n0.0.0.0\n$_test\n0x7a",
                "||abc.test^$third-party\n@@foo.test\n||a^b^\n||^\n!#if\nfoo.test #?#.banner",
                "foo.test ## title\nexample.org##.ad\nDOMAIN,,Reject\nDOMAIN,x.test,Proxy",
                "bücher.test\nxn--bcher-kva.test\nxn--a.test\nxn--55qx5d.cn\nfoo.xn--55qx5d.cn",
                maximum + ".\n" + maximum + "x\n" + "a" * 64 + ".test",
                "s3.amazonaws.com\nfoo.s3.amazonaws.com\nabc.ck\nwww.ck\nabc.github.io\nco.uk",
                "city.kawasaki.jp\noffice.kawasaki.jp\n@@||github.io^\n@@||com^",
                "github.com\napi.github.com\nother.github.com\nwindowsupdate.com\nlogin.live.com",
                "google.com\npagead.google.com\ncdn.windowsupdate.com\n@@||apple.com^",
                "test\u0000.test\nbad\u2028.test\nmore\u009f.test\nbad\u2029.test",
                "a.test\nA.test.\n@@||a.test^\n||a.test^\n@@||b.test^\nb.test",
                "#" + "a" * 65535, "a.test\n" * 1000,
            )
        ])

    def test_wildcard_bases_and_exceptions(self):
        self.check_parity([
            ("keep.test\n||KAWASAKI.JP.^", {"strict": True}),
            ("keep.test\n@@||kawasaki.jp^", {}),
            ("keep.test\ncity.kawasaki.jp\nsite.office.kawasaki.jp", {"strict": True}),
            ("keep.test", {"baseline": "keep.test\nkawasaki.jp", "maxFindings": 0}),
        ])

    def test_comparisons_and_diagnostics(self):
        old = "a.test\nb.test\nc.test\nd.test\n@@||ok.test^"
        new = "a.test\nb.test\nz.test\nok.test\n@@||c.test^"
        rows = [f"d{i}.test" for i in range(512)]
        self.check_parity([
            (new, {"baseline": old, "maxDrop": 0, "maxRemoved": limit})
            for limit in (None, 0, 49, 50, 51, 100)
        ] + [
            (new, {"baseline": "bad..test\na.test"}),
            (new, {"baseline": old + "\na.test", "strict": True}),
            ("\n".join(rows[:-1]), {"baseline": "\n".join(rows)}),
            ("a.test\nb.test", {"baseline": "a.test\nb.test\nc.test", "maxRemoved": 33}),
            ("a.test\n@@||a.test^\nco.uk", {"baseline": old, "maxDrop": 50, "maxRemoved": 10}),
        ] + [
            ("a.test\nA.test\nco.uk\nb..test", {"maxFindings": limit})
            for limit in (0, 1, 2, 3, 4)
        ])

    def test_internationalized_name_revisions(self):
        baseline = "||xn--bcher-kva.test^"
        candidate = "0.0.0.0 XN--BCHER-KVA.TEST."
        self.check_parity([
            (candidate, {"baseline": baseline, "strict": True}),
            (candidate + "\nxn--bcher-kva.test", {"baseline": baseline, "strict": True}),
            ("ok.test\nbücher.test\nxn--a.test", {}),
        ])

    def test_duplicate_changes(self):
        old = "a.test\nA.test.\nb.test\nb.test\n@@||ok.test^\n@@||OK.test^"
        moved = "b.test\n@@||ok.test^\na.test\n||a.test^\n@@||ok.test^\n0.0.0.0 b.test"
        self.check_parity([
            (text, {"baseline": baseline, "strict": strict, "maxFindings": limit})
            for baseline, text in (
                (old, moved),
                (old, moved + "\na.test"),
                (old, "a.test\nb.test"),
                (old, "a.test\nb.test\nok.test\nok.test"),
                (old, "a.test\na.test\n@@||a.test^\na.test\nb.test"),
                (old, "a.test\n" * 120 + "b.test"),
                (old + "\nbad..test", moved),
            )
            for strict in (False, True)
            for limit in (0, 1, 100)
        ])

    def test_mixed_lists(self):
        rng = random.Random(101)
        pool = [
            "a.test", "A.test.", "@@||a.test^", "b.test", "||b.test^", "# note", "##.banner",
            "0.0.0.0 x.test z.test", "co.uk", "ad.google.com", "windowsupdate.com", "bad..test",
            "||ads.test^$3p", "::1 localhost", "DOMAIN,y.test,REJECT", "DOMAIN,a.test,Proxy",
        ]
        self.check_parity([
            (
                rng.choice(["\r", "\n", "\r\n"]).join(rng.choices(pool, k=rng.randint(1, 80))),
                {
                    "strict": rng.choice([True, False]),
                    "baseline": "\n".join(rng.choices(pool[:7], k=6)),
                    "maxDrop": rng.randrange(101),
                    "maxRemoved": rng.randrange(101),
                    "maxFindings": rng.randrange(25),
                },
            )
            for _ in range(48)
        ])

    def test_demo_limits(self):
        cases = [
            ("a.test\n" * 1001, {}, "1,000 lines"),
            ("#é" + "a" * 65534, {}, "64 KiB"),
            ("a.test", {"baseline": "a" * 65537}, "baseline"),
            ("a.test", {"strict": "false"}, "boolean"),
            ("a.test", {"maxDrop": 101}, "maxDrop"),
            ("a.test", {"maxRemoved": -1}, "maxRemoved"),
            ("a.test", {"maxFindings": 0.5}, "maxFindings"),
            ("a.test", {"maxRemoved": 10}, "baseline"),
        ]
        data = run_js([(text, options) for text, options, _ in cases])
        for (_, _, expected), report in zip(cases, data["reports"], strict=True):
            self.assertIn(expected, report["error"])


    def test_common_hosts_file_boilerplate_rows(self):
        rows = (
            "127.0.0.1 localhost",
            "0.0.0.0 ads.example.test",
            "fe80::1%lo0 localhost",
            "0.0.0.0 0.0.0.0",
            "127.0.0.1 local",
            "0.0.0.0 a.example.test bad_alias.test",
        )
        self.check_parity([
            (f"keep.example.test{newline}{row}{newline}", {})
            for row in rows
            for newline in ("\n", "\r\n")
        ])


    def test_conditional_filter_directives(self):
        text = "!#if demo\n||ads.test^\n!#else\n||stats.test^\n!#endif\n"
        self.check_parity([(text, {}), (text, {"strict": True})])

if __name__ == "__main__":
    unittest.main()
