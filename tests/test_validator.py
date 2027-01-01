"""Offline policy and comparison tests against the public Python API."""

import json
import unittest
from pathlib import Path
from unittest.mock import patch

from netblock_validator import Report, validate
from netblock_validator.policy import is_suffix


def blocks(count, prefix="host"):
    return "\n".join(f"{prefix}{i}.test" for i in range(count))


def codes(report):
    return [finding.code for finding in report.findings]


class PolicyTests(unittest.TestCase):
    def test_wildcard_bases_cannot_cover_the_whole_namespace(self):
        # Use a synthetic suffix tree to check the base, its children and a PSL exception.
        rules = ({"test"}, {"schools.test"}, {"city.schools.test"})
        with patch("netblock_validator.policy._suffix_rules", return_value=rules):
            for name in ("schools.test", "district.schools.test"):
                self.assertTrue(is_suffix(name))
                for prefix in ("||", "@@||"):
                    with self.subTest(name=name, prefix=prefix):
                        report = validate(f"keep.test\n{prefix}{name.upper()}.^", strict=True)
                        self.assertFalse(report.passed)
                        self.assertEqual(codes(report), ["public-suffix"])
                        self.assertEqual(report.candidate.blocks, 1)
                        self.assertEqual(report.candidate.exceptions, 0)
            allowed = "city.schools.test\nsite.district.schools.test\notherschools.test"
            self.assertTrue(validate(allowed, strict=True).passed)

    def test_suffix_rules_and_registrable_neighbours(self):
        # Exact, wildcard, exception, private registry, and the A-label for 公司.cn.
        for suffix, registrable in (
            ("co.uk", "test.co.uk"),
            ("abc.ck", "site.abc.ck"),
            ("abc.ck", "www.ck"),
            ("kawasaki.jp", "city.kawasaki.jp"),
            ("office.kawasaki.jp", "city.kawasaki.jp"),
            ("s3.amazonaws.com", "bucket.s3.amazonaws.com"),
            ("github.io", "project.github.io"),
            ("xn--55qx5d.cn", "example.xn--55qx5d.cn"),
            ("internal", "host.internal"),
        ):
            with self.subTest(suffix=suffix, registrable=registrable):
                self.assertTrue(is_suffix(suffix))
                self.assertFalse(is_suffix(registrable))
                report = validate([suffix.upper() + ".", registrable])
                self.assertEqual(codes(report), ["public-suffix"])
                self.assertEqual(report.findings[0].domain, suffix)
                self.assertEqual(report.candidate.blocks, 1)

    def test_suffix_exceptions_are_too_broad_even_when_allowing(self):
        report = validate("ads.test\n@@||com^\n@@||co.uk^\n@@||a.ck^")
        self.assertEqual(codes(report), ["public-suffix"] * 3)
        self.assertEqual(report.candidate.exceptions, 0)

    def test_default_protection_respects_distinct_scopes(self):
        report = validate(
            [
                "cdn.windowsupdate.com",
                "github.com",
                "google.com",
                "collector.github.com",
                "ads.google.com",
                "notwindowsupdate.com",
                "@@||login.microsoftonline.com^",
            ]
        )
        self.assertEqual(codes(report), ["protected", "protected", "protected-apex"])
        self.assertEqual([item.line for item in report.findings], [1, 2, 3])
        self.assertEqual((report.candidate.blocks, report.candidate.exceptions), (3, 1))

    def test_custom_protection_covers_parents_and_descendants_with_label_boundaries(self):
        report = validate(
            [
                "example.test",
                "login.example.test",
                "a.b.login.example.test",
                "otherlogin.example.test",
                "login.example.test.invalid",
                "ads.example.test",
                "@@||login.example.test^",
            ],
            protect="LOGIN.Example.Test.",
        )
        self.assertEqual(codes(report), ["custom-protected"] * 3)
        self.assertEqual([item.line for item in report.findings], [1, 2, 3])
        self.assertEqual((report.candidate.blocks, report.candidate.exceptions), (3, 1))

    def test_protection_is_applied_to_both_revisions_and_is_scoped_to_one_call(self):
        protected = (name for name in ("first.test", "second.test"))
        report = validate(
            "ads.test\nfirst.test",
            baseline="ads.test\nsecond.test",
            protect=protected,
        )
        self.assertEqual(codes(report), ["custom-protected"] * 2)
        self.assertEqual([f.source for f in report.findings], ["baseline", "candidate"])
        self.assertIsNone(report.comparison)
        self.assertTrue(validate("first.test\nsecond.test").passed)

    def test_bad_protection_cannot_silently_disable_a_check(self):
        for name in ("", "co.uk", "github.io", "a.ck", "kawasaki.jp", "local", "*.<bad>", "127.0.0.1"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                validate("ads.test", protect=[name])


class ReportTests(unittest.TestCase):
    def test_report_without_baseline_is_json_safe(self):
        report = validate("\ufeff# header\r\n0.0.0.0 a.test b.test\r\n@@||ok.test^\n")
        self.assertIsInstance(report, Report)
        self.assertTrue(report.passed)
        self.assertIsNone(report.baseline)
        self.assertIsNone(report.comparison)
        data = json.loads(json.dumps(report.as_dict(), allow_nan=False))
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(
            data["candidate"],
            {
                "lines": 3,
                "blocks": 2,
                "exceptions": 1,
                "duplicates": 0,
                "conflicts": 0,
            },
        )

    def test_no_usable_blocks_fails(self):
        for content in ("", "# note\n\n", "@@||ok.test^", "0.0.0.0 localhost", "co.uk"):
            with self.subTest(content=content):
                report = validate(content)
                self.assertFalse(report.passed)
                self.assertEqual(report.candidate.blocks, 0)
                self.assertIn("empty-list", codes(report))
                self.assertIsNone(report.findings[-1].line)

    def test_duplicates_across_formats_count_once_and_strict_changes_only_verdict(self):
        content = "AdS.TEST.\n||ads.test^\n0.0.0.0 ads.test\n@@||ok.test^\n@@||OK.test^"
        ordinary = validate(content)
        strict = validate(content, strict=True)
        self.assertTrue(ordinary.passed)
        self.assertFalse(strict.passed)
        self.assertEqual((strict.errors, strict.warnings), (0, 3))
        self.assertEqual(ordinary.findings, strict.findings)
        self.assertEqual([item.line for item in strict.findings], [2, 3, 5])
        self.assertEqual(strict.candidate.duplicates, 3)
        self.assertEqual((strict.candidate.blocks, strict.candidate.exceptions), (1, 1))

    def test_conflict_excludes_both_rules_once_in_either_order(self):
        for first, second in (("ads.test", "@@||ADS.test^"), ("@@||ads.test^", "ADS.test.")):
            with self.subTest(first=first):
                report = validate(["kept.test", first, second, first, second, "more.ads.test"])
                self.assertFalse(report.passed)
                self.assertEqual(codes(report), ["conflict"])
                self.assertEqual(report.findings[0].line, 3)
                self.assertIn("line 2", report.findings[0].message)
                self.assertEqual(report.candidate.conflicts, 1)
                self.assertEqual((report.candidate.blocks, report.candidate.exceptions), (2, 0))

    def test_later_errors_displace_warnings_without_changing_totals(self):
        content = "one.test\none.test\none.test\ninvalid..test\nco.uk"
        for limit, expected in (
            (0, []),
            (1, ["invalid-domain"]),
            (3, ["invalid-domain", "public-suffix", "duplicate"]),
        ):
            with self.subTest(limit=limit):
                report = validate(content, max_findings=limit)
                self.assertFalse(report.passed)
                self.assertEqual(codes(report), expected)
                self.assertEqual((report.errors, report.warnings), (2, 2))
                self.assertEqual(report.omitted, 4 - len(expected))
        hidden = validate("ok.test\nok.test", max_findings=0, strict=True)
        self.assertFalse(hidden.passed)
        self.assertEqual((hidden.errors, hidden.warnings, hidden.omitted), (0, 1, 1))

    def test_bad_input_types_and_utf8_byte_limit(self):
        with self.assertRaises(TypeError):
            validate(["ok.test", b"other.test"])
        with self.assertRaisesRegex(ValueError, "baseline line 2"):
            validate("ok.test", baseline=["ok.test", "#" + "é" * 32768])
        self.assertTrue(validate(["#" + "a" * 65535, "ok.test"]).passed)

    def test_strict_requires_an_actual_boolean(self):
        for invalid in ("false", 0, 1, None):
            with (
                self.subTest(strict=invalid),
                self.assertRaisesRegex((ValueError, TypeError), "strict"),
            ):
                validate("a.test", strict=invalid)

    def test_stream_limits_count_distinct_names_and_cumulative_bytes(self):
        with patch("netblock_validator.validator.MAX_NAMES", 2):
            self.assertTrue(validate(["a.test", "a.test", "b.test"]).passed)
            with self.assertRaisesRegex(ValueError, "candidate"):
                validate(["a.test", "b.test", "@@||third.test^"])
        with patch("netblock_validator.validator.MAX_BYTES", 12):
            self.assertTrue(validate(["a.test", "b.test"]).passed)
            with self.assertRaisesRegex(ValueError, "baseline"):
                validate("a.test", baseline=iter(["a.test", "b.test", "#"]))
        with patch("netblock_validator.validator.MAX_BYTES", 13):
            self.assertTrue(validate("a.test\nb.test").passed)
            with self.assertRaisesRegex(ValueError, "candidate"):
                validate("a.test\r\nb.test")


class ComparisonTests(unittest.TestCase):
    def test_internationalized_name_is_stable_across_revision_formats(self):
        baseline = "||xn--bcher-kva.test^"
        candidate = "0.0.0.0 XN--BCHER-KVA.TEST."
        same = validate(candidate, baseline=baseline, strict=True)
        self.assertTrue(same.passed)
        self.assertEqual((same.baseline.blocks, same.candidate.blocks), (1, 1))
        self.assertEqual((same.comparison.added, same.comparison.removed), (0, 0))
        self.assertEqual(same.comparison.duplicates_new, 0)

        duplicate = validate(
            candidate + "\nxn--bcher-kva.test", baseline=baseline, strict=True
        )
        self.assertFalse(duplicate.passed)
        self.assertEqual((duplicate.baseline.blocks, duplicate.candidate.blocks), (1, 1))
        self.assertEqual((duplicate.comparison.added, duplicate.comparison.removed), (0, 0))
        self.assertEqual(duplicate.candidate.duplicates, 1)
        self.assertEqual(duplicate.comparison.duplicates_new, 1)
        self.assertEqual(codes(duplicate), ["duplicate"])
        self.assertEqual(duplicate.findings[0].domain, "xn--bcher-kva.test")

    def test_invalid_internationalized_names_are_not_normalized_to_blocks(self):
        report = validate("ok.test\nbücher.test\nxn--a.test")
        self.assertFalse(report.passed)
        self.assertEqual(report.candidate.blocks, 1)
        self.assertEqual(report.errors, 2)
        self.assertEqual(codes(report), ["invalid-domain", "invalid-domain"])
        self.assertEqual([finding.line for finding in report.findings], [2, 3])

    def test_exact_drop_threshold_is_inclusive(self):
        for kept, limit, passed in ((5, 50, True), (4, 50, False), (10, 0, True), (9, 0, False)):
            with self.subTest(kept=kept, limit=limit):
                report = validate(blocks(kept), baseline=blocks(10), max_drop=limit)
                self.assertEqual(report.passed, passed)
                self.assertEqual(report.comparison.drop_percent, 10 * (10 - kept))
                self.assertEqual(codes(report), [] if passed else ["size-drop"])

    def test_fractional_losses_are_not_truncated_before_comparison(self):
        report = validate(blocks(2), baseline=blocks(3), max_drop=33, max_removed=33)
        self.assertFalse(report.passed)
        self.assertEqual(codes(report), ["size-drop", "removed-limit"])
        for finding in report.findings:
            self.assertEqual(finding.source, "comparison")
            self.assertIsNone(finding.line)
        self.assertAlmostEqual(report.comparison.drop_percent, 100 / 3, places=6)
        self.assertTrue(validate(blocks(2), baseline=blocks(3), max_drop=34, max_removed=34).passed)

    def test_replacements_mask_size_loss_but_do_not_mask_removals(self):
        baseline = blocks(4)
        candidate = blocks(2) + "\n" + blocks(3, "new")
        for limit, passed in ((None, True), (50, True), (49, False), (0, False)):
            with self.subTest(limit=limit):
                report = validate(candidate, baseline=baseline, max_drop=0, max_removed=limit)
                self.assertEqual(report.passed, passed)
                self.assertEqual(codes(report), [] if passed else ["removed-limit"])
                change = report.comparison
                self.assertEqual((change.added, change.removed), (3, 2))
                self.assertEqual((change.drop_percent, change.removed_percent), (0, 50))

    def test_switching_polarity_counts_each_side_separately(self):
        old = "stay.test\nwas-blocked.test\n@@||was-allowed.test^\n@@||still-allowed.test^"
        new = "STAY.test.\n@@||was-blocked.test^\nwas-allowed.test\n@@||still-allowed.test^"
        change = validate(new, baseline=old).comparison
        self.assertEqual((change.added, change.removed), (1, 1))
        self.assertEqual(change.added_sample, ["was-allowed.test"])
        self.assertEqual(change.removed_sample, ["was-blocked.test"])
        self.assertEqual((change.exceptions_added, change.exceptions_removed), (1, 1))
        self.assertEqual(change.removed_percent, 50)

    def test_duplicate_lines_and_exceptions_do_not_change_the_denominator(self):
        old = "a.test\nA.test.\n||b.test^\n@@||ok.test^"
        report = validate("a.test\na.test", baseline=old, max_drop=50, max_removed=50)
        self.assertTrue(report.passed)
        self.assertEqual(report.warnings, 2)
        self.assertEqual(report.baseline.blocks, 2)
        self.assertEqual(report.comparison.drop_percent, 50)
        self.assertEqual(report.comparison.removed_percent, 50)
        self.assertEqual(report.comparison.exceptions_removed, 1)

    def test_compare_duplicate_occurrences_by_normalized_rule(self):
        old = "a.test\nA.TEST.\nb.test\n@@||ok.test^\n@@||ok.test^"
        moved = "@@||ok.test^\nb.test\n||a.test^\n@@||OK.test^\na.test"
        for candidate, expected in (
            (old, (0, 2, 0)),
            (moved, (0, 2, 0)),
            (moved + "\na.test", (1, 2, 0)),
            ("a.test\nb.test", (0, 0, 2)),
            ("a.test\nb.test\nok.test\nok.test", (1, 0, 2)),
        ):
            with self.subTest(candidate=candidate):
                result = validate(candidate, baseline=old)
                self.assertTrue(result.passed)
                diff = result.comparison
                self.assertEqual(
                    (diff.duplicates_new, diff.duplicates_existing, diff.duplicates_resolved),
                    expected,
                )

    def test_strict_baseline_warning_fails_without_losing_comparison(self):
        report = validate("a.test", baseline="a.test\nA.test.\nb.test", strict=True)
        self.assertFalse(report.passed)
        self.assertEqual((report.errors, report.warnings), (0, 1))
        self.assertEqual(codes(report), ["duplicate"])
        self.assertEqual(report.findings[0].source, "baseline")
        self.assertEqual(report.comparison.removed_sample, ["b.test"])

    def test_invalid_baseline_skips_comparison_and_still_checks_candidate(self):
        for baseline in ("", "b.test\nco.uk", "a.test\n@@||a.test^", "b.test\nbad..test"):
            with self.subTest(baseline=baseline):
                report = validate("kept.test", baseline=baseline)
                self.assertFalse(report.passed)
                self.assertIsNone(report.comparison)
                self.assertEqual({item.source for item in report.findings}, {"baseline"})
                self.assertEqual(report.candidate.blocks, 1)
        both = validate("kept.test\nbad..test", baseline="bad..test")
        self.assertEqual({item.source for item in both.findings}, {"baseline", "candidate"})
        self.assertIsNone(both.comparison)

    def test_invalid_candidate_entries_do_not_pad_retained_count(self):
        report = validate("a.test\nb.test\n@@||b.test^\nco.uk", baseline="a.test\nb.test")
        self.assertFalse(report.passed)
        self.assertEqual(report.comparison.removed_sample, ["b.test"])
        self.assertEqual(report.comparison.drop_percent, 50)

    def test_pihole_domain_to_hosts_format_switch(self):
        """Offline regression for Pi-hole plain-domain to hosts-row imports.

        Supported subset exercised: plain ASCII hostnames, hosts rows with
        ``0.0.0.0`` and ``::`` markers (including multiple aliases and mixed
        ASCII case), ``#`` comment lines, and CRLF line endings.
        """
        baseline = "ads.test\r\nstats.test\r\nmetrics.test\r\n"
        candidate = "# Synthetic adlist\r\n0.0.0.0 ADS.test stats.test\r\n:: metrics.test\r\n"
        report = validate(candidate, baseline=baseline, strict=True)
        self.assertTrue(report.passed)
        self.assertEqual((report.errors, report.warnings), (0, 0))
        self.assertEqual(report.findings, [])
        self.assertEqual((report.baseline.blocks, report.candidate.blocks), (3, 3))
        self.assertEqual((report.comparison.added, report.comparison.removed), (0, 0))
        self.assertEqual((report.comparison.drop_percent, report.comparison.removed_percent), (0, 0))

        broken = "ok.test\r\n0.0.0.0 keep.test bad..test\r\n"
        invalid = validate(broken, baseline="ok.test\r\nkeep.test\r\n")
        self.assertFalse(invalid.passed)
        self.assertEqual(codes(invalid), ["invalid-hosts"])
        self.assertEqual(invalid.findings[0].line, 2)
        self.assertEqual(invalid.candidate.blocks, 1)
        self.assertEqual((invalid.comparison.added, invalid.comparison.removed), (0, 1))
        self.assertEqual(invalid.comparison.removed_sample, ["keep.test"])

    def test_duplicate_review_example_fixtures(self):
        examples = Path(__file__).resolve().parents[1] / "examples"
        before = (examples / "duplicates-before.txt").read_text(encoding="utf-8")
        after = (examples / "duplicates-after.txt").read_text(encoding="utf-8")

        limit_fail = validate(after, baseline=before, max_removed=33)
        self.assertFalse(limit_fail.passed)
        self.assertEqual((limit_fail.baseline.blocks, limit_fail.candidate.blocks), (3, 3))
        diff = limit_fail.comparison
        self.assertEqual((diff.added, diff.removed, diff.drop_percent), (1, 1, 0))
        self.assertAlmostEqual(diff.removed_percent, 100 / 3, places=6)
        self.assertEqual(
            (diff.duplicates_new, diff.duplicates_existing, diff.duplicates_resolved),
            (1, 1, 1),
        )
        self.assertIn("removed-limit", codes(limit_fail))

        limit_pass = validate(after, baseline=before, max_removed=34)
        self.assertTrue(limit_pass.passed)
        self.assertEqual(limit_pass.errors, 0)
        self.assertEqual(limit_pass.warnings, 4)

        strict_fail = validate(after, baseline=before, max_removed=34, strict=True)
        self.assertFalse(strict_fail.passed)
        self.assertEqual(strict_fail.errors, 0)
        self.assertEqual(set(codes(strict_fail)), {"duplicate"})

    def test_samples_are_bounded_and_preserve_input_order(self):
        old = [f"old{i}.test" for i in range(8, 0, -1)]
        new = [f"new{i}.test" for i in range(10, 0, -1)]
        report = validate(iter(new), baseline=iter(old), max_removed=100)
        self.assertTrue(report.passed)
        self.assertEqual((report.comparison.added, report.comparison.removed), (10, 8))
        self.assertEqual(report.comparison.added_sample, new[:5])
        self.assertEqual(report.comparison.removed_sample, old[:5])

    def test_invalid_limit_values_and_missing_baselines(self):
        for key, maximum in (("max_drop", 100), ("max_removed", 100), ("max_findings", 1000)):
            for invalid in (-1, maximum + 1, True, 1.5, "1"):
                with self.subTest(key=key, value=invalid), self.assertRaisesRegex(ValueError, key):
                    validate("a.test", baseline="a.test", **{key: invalid})
        for option in ({"max_drop": 0}, {"max_removed": 0}):
            with self.subTest(option=option), self.assertRaisesRegex(ValueError, "baseline"):
                validate("a.test", **option)


    def test_common_hosts_file_boilerplate_rows(self):
        """Capture current diagnostics for hosts rows that mix local machine
        settings with block entries. Each row is judged separately after a
        valid ``keep.example.test`` line so an empty-list error cannot mask it.
        """
        cases = (
            ("127.0.0.1 localhost", None, 1),
            ("0.0.0.0 ads.example.test", None, 2),
            ("fe80::1%lo0 localhost", "invalid-hosts", 1),
            ("0.0.0.0 0.0.0.0", "invalid-hosts", 1),
            ("127.0.0.1 local", "public-suffix", 1),
            ("0.0.0.0 a.example.test bad_alias.test", "invalid-hosts", 1),
        )
        for row, expected_code, expected_blocks in cases:
            for newline in ("\n", "\r\n"):
                with self.subTest(row=row, crlf=newline == "\r\n"):
                    report = validate(f"keep.example.test{newline}{row}{newline}")
                    self.assertEqual(report.candidate.blocks, expected_blocks)
                    self.assertEqual(codes(report), [expected_code] if expected_code else [])
        # The malformed alias rejects the whole row; no valid alias survives.
        report = validate("keep.example.test\r\n0.0.0.0 a.example.test bad_alias.test\r\n")
        self.assertEqual(report.candidate.blocks, 1)
        self.assertEqual(codes(report), ["invalid-hosts"])


    def test_conditional_filter_directives_warn_without_evaluating_branches(self):
        """Both alternative branches are checked as rules; directives only warn."""
        text = "!#if demo\n||ads.test^\n!#else\n||stats.test^\n!#endif\n"
        ordinary = validate(text)
        self.assertTrue(ordinary.passed)
        self.assertEqual(ordinary.candidate.blocks, 2)
        self.assertEqual(ordinary.candidate.exceptions, 0)
        self.assertEqual(
            [(f.code, f.line) for f in ordinary.findings],
            [("unsupported-rule", 1), ("unsupported-rule", 3), ("unsupported-rule", 5)],
        )
        strict = validate(text, strict=True)
        self.assertFalse(strict.passed)
        self.assertEqual(strict.candidate.blocks, 2)
        self.assertEqual(
            [(f.code, f.line) for f in strict.findings],
            [("unsupported-rule", 1), ("unsupported-rule", 3), ("unsupported-rule", 5)],
        )

if __name__ == "__main__":
    unittest.main()
