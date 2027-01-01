# NetBlock Validator

[![Validator CI](https://github.com/Kswami3/netblock-validator/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Kswami3/netblock-validator/actions/workflows/ci.yml)
[![PyPI release](https://img.shields.io/pypi/v/netblock-validator)](https://pypi.org/project/netblock-validator/)
[![Python 3.11 or newer](https://img.shields.io/badge/Python-3.11%2B-306998)](https://pypi.org/project/netblock-validator/)
[![Get the GitHub Action](https://img.shields.io/badge/GitHub%20Marketplace-NetBlock%20Validator-27589B)](https://github.com/marketplace/actions/netblock-validator)

**Check DNS blocklists and hosts files before publishing an update.** Find missing domains, duplicate entries, conflicting exceptions and rules that could block essential services. Use the command line, Python API or GitHub Action.

Validation runs offline on Python 3.11+ with no runtime dependencies. It reads local files or standard input, leaves your lists and DNS settings untouched, and needs no server or certificate.

[Live demo](https://kswami3.github.io/netblock-validator/#demo) · [Install](#install-and-check-a-list) · [Compare revisions](#catch-replacements-in-a-list-of-the-same-size) · [Supported rules](#what-counts-as-a-rule) · [Python API](#use-the-python-api) · [GitHub Actions](#github-actions) · [Contribute](#development)

Try the [interactive examples](https://kswami3.github.io/netblock-validator/) to find a duplicate, spot a protected service or compare two lists of the same size. The browser demo processes text locally. Use the Python validator for release checks and large lists.

[Read the 0.2.0 validation report](https://github.com/Kswami3/netblock-validator/blob/main/docs/validation-0.2.0.md) for six comparisons across StevenBlack, HaGeZi and oisd lists. In one week, oisd small grew by 1,674 names while losing 493 from the previous list.

## Install and check a list

Install [NetBlock Validator from PyPI](https://pypi.org/project/netblock-validator/) in a Python 3.11+ virtual environment. Try a synthetic list from standard input first.

```sh
python -m pip install netblock-validator
netblock-validator --version
echo ads.example.test | netblock-validator - --strict
```

Expect `PASS (strict)` with one accepted block. To check your own file, run `netblock-validator hosts.txt --strict` from its directory. Reports may include domain names. Keep private lists and reports out of public logs.

To reproduce [release 0.2.1](https://pypi.org/project/netblock-validator/0.2.1/), use `python -m pip install netblock-validator==0.2.1`.

## Catch replacements in a list of the same size

If a list of 100 domains loses 20 and adds 20 others, a count check reports no shrinkage. Set `--max-removed` to catch lost names even when the total stays flat.

```python
from netblock_validator import validate

before = "".join(f"d{i}.example.test\n" for i in range(100))
after = "".join(f"d{i}.example.test\n" for i in range(20, 120))
report = validate(after, baseline=before, max_drop=10, max_removed=10)

assert report.candidate.blocks == 100
assert report.comparison.drop_percent == 0
assert report.comparison.removed_percent == 20
assert not report.passed
assert [finding.code for finding in report.findings] == ["removed-limit"]
```

For files, run `netblock-validator candidate.txt --baseline previous.txt --max-drop 10 --max-removed 10`. Keep the baseline in a trusted revision. Choose limits that fit your normal updates and review intentional removals before enforcing them in CI.

### Try the sample files

To try the bundled examples without installing a package, clone the [source repository](https://github.com/Kswami3/netblock-validator). From the root of the checkout, compare the two sample releases.

```sh
python -m netblock_validator examples/clean.txt --baseline examples/baseline.txt --strict
```

The clean update keeps all ten original domains and adds one block and one exception. Now run the intentionally broken update.

```sh
python -m netblock_validator examples/regression.txt --baseline examples/baseline.txt
```

The second command exits with code 1. The excerpt below shows the errors and how many duplicate copies were added, carried over or resolved. [Try an editable comparison](https://kswami3.github.io/netblock-validator/?example=duplicates#demo) in your browser.

```text
FAIL   Errors: 3   Warnings: 1
Baseline   10 blocks, 0 exceptions, 0 duplicates, 0 conflicts
Candidate  3 blocks, 1 exception, 1 duplicate, 0 conflicts
Change     +0 / -7 blocks, +1 / -0 exceptions
Duplicates 1 new, 0 existing, 0 resolved
Net drop   70% (limit 50%)
Removed    70% of baseline

candidate:5  error [protected] windowsupdate.com - Remove this block to preserve a protected service.
candidate:6  error [public-suffix] co.uk - Narrow this rule to a host below the public suffix.
comparison  error [size-drop] Lost 7 net blocks out of 10, above the 50% drop limit.
candidate:7  warning [duplicate] ads.example.test - Already present on line 2. Keep one copy.
```

The sample lists are test data. Keep them out of live resolvers.

See [how to review duplicate changes](https://github.com/Kswami3/netblock-validator/blob/main/examples/duplicates-walkthrough.md) when the number of blocks stays the same.

## Use it in a release check

Run directly as above or install the local project in a virtual environment with `python -m pip install .` to get the `netblock-validator` command. Building from source can require downloading the build backend. A built wheel can be installed offline with `python -m pip install --no-index --no-deps netblock_validator-0.2.1-py3-none-any.whl`.

```sh
netblock-validator examples/clean.txt --protect login.example.test --strict
netblock-validator examples/clean.txt --baseline examples/baseline.txt --max-drop 10 --max-removed 20 --format json
```

Keep a reviewed baseline outside the change under test. If a pull request can replace both inputs, a comparison alone cannot enforce your release policy.

| Option | Behavior |
| --- | --- |
| `LIST` | Candidate path. Use `-` for standard input. |
| `--baseline FILE` | Previous revision. One input can come from standard input. |
| `--max-drop N` | Allow at most N% decrease in the number of distinct accepted blocks. Default 50 with a baseline. |
| `--max-removed N` | Allow at most N% of the original block names to disappear. Disabled by default. |
| `--protect HOST` | Reject blocks of this host, its parents and its subdomains. Repeat for more hosts. Applies to both inputs. Use a specific host below a public suffix, including for wildcard suffixes. |
| `--strict` | Treat warnings in either input as failures. |
| `--format text` or `--format json` | Human-readable report by default or a JSON document, schema version 1. |
| `--max-findings N` | Keep up to N diagnostics, errors first. Default 25, range 0–1000. Counts and the decision always include all findings. |
| `--version`, `--help` | Print version or usage. |

Both percentage limits require a baseline and take whole numbers from 0 to 100. Equality passes. For example, replacing 80 of 100 names with 80 new names gives a **0% net drop** and **80% removed**. Use both checks when a stable count might hide lost entries.

| Exit | Meaning |
| --- | --- |
| `0` | Pass. Check warnings unless using strict mode. |
| `1` | Validation failed. The report is on standard output. |
| `2` | Input or usage error. Read standard error. No report is produced. |

### Save the counts as CSV

[Export a report as CSV](https://github.com/Kswami3/netblock-validator/blob/main/examples/report_to_csv.py) with Python 3.11+ and the standard library. From the repository root, pipe a schema 1 report into the example to get a header and one row of counts.

```sh
python -m netblock_validator examples/clean.txt --baseline examples/baseline.txt --format json | python examples/report_to_csv.py -
```

```text
verdict,errors,warnings,omitted,blocks,exceptions,duplicates,conflicts,baseline_blocks,added,removed,exceptions_added,exceptions_removed,duplicates_new,duplicates_existing,duplicates_resolved
pass,0,0,0,11,1,0,0,10,1,0,1,0,0,0,0
```

For a saved report, use `python examples/report_to_csv.py report.json`. Both a local file and standard input (`-`) have a 64 MiB limit. Keep raw JSON private because it can include domain names. The CSV excludes names and samples.

Totals include findings hidden by `--max-findings`. The `omitted` column counts those hidden findings. Blank cells mean unavailable counts, including the three `duplicates_*` fields missing from 0.1.0 comparisons. Measured zeroes stay `0`.

Check the validator's exit status separately in CI. The exporter returns `0` even for a `fail` row. Malformed input, unsupported schema versions and invalid counts return `2` with an error on stderr and no CSV output.

## What counts as a rule?

| Format | Example |
| --- | --- |
| Plain DNS name | `ads.example.test` |
| Hosts file, including multiple aliases | `0.0.0.0 ads.example.test tracker.example.test` |
| Adblock domain rule | `\|\|ads.example.test^` |
| Adblock exception | `@@\|\|consent.example.test^` |
| Shadowrocket rejection | `DOMAIN,ads.example.test,REJECT` or `DOMAIN-SUFFIX,ads.example.test,REJECT` |

Names use ASCII hostname syntax. A single trailing dot and ASCII case differences are normalized. Punycode must round-trip through Python's built-in IDNA codec. Convert non-ASCII input before validating. The parser skips blank lines, ordinary comments beginning with `#`, `!` or `;`, section headers and common local hosts aliases. A space before `#` starts a trailing comment.

Hosts markers are `0.0.0.0`, `127.0.0.1`, `::`, `::1`, `0` and `255.255.255.255`. An invalid alias rejects the row. Mappings to other addresses are skipped with a warning.

- **Errors** include malformed names or rules, conflicting blocks and exceptions for the same name, a list with no accepted blocks, and breaches of either comparison limit. Public suffixes and the bases of wildcard entries on the Public Suffix List fail as blocks or exceptions. Explicit exceptions in the suffix list are honored.
- **Warnings** include duplicate names on the same side, unsupported filter syntax, and hosts redirects. URL patterns, rule modifiers, cosmetic filters and non-reject routes are outside the supported subset. Conditional directives are flagged and lines inside them are evaluated individually. Use strict mode when unsupported syntax should stop the build.
- **Protection** covers the bundled [Public Suffix List](https://github.com/Kswami3/netblock-validator/blob/v0.2.1/NOTICE.md), including private registrations, plus [selected essential hosts, subtrees and shared service roots](https://github.com/Kswami3/netblock-validator/blob/v0.2.1/netblock_validator/_protected.py). The snapshot can age. Review it when releasing. A passing check cannot guarantee every service will work.
- **Counting** uses distinct accepted block names. Conflicts and rejected names are excluded. Exceptions are counted separately. The comparison checks names, so it does not simulate engine-specific subdomain matching, precedence or traffic. A baseline with errors prevents comparison and fails validation.
- **Limits** are 64 MiB per list, 64 KiB per line including line endings, and one million distinct accepted names per list. Use UTF-8 with an optional initial BOM. Reports may contain names and up to five added and removed examples. Keep reports from private lists out of public logs.

## Use the Python API

```python
from netblock_validator import validate

report = validate(
    "ads.example.test\ntracker.example.test\n",
    baseline="ads.example.test\n",
    max_removed=0,
    strict=True,
)
assert report.passed
assert report.comparison.added == 1
print(report.as_dict())
```

When a comparison is available, `comparison.duplicates_new`, `duplicates_existing` and `duplicates_resolved` count extra copies of each normalized rule. Blocks and exceptions are separate. If `ads.example.test` occurs twice in the baseline and three times in the candidate, that is one existing duplicate and one new one, regardless of line order. These counts do not depend on `--max-findings`. Both lists still produce warnings for duplicates, and `--strict` still fails on any warning.

Strings are list contents. For large inputs, pass open text files or other iterables of lines. Invalid arguments and exceeded limits raise `ValueError`. The JSON report includes both summaries, the comparison when available, ordered findings, totals, the configured thresholds and the `passed` decision. Each finding includes source, line where applicable, severity, code, message and optional domain.

## GitHub Actions

For a plain hosts file, copy the [complete pull request workflow](https://github.com/Kswami3/netblock-validator/blob/main/examples/hosts-pull-request.yml) to `.github/workflows/hosts.yml`. It compares `lists/hosts.txt` with the file at the PR base commit and fails if that file is missing. For a new list, start with just the validation step after checkout and Python setup, omitting `baseline` and `max-removed`. Add the comparison once the list is on the base branch.

Try the workflow on a test PR before making the `validate` job a required check. Use a public synthetic list because findings can appear in logs. For example, run these commands in an empty directory with Validator 0.2.1 installed:

```sh
for n in 1 2 3 4 5 6 7 8 9 10; do
  echo "0.0.0.0 ads$n.example.test"
done > before.txt
cp before.txt added.txt
echo "0.0.0.0 ads11.example.test" >> added.txt
sed 's/ads9\./ads11./; s/ads10\./ads12./' before.txt > replaced.txt
python -m netblock_validator added.txt --baseline before.txt --max-removed 10 --strict
python -m netblock_validator replaced.txt --baseline before.txt --max-removed 10 --strict
```

The addition passes with 11 entries and no removals. The replacement fails with 10 entries because it removed two of the original ten (20%).


The [composite action](https://github.com/Kswami3/netblock-validator/blob/v0.2.1/action.yml) needs Bash and Python 3.11+ available as `python`. The [CI workflow](https://github.com/Kswami3/netblock-validator/blob/v0.2.1/.github/workflows/ci.yml) demonstrates checkout, Python setup and the local action on Windows and Ubuntu.

In your repository, add a step after checkout and Python setup. Change the candidate and baseline to files in your workspace. For the first check of a list, omit `baseline` and the two percentage limits.

```yaml
- name: Validate the proposed list
  uses: Kswami3/netblock-validator@685f985c507ae282f0463c2509ffe395361b2616 # v0.2.1
  with:
    candidate: lists/hosts.txt
    baseline: lists/previous.txt
    max-drop: "10"
    max-removed: "20"
    strict: "true"
    format: text
```

The example pins the [v0.2.1 commit](https://github.com/Kswami3/netblock-validator/commit/685f985c507ae282f0463c2509ffe395361b2616). The action runs the code at that revision without installing a PyPI package. Use paths relative to the calling repository's checkout. Links resolving outside it and parent-directory references are rejected. The action writes to the job log and fails the step on nonzero exit. Use the CLI directly to save a standalone JSON document. Use read-only repository permissions and avoid exposing secrets to untrusted pull requests.

See the [GitHub Marketplace action](https://github.com/marketplace/actions/netblock-validator) and [NetBlock's built-in list check](https://github.com/Kswami3/netblock/blob/09efa21ce0391eab3f806eab8c614550f0cf53c8/.github/workflows/checks.yml) for a working integration.

## Development

Browse [good first issues](https://github.com/Kswami3/netblock-validator/issues?q=is%3Aissue%20is%3Aopen%20label%3A%22good%20first%20issue%22) or [all open issues](https://github.com/Kswami3/netblock-validator/issues). The [baseline correction walkthrough (#17)](https://github.com/Kswami3/netblock-validator/issues/17) shows the scope of a first documentation task. For a larger change, see [counts-only CLI output for CI (#3)](https://github.com/Kswami3/netblock-validator/issues/3). Check existing pull requests and comment on the issue before you start.

For examples of past work, see the [hosts workflow](https://github.com/Kswami3/netblock-validator/pull/4) and [duplicate comparison](https://github.com/Kswami3/netblock-validator/pull/5). You can also [report an incorrect result](https://github.com/Kswami3/netblock-validator/issues/new/choose) with a small `.test` example and expected outcome. Run the Python checks from a checkout with Python 3.11 or later.

```sh
python -m unittest discover -s tests -v
```

See the [contributor guide](https://github.com/Kswami3/netblock-validator/blob/main/CONTRIBUTING.md) for test examples and [security reporting](https://github.com/Kswami3/netblock-validator/blob/main/SECURITY.md) for private disclosures.

Code is [MIT licensed](https://github.com/Kswami3/netblock-validator/blob/v0.2.1/LICENSE). The included Public Suffix List retains its [MPL 2.0 license](https://github.com/Kswami3/netblock-validator/blob/v0.2.1/MPL-2.0.txt). See [sources and snapshot details](https://github.com/Kswami3/netblock-validator/blob/v0.2.1/NOTICE.md).
