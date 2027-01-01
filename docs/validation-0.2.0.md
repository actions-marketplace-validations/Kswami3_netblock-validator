# NetBlock Validator 0.2.0 on public blocklists

31 December 2026 · [Validator 0.2.0](https://pypi.org/project/netblock-validator/0.2.0/) · [Source](https://github.com/Kswami3/netblock-validator/tree/010e134ad50442eeca423e77a904d225921e7393) · [Try a small example](https://kswami3.github.io/netblock-validator/?example=duplicates#demo)

**A growing list can still lose names.** Over a week, oisd small gained 2,167 names and lost 493. Its total grew by 1,674. A check for any decrease in size passed. A separate check for any removal flagged the 493 missing names. A removal may be intentional, so review it against the list’s release policy.

## Six comparisons across five lists

Each comparison allowed up to 10% net shrinkage and up to 10% removal of original block names. Strict mode also fails on warnings in either file. **Four comparisons passed with these limits, three of them in strict mode.**

| List and interval | Accepted blocks before → after | Added | Removed | Errors / warnings | Standard | Strict |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| oisd small · week | 69,749 → 71,423 | 2,167 | 493 | 0 / 0 | Pass | Pass |
| oisd small · hour | 71,440 → 71,423 | 0 | 17 | 0 / 0 | Pass | Pass |
| StevenBlack source | 3,127 → 3,129 | 2 | 0 | 0 / 4 | Pass | Fail |
| HaGeZi Samsung | 199 → 194 | 0 | 5 | 0 / 0 | Pass | Pass |
| HaGeZi Normal | 197,336 → 197,420 | — | — | 12 / 0 | Fail | Fail |
| StevenBlack unified | 85,522 → 85,359 | — | — | 8 / 2 | Fail | Fail |

Totals count distinct accepted block names per file. Diagnostics cover both files together. A dash means the baseline had errors, so Validator checked the candidate but skipped the comparison. The two oisd windows share one candidate.

### What a reviewer would see

- **oisd small.** The week-long comparison lost 0.70682% of the original names despite a 0% net drop. In a separate run, `--max-drop 0` alone passed. Adding `--max-removed 0` produced `removed-limit`.
- **StevenBlack source.** Each revision had two duplicate copies. Version 0.2.0 classified **0 new, 2 existing and 0 resolved**. This explains why strict mode failed with four warnings even though the update introduced no additional duplicates.
- **HaGeZi Samsung.** Losing 5 of 199 names removed 2.512563%. Holding the net drop limit at 10%, strict mode failed at a 2% removal limit and passed at 3%.
- **HaGeZi Normal.** Each file triggered six `public-suffix` errors on the same names under Validator’s bundled suffix policy. Five per file matched entries in the private section of the bundled Public Suffix List.
- **StevenBlack unified.** Each file triggered three `invalid-hosts` errors, one `public-suffix` error and one `hosts-redirect` warning. The same rows or names triggered those findings in both revisions. The separate StevenBlack source file above is one input to the unified list.

These are compatibility results under [Validator’s supported rules](https://github.com/Kswami3/netblock-validator/blob/v0.2.0/README.md#what-counts-as-a-rule). A finding can reflect a difference in policy or accepted syntax. Check the flagged lines privately before deciding whether to enforce strict mode. The checks do not establish upstream defects, effective traffic blocking, adoption or endorsement by any listed project.

## Reproduce a comparison

The test used the released wheel in an isolated environment on Windows with CPython 3.14.0. All 11 files were verified against the Git object IDs and byte lengths published by GitHub. Validation ran offline on unmodified files, without resolving listed names or changing DNS settings. For each pair, the CLI JSON and Python API agreed on both individual scans and both comparison modes.

1. In a fresh Python 3.11+ virtual environment, run `python -m pip install netblock-validator==0.2.0` and confirm `netblock-validator --version`.
2. Choose one row below. Download the raw baseline and candidate as `before.txt` and `after.txt`. Preserve line endings and verify the SHA-256 digests below.
3. Run both commands in that directory. Keep JSON output local because it can contain names and samples, even with `--max-findings 0`.

```sh
netblock-validator after.txt --baseline before.txt --max-drop 10 --max-removed 10 --format json --max-findings 1000
netblock-validator after.txt --baseline before.txt --max-drop 10 --max-removed 10 --format json --max-findings 1000 --strict
```

Exit code `0` means pass, `1` means a validation failure and `2` means a usage or input error. To investigate a skipped comparison, run `netblock-validator before.txt` and `netblock-validator after.txt` separately.

### Pinned inputs

Dates are in 2026 UTC. The HaGeZi rows use the [AdGuard HostlistsRegistry editions](https://github.com/AdguardTeam/HostlistsRegistry/blob/0e59905b2ba262bdb0df4a7466425fc918d2f7f7/assets/filters.json), filters 61 and 34 respectively. The oisd rows use [oisd small](https://oisd.nl/) in Adblock format. Both hosts files come from [StevenBlack/hosts](https://github.com/StevenBlack/hosts).

| List and interval | File | Baseline | Candidate |
| --- | --- | --- | --- |
| oisd small · week | `abp_small.txt` | [Dec 24 07:08 · `70a9239`](https://github.com/sjhgvr/oisd/blob/70a92391b29e1bf2bd1a640b3249723a1380d8fa/abp_small.txt) | [Dec 31 08:09 · `8d5be0b`](https://github.com/sjhgvr/oisd/blob/8d5be0b24d5ee665c2d73a8f94a6bc92acd52762/abp_small.txt) |
| oisd small · hour | `abp_small.txt` | [Dec 31 07:10 · `599f8bb`](https://github.com/sjhgvr/oisd/blob/599f8bb96beb05e650293066c6e5cc469bef28d3/abp_small.txt) | [Dec 31 08:09 · `8d5be0b`](https://github.com/sjhgvr/oisd/blob/8d5be0b24d5ee665c2d73a8f94a6bc92acd52762/abp_small.txt) |
| StevenBlack source | `data/StevenBlack/hosts` | [Nov 30 · `a487e56`](https://github.com/StevenBlack/hosts/blob/a487e56cbcf32ba9ee9b52183d45361d289b5c12/data/StevenBlack/hosts) | [Dec 19 · `93493ee`](https://github.com/StevenBlack/hosts/blob/93493ee0162650a992e8d416ef940d5a3989ab1c/data/StevenBlack/hosts) |
| HaGeZi Samsung | `assets/filter_61.txt` | [Dec 4 · `97d5c20`](https://github.com/AdguardTeam/HostlistsRegistry/blob/97d5c203505a2ebe46cdb5234b62e645ce631df8/assets/filter_61.txt) | [Dec 12 · `d9c2594`](https://github.com/AdguardTeam/HostlistsRegistry/blob/d9c2594f9faea8ffaf0447903a1e23c188772885/assets/filter_61.txt) |
| HaGeZi Normal | `assets/filter_34.txt` | [Dec 30 · `12d11f3`](https://github.com/AdguardTeam/HostlistsRegistry/blob/12d11f304b8be3bae8f127a4ab9aea728009e66b/assets/filter_34.txt) | [Dec 31 · `83881b4`](https://github.com/AdguardTeam/HostlistsRegistry/blob/83881b4bfae08f535aed9e8a1cebf7ade51b5d4b/assets/filter_34.txt) |
| StevenBlack unified | `hosts` | [Dec 28 · `479a143`](https://github.com/StevenBlack/hosts/blob/479a1438359ac9f1d05ce02bf1976b3cd05fb089/hosts) | [Dec 30 · `d66f6ec`](https://github.com/StevenBlack/hosts/blob/d66f6ecdf407e8ea283487c3d95e70241bbbaa00/hosts) |

<details>
<summary>SHA-256 digests of the wheel and the 11 source files</summary>

Each input digest is followed by its abbreviated commit ID and path. The two oisd rows share commit `8d5be0b` as their candidate.

```text
60c605b7daa70ac8455b554f495abb8b5ab8361f40174bcf9957c55b876b9895  netblock_validator-0.2.0-py3-none-any.whl
3909edacadebe60b0e5c01d6239b2cda12bd64d507e942dbd9462b48b1a8115b  70a9239  abp_small.txt
6b194052b72ec664ad82b33db95aa023a12ecc9c1a38310f94f08bfc07b61c75  8d5be0b  abp_small.txt
97ab5e35146ad433ea63ae03ad10d8e2af30784c65134f2b275cd9f873837832  599f8bb  abp_small.txt
9c1d914ea770a5fbe51deef675b7ed2f5d5a832c8901f914a7df358223c0ad42  a487e56  data/StevenBlack/hosts
e22c4e20575a71e8a82763bb95c7bda721836cc3703c058225d1409de59b466d  93493ee  data/StevenBlack/hosts
4747b91c719df4f272f921f2e179b64d69eb7f046aae2fb80ade9f3e0b5b7a94  97d5c20  assets/filter_61.txt
9532ca4c0b03d074f215e206e6697090e52a7ed41d56cbd3445c68067dc8315b  d9c2594  assets/filter_61.txt
04b3f3bc22b3a3908e145719898ced69ec2272e89283a681f3a1037cc8330b8f  12d11f3  assets/filter_34.txt
cf21f43234ea7231eb7c3111674e4a94a76fea668db2f34ac746fe02f7ccee47  83881b4  assets/filter_34.txt
799184f7640fe04e00373c5a976641439fb7711342c2779ee4f49d860c9c1b9d  479a143  hosts
7d2df0caaa43248b1aef6b1bef8a714923f93016b43dd66054524e8790233030  d66f6ec  hosts
```

</details>

## Contribute a test case

Browse [good first issues](https://github.com/Kswami3/netblock-validator/issues?q=is%3Aissue%20is%3Aopen%20label%3A%22good%20first%20issue%22). The skipped comparisons above illustrate the problem behind [the baseline correction walkthrough (#17)](https://github.com/Kswami3/netblock-validator/issues/17). How can a reviewer check a fix and still catch unrelated removals?

For other cases, [open an issue](https://github.com/Kswami3/netblock-validator/issues/new/choose) with a minimal example under `.test`, the version, options and expected outcome. Keep real lists, names and raw logs out of public test fixtures.
