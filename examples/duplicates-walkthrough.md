# Reviewing Duplicate Changes and Lost Names

This offline walkthrough uses two synthetic lists (`examples/duplicates-before.txt` and `examples/duplicates-after.txt`) to show how to separate inherited duplicates from new ones when the distinct block count stays flat.

| Revision | File | Entries in order |
| --- | --- | --- |
| Before | `examples/duplicates-before.txt` | `a.test`, `a.test`, `b.test`, `b.test`, `c.test` |
| After | `examples/duplicates-after.txt` | `a.test`, `a.test`, `b.test`, `d.test`, `D.TEST.` |

## Why the counts look the way they do

- **Three distinct blocks on each side.** `D.TEST.` normalizes to `d.test` (ASCII lowercase, trailing dot stripped). The before set is `{a.test, b.test, c.test}` and the after set is `{a.test, b.test, d.test}`, so the net drop is **0%**.
- **One addition and one removal.** `d.test` is added and `c.test` is removed. Removing 1 of 3 baseline blocks is `33.33%` (`1/3`), which is not truncated before checking `--max-removed`.
- **One duplicate in each category.** Duplicates are counted as extra copies beyond the first occurrence of each normalized rule:
  - **Existing (1):** `a.test` has 1 extra copy before and 1 extra copy after.
  - **Resolved (1):** `b.test` had 1 extra copy before and 0 after.
  - **New (1):** `d.test` had 0 extra copies before and 1 after (`D.TEST.`).

## Run from the repository root

Fail when the removal limit is 33% (`33.33% > 33%`):

```sh
python -m netblock_validator examples/duplicates-after.txt --baseline examples/duplicates-before.txt --max-removed 33
```

Pass when the removal limit is 34% (`33.33% <= 34%`, duplicate warnings remain non-fatal without `--strict`):

```sh
python -m netblock_validator examples/duplicates-after.txt --baseline examples/duplicates-before.txt --max-removed 34
```

Fail on duplicate warnings by adding `--strict`:

```sh
python -m netblock_validator examples/duplicates-after.txt --baseline examples/duplicates-before.txt --max-removed 34 --strict
```

All names are synthetic `.test` entries; no real blocklists or network access are required.
