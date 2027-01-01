# Contributing to NetBlock Validator

Browse [good first issues](https://github.com/Kswami3/netblock-validator/issues?q=is%3Aissue%20is%3Aopen%20label%3A%22good%20first%20issue%22) or [describe a problem](https://github.com/Kswami3/netblock-validator/issues/new/choose). Focused regression tests, workflow examples and short guides make good first pull requests. See [the baseline correction task (#17)](https://github.com/Kswami3/netblock-validator/issues/17) for an example with sample inputs and expected results.

Before working on an issue, check existing comments and pull requests to avoid duplicate work and post a brief note. For a new format, CLI option or JSON field, agree on the use case and expected behavior before changing the interface.

## Run locally

Fork the repository, clone your fork, then create a branch for one change. Run the commands below from the repository root with Python 3.11 or newer. The validator and its Python tests use only the standard library. The bundled samples are synthetic. You do not need to run NetBlock or change DNS settings.

```sh
python -m netblock_validator examples/clean.txt --baseline examples/baseline.txt --strict
python -m unittest discover -s tests -v
```

The sample should pass with one additional block and one new exception. To reproduce a failure, run `python -m netblock_validator examples/regression.txt --baseline examples/baseline.txt`. Exit code 1 and three errors are expected for that fixture.

To run a focused test file, use `python -m unittest discover -s tests -p test_parser.py -v`. Replace the filename as needed.

## Choose a case

| Test file | What makes a helpful test |
| --- | --- |
| [test_parser.py](tests/test_parser.py) | Show a supported rule and a similar malformed line. For a new format, explain how to handle ambiguous or unsupported syntax. |
| [test_validator.py](tests/test_validator.py) | Show a protected domain and a near miss, or replace names while keeping the list size constant. Check the decision at a threshold and just beyond it. |
| [test_cli.py](tests/test_cli.py) | Check the exit code, text or JSON output, and the behavior of invalid input. |
| [test_action.py](tests/test_action.py) | Exercise the Action with synthetic files and arguments in a temporary workspace. |

Use invented names under `.test`. Keep all input local and synthetic. Leave out real blocklists, browsing history, credentials and machine-specific paths. Keep validation offline and free of telemetry.

## Maintain the website

Edit the static files in [site/](site/). The demo limits each list to 64 KiB and 1,000 lines. Comparison mode starts with a 10% removal limit, equivalent to `--max-removed 10` in the CLI. Browsers and Python can interpret some internationalized domain names differently. Use the Python CLI to confirm results.

After changing the package version, parser messages, policy or Public Suffix List, run `python -B scripts/site_data.py` and commit the regenerated `site/rules.js` with your change. Preserve the [MIT and MPL 2.0 notices](NOTICE.md) and [font licenses](site/fonts/).

With Node.js and Python available, run the checks below. Open `http://127.0.0.1:8000/` in a browser and try desktop and mobile widths. **Clean list** should pass. **Same-size update** should fail at the default limit and pass when you raise it to 20%.

```sh
node --check site/app.js
python -B scripts/test_site_markup.py -v
python -B scripts/site_data.py --check
python -B scripts/test_site_engine.py -v
python -m http.server 8000 --bind 127.0.0.1 --directory site
```

Deployment is manual. After CI passes and publication is approved, select **GitHub Actions** as the source in **Settings → Pages**. Run [Deploy to GitHub Pages](.github/workflows/pages.yml) from **Actions** on `main`. Only `site/` is published. Open the deployment URL and verify the demo and install links.

## Send a pull request

Open your pull request against `main` and link any related issue. Describe the previous and new behavior, add tests for changed logic, and update the [README](README.md) if a command or result changes. Include the commands you ran and disclose any checks you skipped. [GitHub Actions](https://github.com/Kswami3/netblock-validator/actions/workflows/ci.yml) checks the validator on Windows and Ubuntu.

For a suspected vulnerability, follow [the private reporting instructions](SECURITY.md).
