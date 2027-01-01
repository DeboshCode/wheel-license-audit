# Wheel License Audit

Read license declarations from Python wheels without installing them. Scan a folder on its own or match it against a CycloneDX inventory. The optional writer fills missing SPDX expressions in a separate SBOM.

**[Inspect one wheel in your browser](https://wheel-license-audit.fastglove1024.chatgpt.site/#inspect)** · Pick a local `.whl` up to 64 MiB. Its contents stay on your device. [View the source or run it offline](https://github.com/DeboshCode/wheel-license-audit/blob/main/browser/README.md).

## Try it without an SBOM

Install from [PyPI](https://pypi.org/project/wheel-license-audit/) in a Python 3.9+ virtual environment. This example downloads two wheels without installing either dependency.

```sh
python3 -m pip install wheel-license-audit
python3 -m pip download --only-binary=:all: --no-deps -d wheels idna==3.11 certifi==2025.11.12
wheel-license-audit --scan ./wheels --summary > report.json
```

In a fresh directory, expect one declared expression (`BSD-3-Clause` for idna) and one missing expression (certifi still has a legacy `MPL-2.0` field). The JSON report includes each file's SHA-256. To check your own build, replace `./wheels` with `./dist`.

For CycloneDX enrichment, install `python3 -m pip install 'wheel-license-audit[enrich]'`.

### Standalone script

[Download the standalone Python script](https://github.com/DeboshCode/wheel-license-audit/releases/download/v0.8.0/wheel_license_audit.py) and compare its SHA-256 with the [release checksums](https://github.com/DeboshCode/wheel-license-audit/releases/download/v0.8.0/SHA256SUMS). Use Python 3.9 or newer. No clone or package installation is required.

```sh
python3 wheel_license_audit.py --scan ./wheels --summary > report.json
```

Scan mode groups top-level wheel files by normalized metadata name and exact version. Its `pkg:pypi` identifiers are derived from local metadata (including private builds) and do not establish origin or public availability. It records hashes without verifying them against an external source. Empty folders return exit 1. The optional summary goes to stderr and can also accompany a regular SBOM audit. Use strict mode below to verify files against an inventory.

[Scan in GitHub Actions](https://github.com/DeboshCode/wheel-license-audit/blob/main/docs/action.md#scan-a-folder-without-an-sbom) · [Interactive example](https://wheel-license-audit.fastglove1024.chatgpt.site) · [Report a compatibility issue](https://github.com/DeboshCode/wheel-license-audit/issues/new?template=exporter.yml)

**[Reproducible study of 100 top-ranked PyPI projects](https://github.com/DeboshCode/wheel-license-audit/blob/main/study/ranked/README.md)** · A CycloneDX 1.6 requirements export contained no license expressions. Checking one pinned wheel per project added 64 expressions and left 36 entries unchanged. [Inspect each result](https://github.com/DeboshCode/wheel-license-audit/blob/main/study/ranked/RESULTS.md) or [run the comparison](https://github.com/DeboshCode/wheel-license-audit/blob/main/.github/workflows/coverage-study.yml).

[Try a full MkDocs dependency graph](https://github.com/DeboshCode/wheel-license-audit/blob/main/examples/mkdocs/README.md) or [return both the audit and enriched SBOM in GitHub Actions](https://github.com/DeboshCode/wheel-license-audit/blob/main/docs/action.md#return-a-separate-enriched-sbom).

## Add license expressions to a uv export

[Walk through the three-wheel example on DEV](https://dev.to/deboshcode/why-only-one-of-three-verified-python-wheels-added-a-license-to-my-uv-sbom-7ea) to see why only one package gains a license expression.

From a checkout in a virtual environment, with your exported BOM and its matching wheels available locally, run:

```sh
python3 -m pip install '.[enrich]'
wheel-license-audit --enrich bom.json ./wheelhouse > enriched.json
```

Use a new output path. Shell redirection truncates an existing file even when the command fails. Check the exit code before consuming the output.

[Interactive before-and-after demo](https://wheel-license-audit.fastglove1024.chatgpt.site) · [Original uv export](https://github.com/DeboshCode/wheel-license-audit/blob/main/examples/uv/bom.json) · [Enriched export](https://github.com/DeboshCode/wheel-license-audit/blob/main/examples/uv/enriched.json) · [Reproduce the check](https://github.com/DeboshCode/wheel-license-audit/blob/main/examples/uv/README.md)

The writer accepts unsigned CycloneDX 1.5 and 1.6 JSON. It requires successful SHA-256 verification for every supported component. It adds a license only for an unambiguous, valid wheel expression on a component without `licenses` or `evidence`. It leaves classifiers and legacy text alone. The BOM version increases once if anything changes. A successful command can still leave gaps. Run the default audit to inspect coverage.

Across the [original](https://github.com/DeboshCode/wheel-license-audit/blob/main/study/RESULTS.md) and [follow-up](https://github.com/DeboshCode/wheel-license-audit/blob/main/study/current/README.md) samples, the writer filled 23 of 57 and 24 of 29 entries respectively. Both outputs passed CycloneDX 1.5 schema validation. These are sample results, not estimates of PyPI coverage.

## Verify a sample inventory

[GitHub Actions workflow](https://github.com/DeboshCode/wheel-license-audit/blob/main/docs/action.md) · [Download the wheel and checksums](https://github.com/DeboshCode/wheel-license-audit/releases/latest) · [Try a real example](https://github.com/DeboshCode/wheel-license-audit/blob/main/examples/uv/README.md)

From a checkout with Python 3.9+ and pip, run this smoke test. Only the download step needs a network connection. No package is installed.

```sh
wheels="$(mktemp -d)"
python3 -m pip download --only-binary=:all: --no-deps -d "$wheels" certifi==2025.11.12 idna==3.11 packaging==25.0
python3 wheel_license_audit.py --require-sha256 examples/uv/bom.json "$wheels"
```

All three files should match. Only idna declares a license expression. See the [expected JSON](https://github.com/DeboshCode/wheel-license-audit/blob/main/examples/uv/report.json).

## Using uv?

[Run the three-package example](https://github.com/DeboshCode/wheel-license-audit/blob/main/examples/uv/README.md) with a real uv 0.14.0 CycloneDX export. The CLI checks local wheels against the hashes embedded in distribution references, then reports their license metadata. GitHub Actions compares the output to the checked-in report.

## What the audit found

In the [January 2027 follow-up](https://github.com/DeboshCode/wheel-license-audit/blob/main/study/current/README.md), 24 of 29 wheels declared an expression. All five remaining wheels carried a legacy `License` header. Version 0.4.0 shows up to 256 characters of that header in `legacy_license` when an expression is missing, with `legacy_license_truncated` set to true if clipped. This field is free text and does not change the status.

In a [paired study of Python tooling](https://github.com/DeboshCode/wheel-license-audit/blob/main/study/RESULTS.md), 3 of 28 earlier wheels declared a license expression, compared with 20 of 28 later wheels. The same project can require different handling across releases.

Three of the 57 files had neither a license classifier nor an expression. Inspecting their METADATA showed a legacy `License` header in all three — `Apache-2.0` for coverage 7.12.0 and `MIT` for pdm 2.22.3 and pre-commit 4.5.0. Treat `undeclared` as a prompt to inspect the artifact. It does not mean that license information is absent.

[Reproduce the sample](https://github.com/DeboshCode/wheel-license-audit/blob/main/study/README.md) · [Raw JSON](https://github.com/DeboshCode/wheel-license-audit/blob/main/study/report.json) · [Pinned inputs](https://github.com/DeboshCode/wheel-license-audit/blob/main/study/pypi-sample.json)

## Run locally

Requires Python 3.9 or newer.

```sh
python3 wheel_license_audit.py bom.json ./wheelhouse
```

The report goes to stdout. The tool reads top-level PyPI components with versioned package URLs and matches them to wheel metadata by normalized package name and exact version. It reads `License-Expression` without extracting or installing the wheel. The input SBOM stays intact.

| Status | Meaning |
|---|---|
| `declared` | All matching wheels declare the same expression |
| `partial` | Some matching wheels have an expression and others omit it |
| `conflicting` | Matching wheels declare more than one expression |
| `undeclared` | Matching wheels omit the expression |
| `missing-wheel` | No local wheel matches the component identity |

When an expression is absent, v0.2.0 also reports verbatim license classifiers in an optional artifact field, `license_classifiers`. The component status still reflects expression coverage. Reported expressions are package metadata declarations. The tool does not infer a license from classifiers, evaluate license obligations, or verify that the local wheel came from the SBOM's original build. Differences between declaration strings are surfaced for review, even if they might be semantically equivalent. Unversioned and non-PyPI components are skipped. Invalid input returns exit code 2.

## Verify the exact files in CI

From a checkout, run the script directly or install it in a virtual environment with `python3 -m pip install .` for the `wheel-license-audit` command.

```sh
python3 wheel_license_audit.py --require-sha256 bom.json ./wheelhouse > report.json
```

Use a trusted SBOM with SHA-256 hashes of wheel files. Component SHA-256 values take precedence. When absent, the CLI accepts SHA-256 values on `distribution` references whose URL paths end in `.whl`. If neither source supplies a SHA-256, the CLI also recognizes [implicit PyPI distribution references from cyclonedx-py](https://github.com/DeboshCode/wheel-license-audit/blob/main/examples/requirements/README.md). It never fetches these URLs. Each supported component needs at least one local wheel matching its name, version and one allowed digest. Only matching files appear in the report. Source archives and rebuilt wheels can have different hashes. Equality with a supplied digest does not establish provenance.

- Exit 0 means every supported component matched in strict mode. License status can still be `undeclared`, `partial` or `conflicting`. Without the flag, a completed report exits 0 even with missing wheels.
- Exit 1 in strict mode means no supported components, or at least one `missing-wheel`, `missing-sha256` or `sha256-mismatch`. The JSON report remains available.
- Exit 2 means an input or command error.

Only top-level components with versioned PyPI purls are in scope. Nested components, unrelated files and other ecosystems are outside the coverage guarantee. The CLI parses every local wheel, so a malformed wheel can interrupt the run.

## Why this exists

A uv user requested license information in its CycloneDX export. Another CI user described syncing to a temporary environment and combining environment metadata with a separate uv export. Wheel License Audit covers the narrower case where a wheelhouse already exists and a human or CI step needs a separate report of declarations, conflicts, and coverage gaps. These are signals for the workflow. Adoption of this tool still needs validation. [uv request](https://github.com/astral-sh/uv/issues/21617) · [CI workaround](https://github.com/CycloneDX/cyclonedx-python/issues/1029)

## Report an exporter compatibility problem

If a wheel matches your inventory but the audit cannot verify it, [share a minimal example](https://github.com/DeboshCode/wheel-license-audit/issues/new?template=exporter.yml). Use a public package or synthetic data. Keep private SBOMs and internal registry URLs out of public issues.

## Tests

```sh
python3 -m pip install '.[enrich]'
python3 -B -m unittest discover -s tests -v
```

## Example with real wheels

`examples/python-tooling.cdx.json` is a representative CycloneDX 1.5 sample for a Python tooling environment. Point the CLI at a directory holding the wheel files you want to check. The example was tested with genuine pip 21.2.4 and setuptools 58.0.4 wheels bundled with CPython's `ensurepip`. Those older artifacts lack `License-Expression` and report `undeclared`. Components with no corresponding local artifact report `missing-wheel`. The automated tests separately cover modern declared and conflicting metadata using synthetic wheels. No third-party wheel is distributed here.
