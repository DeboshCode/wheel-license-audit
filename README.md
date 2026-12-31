# Wheel License Audit

A dependency-free CLI that checks a CycloneDX JSON SBOM against a local wheelhouse. Use it when an SBOM lists Python dependencies but you need to see which license expressions the actual artifacts declare before installing them.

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

## Why this exists

A uv user requested license information in its CycloneDX export. Another CI user described syncing to a temporary environment and combining environment metadata with a separate uv export. Wheel License Audit covers the narrower case where a wheelhouse already exists and a human or CI step needs a separate report of declarations, conflicts, and coverage gaps. These are signals for the workflow. Adoption of this tool still needs validation. [uv request](https://github.com/astral-sh/uv/issues/21617) · [CI workaround](https://github.com/CycloneDX/cyclonedx-python/issues/1029)

## Tests

```sh
python3 -B -m unittest discover -s tests -v
```

## Example with real wheels

`examples/python-tooling.cdx.json` is a representative CycloneDX 1.5 sample for a Python tooling environment. Point the CLI at a directory holding the wheel files you want to check. The example was tested with genuine pip 21.2.4 and setuptools 58.0.4 wheels bundled with CPython's `ensurepip`. Those older artifacts lack `License-Expression` and report `undeclared`. Components with no corresponding local artifact report `missing-wheel`. The automated tests separately cover modern declared and conflicting metadata using synthetic wheels. No third-party wheel is distributed here.
