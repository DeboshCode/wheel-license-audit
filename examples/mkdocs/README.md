# A MkDocs 1.6.1 build on CPython 3.12 for Linux x86-64

This example resolves a single application with its transitive dependencies. The [uv 0.14.0 export](bom.json) contains 16 components including MkDocs itself. All 16 wheel digests matched, nine components gained SPDX expressions, and seven stayed unchanged. The enriched document passed CycloneDX 1.5 schema validation. This is a downstream test by Wheel License Audit maintainers.

The [project](pyproject.toml) restricts resolution to CPython 3.12 on Linux x86-64. The export was generated with `uv export --format cyclonedx1.5 --no-emit-project`. A fresh resolution may select newer releases. To repeat the measurement use the saved export and the [pinned wheels](wheels.txt), which select one universal or manylinux2014 x86-64 file per component.

From the repository root in a virtual environment:

```sh
set -e
work="$(mktemp -d)"
python -m pip install '.[enrich]' 'cyclonedx-python-lib[validation]==11.14.0'
python -m pip download --only-binary=:all: --platform manylinux2014_x86_64 --python-version 3.12 --implementation cp --abi cp312 --require-hashes --no-deps -r examples/mkdocs/wheels.txt -d "$work/wheels"
wheel-license-audit --enrich examples/mkdocs/bom.json "$work/wheels" > "$work/enriched.json"
python examples/mkdocs/check.py "$work/enriched.json"
```

The example downloads the application wheels without installing them. In CI, pass the same inventory and directory to the [GitHub Action](../../docs/action.md) with enrichment enabled.
