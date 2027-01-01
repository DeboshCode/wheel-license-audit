# Checking a uv CycloneDX export without installing the dependencies

This [export](bom.json) was generated with uv 0.14.0 from the included project and lockfile. It contains three components, no component-level SHA-256 values and no license fields. The hashes live under `externalReferences`, alongside separate URLs for source archives and wheels.

Wheel License Audit 0.3.0 reported three `missing-sha256` results and exited 1. Version 0.4.0 verifies all three wheels using the distribution references and exits 0. The [report](report.json) distinguishes the BSD-3-Clause expression in idna from the legacy MPL-2.0 header in certifi. Packaging 25.0 has classifiers but no expression.

## Reproduce from the repository root

```sh
work="$(mktemp -d)"
python3 -m pip download --only-binary=:all: --no-deps -d "$work" certifi==2025.11.12 idna==3.11 packaging==25.0
python3 wheel_license_audit.py --require-sha256 examples/uv/bom.json "$work" > "$work/report.json"
diff -u examples/uv/report.json "$work/report.json"
```

To regenerate the export, run the following from the repository root with uv 0.14.0 available. The serial number and timestamp can change.

```sh
(cd examples/uv && uv export --locked --format cyclonedx1.5 --no-emit-project) > "$work/bom.json"
python3 wheel_license_audit.py --require-sha256 "$work/bom.json" "$work" > "$work/regenerated.json"
diff -u examples/uv/report.json "$work/regenerated.json"
```

For larger projects uv may include alternative releases for different Python versions. The audit checks all supported components, including those outside the current interpreter's environment. Supply a wheel for each release to verify the whole inventory.

## Produce an enriched BOM

Use the wheel directory from the first example. Install the optional writer and schema validator in a virtual environment.

```sh
python3 -m pip install '.[enrich]' 'cyclonedx-python-lib[validation]>=9,<12'
wheel-license-audit --enrich examples/uv/bom.json "$work" > "$work/enriched.json"
python3 examples/uv/check_enriched.py examples/uv/bom.json "$work/enriched.json"
```

The check compares the entire JSON structure with the original after allowing exactly two changes. The BOM version increases from 1 to 2, and idna gains a BSD-3-Clause expression. The other components retain their original metadata.
