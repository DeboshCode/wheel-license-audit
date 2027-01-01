# Current PyPI release snapshot

On 2027-01-01 UTC, the snapshot selected one wheel from the latest eligible release of each of the 29 projects in the [original convenience sample](../README.md). Every selected release was newer than the last release for the same project in the original sample.

| Selected wheels | `License-Expression` present | License classifiers without an expression | Neither |
|---|---:|---:|---:|
| Last sample release per project | 20 | 7 | 2 |
| Current PyPI snapshot | 24 | 3 | 2 |

Installer 1.1.0, packaging 26.4, pip-tools 7.7.0 and wheel 0.48.0 gained an expression compared with their prior sampled releases. No project lost an expression. No project lost its license classifiers while still lacking an expression. Certifi 2026.11.20, pluggy 1.7.0 and requests 2.34.2 retain classifiers and a populated legacy `License` header.

The two wheels with neither an expression nor license classifiers still carry a legacy declaration:

| Wheel | Legacy `License` header | `License-File` fields |
|---|---|---|
| coverage 7.18.1 | `Apache-2.0` | `LICENSE.txt`, `NOTICE.txt` |
| pre-commit 4.7.0 | `MIT` | `LICENSE` |

Both wheels also had a legacy `License` header in the earlier sample. This shows a concrete case for reporting the legacy field as review context alongside the expression status. The legacy field can contain arbitrary text. The presence of a `License-File` header indicates a file declaration.

## Reproduce

From the workspace root with Python 3.9 or newer:

```sh
study_dir="$(mktemp -d)"
python3 -B study/current/snapshot.py "$study_dir"
python3 -B wheel_license_audit.py --require-sha256 \
  "$study_dir/bom.json" "$study_dir/wheelhouse" > "$study_dir/report.json"
```

The snapshot script uses PyPI's project JSON and considers stable canonical versions with optional post releases. An eligible version has at least one non-yanked wheel up to 6 MiB with filename ending in `-none-any.whl`. Among those wheels, the smallest file is selected, using filename to break ties. `--freeze` repeats selection against what PyPI serves when run. Use [the pinned manifest](manifest.json) to reproduce this snapshot. It records release, filename, URL, upload time, length and SHA-256 for each wheel.

The script verifies wheel length and SHA-256, constructs a CycloneDX SBOM and records the relevant top-level metadata fields in `metadata.json`. It counts a legacy `License` header as populated if it contains non-whitespace content other than `UNKNOWN`. The current downloads total about 10 MiB. The results describe these selected artifacts and metadata fields. Coverage across Python releases, wheels for other platforms and license obligations are separate questions.
