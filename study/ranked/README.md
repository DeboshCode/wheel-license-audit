# What can local wheels add to a requirements SBOM?

**64 of 100 components gained a license expression.** The original CycloneDX 1.6 requirements export contained zero. The other 36 remained unchanged. The experiment used one wheel for each project in the January 2027 ranking snapshot.

| Selection | Files | Before | After |
|---|---:|---:|---:|
| Initial universal wheels up to 6 MiB | 81 | 0 | 51 |
| Supplemental wheels from the remaining releases | 19 | 0 | 13 |
| All selected files | 100 | 0 | 64 |
| Subset unseen in our earlier studies, by digest | 88 | 0 | 55 |

For example, the selected NumPy wheel declared `BSD-3-Clause AND 0BSD AND MIT AND CC0-1.0`. The output retained all four terms. Of the 36 files without an expression, 24 had license classifiers and the other 12 had a legacy license field. Neither source was promoted to an expression.

[Package-by-package results](RESULTS.md) · [Machine-readable results](results.json) · [Reproduction runs](https://github.com/DeboshCode/wheel-license-audit/actions/workflows/coverage-study.yml)

## Why this comparison matters

A build pipeline may have a hash-pinned requirements file and a wheel cache, but no installed environment. A requirements export can identify the dependencies while omitting license declarations. This experiment measures how much information the local artifacts can supply without installing the sampled packages.

The baseline is the output of `cyclonedx-py requirements` 9.0.2 with CycloneDX 1.6. The intervention is a single pass of `wheel_license_audit.py --enrich` on that same document and its matching wheels. Coverage counts top-level package components with a license expression. An environment scan has access to installed metadata and is a different workflow.

## Selection

The first 100 rows come from the [Top PyPI Packages download ranking](https://hugovk.dev/top-pypi-packages/) by Hugo van Kemenade, sourced from ClickHouse. The [snapshot](ranking.json) records the source's update time of 2027-01-01 06:45:34 and the SHA-256 of the full ranking response. Download rank selects projects. It does not measure users of Wheel License Audit.

The [manifest](manifest.json) pins one file per included project from the latest eligible stable release at selection time. First we looked for a non-yanked wheel ending in `-none-any.whl` up to 6 MiB, preferring the smallest by size and then filename. This gave 81 wheels. Another 18 releases lacked such universal wheels and one exceeded the size limit. We extended the study after the first run, keeping those 81 selections fixed and reporting the additional group separately.

For each remaining release we took the smallest non-yanked wheel across all platforms with limits of 64 MiB per wheel and 250 MiB for that group. All 19 qualified. The total download across both groups is about 116 MiB.

These files span different platforms and interpreter versions. The requirements file represents an inventory for measurement, not a compatible environment. Do not install it. Results apply only to these artifacts. A missing expression says nothing about the presence of a license elsewhere. A matching digest ties the file to the input inventory, which was generated from the same PyPI metadata. It cannot independently establish provenance.

## Reproduce

From the repository root in a fresh virtual environment with Python 3.12, run the following. Internet access is needed for tools and pinned artifacts. The sampled packages are read as ZIP files without installation.

```sh
set -e
work="$(mktemp -d)"
python -m pip install -r study/ranked/tools.txt
python study/ranked/sample.py "$work"
cyclonedx-py requirements study/ranked/requirements.txt --sv 1.6 --output-reproducible -o "$work/export.json"
python study/ranked/verify.py "$work"
diff -u study/ranked/results.json "$work/results.json"
python study/ranked/render.py "$work/results.json" > "$work/RESULTS.md"
diff -u study/ranked/RESULTS.md "$work/RESULTS.md"
```

The measured input is `export.json`. The output is `enriched.json`. The sampling helper also writes a minimal `bom.json` for direct component-hash testing. It is not used as the exporter baseline.

The verifier separately reads each wheel's top-level METADATA and compares the complete expected JSON object with the CLI output. Both use the same packaging library for SPDX normalization. The verifier checks the input and output schemas, requires a second pass to produce identical data, and changes one digest to confirm that verification failure blocks output. The pinned sample is the reproducible path. Running the sampler with `--freeze` refreshes releases from PyPI for the pinned ranking.
