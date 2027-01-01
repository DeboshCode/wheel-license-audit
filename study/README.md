# A sample of license declarations in PyPI wheels

The study checks whether artifacts in a local wheelhouse carry a `License-Expression` declaration. It also checks how often a wheel without an expression supplies a license classifier. The workflow reflects a CI job that receives an SBOM and a separate directory of build inputs.

## Results

| Wheels checked | License expression | Classifiers only | Neither field |
|---|---:|---:|---:|
| All 57 selected artifacts | 23 | 31 | 3 |
| Older release in each of 28 pairs | 3 | 24 | 1 |
| Newer release in each of 28 pairs | 20 | 6 | 2 |

Seventeen pairs had a declaration in the newer wheel and none in the older wheel. The other eleven kept their expression presence status. The remaining project, `installer`, contributes one wheel with license classifiers. A reviewer requiring an expression would have 34 artifacts to follow up on in this sample. License classifiers provide additional context for 31 of those artifacts.

The Flit Core 3.12.0 wheel illustrates why the audit reads the top-level distribution metadata. It declares `BSD-3-Clause` there and contains a separate metadata file for its vendored copy of Tomli.

The counts apply to the selected wheels and metadata fields. Declarations can differ across wheels for the same release. Assessing actual license obligations, broader ecosystem coverage, tool adoption, or the artifacts used by a particular build would each require separate evidence.

## Sampling

This is a convenience sample of 29 familiar projects from the Python packaging and CI ecosystem. It includes build backends, package managers, test tools and supporting libraries. The fixed release list covers mostly a late-2024 or early-2025 release and a later 2025 release for each project. `installer` has one selected release. Versions were chosen for comparison rather than drawn randomly.

The selection script reads the PyPI release JSON endpoint for each fixed release. It considers non-yanked wheels up to 6 MiB, prefers the `none-any` ABI and platform tags, and then picks the smallest eligible wheel, breaking ties by filename. All selected wheels have the `none-any` tags. The pinned manifest records each project, release, filename, URL, size and PyPI SHA-256 digest. The wheel files are downloaded into the replay directory. The script constructs a CycloneDX 1.5 SBOM with one PyPI component and one SHA-256 digest for each entry.

## Reproduce the sample

From the repository root, use Python 3.9 or later and run:

```sh
study_dir="$(mktemp -d)"
python3 -B study/replay.py "$study_dir"
python3 -B wheel_license_audit.py --require-sha256 \
  "$study_dir/bom.json" "$study_dir/wheelhouse" > "$study_dir/report.json"
python3 -B study/compare.py < "$study_dir/report.json" > "$study_dir/RESULTS.md"
cmp study/report.json "$study_dir/report.json"
cmp study/RESULTS.md "$study_dir/RESULTS.md"
```

The first Python command replays the manifest and verifies every wheel's length and digest. An existing verified wheel is reused on subsequent replays into the same directory. The audit keeps the archives intact and reads their metadata directly. The downloads total about 22 MiB. If an artifact becomes unavailable at PyPI and a verified local copy is unavailable, the replay stops.

In the report, `declared` corresponds to the first results column. For a wheel with status `undeclared`, presence of the artifact's `license_classifiers` field separates the remaining two columns. Every sampled component should have one artifact and pass digest verification.

To rebuild the pinned manifest for the fixed release list, pass `--freeze` to `replay.py`. This reads the current PyPI index and can produce different selections if files or their yanked status change. Use the checked-in manifest to reproduce the experiment.
