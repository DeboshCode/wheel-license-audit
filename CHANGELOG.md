# Changelog

## 0.8.0

- Add standalone wheel inventory mode and a human-readable summary while retaining JSON on stdout.
- Support explicit scan mode in the Action without changing verification defaults.
- Ship a standalone Python script and checksum alongside the wheel.

## 0.7.0

- Add opt-in CycloneDX enrichment to the GitHub Action. The default audit still needs only the Python standard library.
- Verify that the Action returns both outputs on success and withholds the enriched document if verification fails.

## 0.6.1

- Recognize SHA-256 values on implicit PyPI distribution references in cyclonedx-py requirements exports.
- Check the enriched CycloneDX 1.6 example against its schema in CI alongside the existing uv example.

## 0.6.0

- Add optional `--enrich` output for unsigned CycloneDX 1.5 and 1.6 JSON with hash verification and SPDX expression validation.
- Check that the real uv example passes the CycloneDX schema and changes only the expected fields.

## 0.5.0

- Run the CLI in GitHub Actions with SHA-256 verification enabled by default.
- Test the Action against a real uv export and an incomplete wheelhouse.
- Build an installable wheel and publish its checksum with the release.

## 0.4.0

- Read wheel distribution hashes in uv CycloneDX exports when component SHA-256 values are absent.
- Surface a bounded legacy license preview when the expression is missing.
- Add a real uv export regression check and a 29-project follow-up study.

## 0.3.0

- Verify wheel bytes against component hashes with `--require-sha256` and report verification gaps separately from missing expressions.
- Install a console command from a checkout.
- Add a reproducible 57-wheel sample, paired release comparison and JSON report.

## 0.2.0

- When a wheel lacks License-Expression, report its original license classifiers in the optional artifact field `license_classifiers`. Expression coverage statuses stay the same.
- Added regression coverage for multiple classifiers, unrelated classifiers, and expression precedence.

## 0.1.0

- Audit the license expressions declared by local Python wheels against versioned PyPI components in a CycloneDX JSON SBOM.
- Report conflicting expressions, partial coverage, missing declarations, and missing wheels.
- Run locally on Python 3.9+ with no dependencies beyond the standard library.
