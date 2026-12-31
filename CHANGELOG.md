# Changelog

## 0.2.0

- When a wheel lacks License-Expression, report its original license classifiers in the optional artifact field `license_classifiers`. Expression coverage statuses stay the same.
- Added regression coverage for multiple classifiers, unrelated classifiers, and expression precedence.

## 0.1.0

- Audit the license expressions declared by local Python wheels against versioned PyPI components in a CycloneDX JSON SBOM.
- Report conflicting expressions, partial coverage, missing declarations, and missing wheels.
- Run locally on Python 3.9+ with no dependencies beyond the standard library.
