# GitHub Action

Run the action after your workflow has written a CycloneDX JSON SBOM and staged its wheels. The action needs Bash and Python 3.9 or newer on the runner. The audit step reads local files and uses the Python standard library.

```yaml
- name: Audit wheel license declarations
  id: wheel_audit
  uses: DeboshCode/wheel-license-audit@REPLACE_WITH_COMMIT_SHA
  with:
    sbom: build/bom.json
    wheelhouse: build/wheelhouse

- name: Summarize license declarations
  if: ${{ always() && steps.wheel_audit.outputs.report-path != '' }}
  shell: bash
  env:
    REPORT: ${{ steps.wheel_audit.outputs.report-path }}
  run: |
    if [[ -s "$REPORT" ]]; then
      python3 -I - "$REPORT" <<'PY'
    import json
    import sys
    from collections import Counter

    with open(sys.argv[1], encoding="utf-8") as source:
        rows = json.load(source)["components"]
    for status, count in sorted(Counter(row["status"] for row in rows).items()):
        print(f"{status}: {count}")
    PY
    fi
```

Replace `REPLACE_WITH_COMMIT_SHA` with a full commit SHA that includes the action. Within this repository, after checkout, use `uses: ./` to exercise the checked-out copy. Relative input paths resolve from `GITHUB_WORKSPACE`.

| Input | Meaning |
|---|---|
| `sbom` | CycloneDX JSON file containing versioned PyPI components |
| `wheelhouse` | Directory containing the wheel artifacts |
| `require-sha256` | Defaults to `'true'`. Set to `'false'` to match by normalized name and exact version alone. |

`report-path` points to a file in `RUNNER_TEMP` for later steps in the same job. Strict verification gaps fail the step and preserve the JSON report. Input or setup errors appear in the step log and may leave an empty report file. Use `always()` or `!cancelled()` on a subsequent step if it needs the output after failure.

## What the action checks

The strict mode ties matching wheel bytes to SHA-256 assertions in the supplied SBOM. Its results depend on that SBOM and the wheelhouse. Use artifacts you control, and keep both inputs available for the duration of the step. License results describe wheel metadata. Treat policy decisions, license obligations, and the provenance of the SBOM as separate checks.

To verify your integration, run it with one local wheel whose hash appears in the SBOM. Confirm the report lists that wheel and its `sha256`. Then change that expected digest to a different valid SHA-256 value in a disposable copy of the SBOM, leaving the wheel intact. The strict step should fail and the report should show `sha256-mismatch`. The summary step in the example should still run.
