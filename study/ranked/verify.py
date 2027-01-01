"""Measure license coverage on a real cyclonedx-py export and check every edit."""
import copy
import hashlib
import json
import subprocess
import sys
from email.parser import BytesHeaderParser
from pathlib import Path
from zipfile import ZipFile

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from packaging.licenses import InvalidLicenseExpression, canonicalize_license_expression
from packaging.utils import canonicalize_name

HERE = Path(__file__).resolve().parent
CLI = HERE.parents[1] / "wheel_license_audit.py"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def validate(document):
    problem = JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(document))
    if problem:
        raise ValueError(str(problem))


def run(work, document, expect_failure=False):
    path = work / "test-input.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    result = subprocess.run(
        [sys.executable, str(CLI), "--enrich", str(path), str(work / "wheelhouse")],
        text=True, capture_output=True,
    )
    if expect_failure:
        require(result.returncode == 1 and not result.stdout, "expected rejection without output")
        return
    require(result.returncode == 0, result.stderr)
    return json.loads(result.stdout)


def inspect(path, pin):
    require(path.stat().st_size == pin["size"] <= 64 * 1024 * 1024, "unexpected size")
    require(hashlib.sha256(path.read_bytes()).hexdigest() == pin["sha256"], "wrong digest")
    with ZipFile(path) as archive:
        member, = [f for f in archive.infolist() if f.filename.count("/") == 1
                   and f.filename.endswith(".dist-info/METADATA")]
        require(member.file_size < 2 * 1024 * 1024, "metadata too large")
        headers = BytesHeaderParser().parsebytes(archive.read(member))
    require(canonicalize_name(headers["Name"]) == canonicalize_name(pin["name"])
            and headers["Version"] == pin["version"], "wrong package identity")
    raw = headers.get("License-Expression")
    if raw:
        try:
            return canonicalize_license_expression(raw), "expression"
        except InvalidLicenseExpression:
            return None, "invalid expression"
    if any(v.startswith("License ::") for v in headers.get_all("Classifier", [])):
        return None, "classifiers, no expression"
    if headers.get("License", "").strip() not in ("", "UNKNOWN"):
        return None, "legacy field, no expression"
    return None, "no expression or fallback"


def main(work):
    manifest = json.loads((HERE / "manifest.json").read_text())
    pins = manifest["included"]
    ranking = json.loads((HERE / "ranking.json").read_text())
    cohort = sorted(pins + manifest["excluded"], key=lambda row: row["rank"])
    require(len(cohort) == len(ranking["rows"]) == 100, "ranking size mismatch")
    for position, (row, source) in enumerate(zip(cohort, ranking["rows"]), 1):
        require(row["rank"] == position and all(row[k] == v for k, v in source.items()),
                "ranking and manifest disagree")
    require(len({pin["sha256"] for pin in pins}) == len(pins), "duplicate sample digest")
    require(sum(pin["size"] for pin in pins) <= 300 * 1024**2, "sample budget exceeded")
    previous = set()
    for file in ("pypi-sample.json", "current/manifest.json"):
        previous.update(p["sha256"] for p in json.loads((HERE.parent / file).read_text()))
    src = json.loads((work / "export.json").read_text())
    validate(src)
    expected = copy.deepcopy(src)
    by_name = {canonicalize_name(c["name"]): c for c in expected["components"]}
    require(len(by_name) == len(pins) == len(expected["components"]), "component count mismatch")
    rows = []
    for pin in sorted(pins, key=lambda p: p["rank"]):
        c = by_name.pop(canonicalize_name(pin["name"]))
        require(c["version"] == pin["version"] and "licenses" not in c, "unexpected baseline")
        reference, = [r for r in c["externalReferences"] if r["type"] == "distribution"]
        require(reference["hashes"] == [{"alg": "SHA-256", "content": pin["sha256"]}],
                "export digest differs from the frozen sample")
        expression, source = inspect(work / "wheelhouse" / pin["filename"], pin)
        if expression:
            c["licenses"] = [{"expression": expression}]
        rows.append({"rank": pin["rank"], "project": pin["name"], "version": pin["version"],
                     "expression": expression, "metadata": source, "seen_before": pin["sha256"] in previous})
    added = sum(row["expression"] is not None for row in rows)
    if added:
        expected["version"] += 1
    actual = run(work, src)
    validate(actual)
    require(expected == actual, "unexpected edit or missing expression")
    require(run(work, actual) == actual, "second pass changed the output")
    broken = copy.deepcopy(src)
    broken["components"][0]["externalReferences"][0]["hashes"][0]["content"] = "0" * 64
    run(work, broken, expect_failure=True)
    (work / "enriched.json").write_text(json.dumps(actual, indent=2) + "\n")
    (work / "results.json").write_text(json.dumps(rows, indent=2) + "\n")
    fresh = [row for row in rows if not row["seen_before"]]
    print(f"Coverage 0/{len(rows)} to {added}/{len(rows)}. Previously unseen wheels "
          f"{sum(bool(row['expression']) for row in fresh)}/{len(fresh)}.")
    print("Both documents valid, expected edits only, second pass stable, wrong digest rejected.")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
