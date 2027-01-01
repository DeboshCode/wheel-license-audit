"""Report license declarations in local wheels, with or without a CycloneDX SBOM."""

import argparse
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from email import policy
from email.parser import BytesParser
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit
from zipfile import BadZipFile, ZipFile


VERSION = "0.8.0"
MAX_METADATA_BYTES = 2 * 1024 * 1024
MAX_LEGACY_LICENSE_CHARS = 256
PYPI_PURL = re.compile(r"pkg:pypi/([^/@?#]+)@([^/?#]+)(?:\?[^#]*)?$")
SHA256_HEX = re.compile(r"[0-9a-fA-F]{64}")
VERIFICATION_FAILURES = {"missing-wheel", "missing-sha256", "sha256-mismatch"}


def canonical_name(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def wheel_metadata(path, *, include_sha256=False):
    with path.open("rb") as source, ZipFile(source) as archive:
        members = [
            entry for entry in archive.infolist()
            if re.fullmatch(r"[^/]+\.dist-info/METADATA", entry.filename)
        ]
        if len(members) != 1:
            raise ValueError(f"{path.name}: expected one top-level .dist-info/METADATA")
        member = members[0]
        if member.file_size > MAX_METADATA_BYTES:
            raise ValueError(f"{path.name}: METADATA exceeds 2 MiB")
        data = archive.read(member)
        if include_sha256:
            source.seek(0)
            sha256 = hashlib.sha256()
            for block in iter(lambda: source.read(1024 * 1024), b""):
                sha256.update(block)
    metadata = BytesParser(policy=policy.default).parsebytes(data)
    for field in ("Name", "Version", "License-Expression"):
        if len(metadata.get_all(field, [])) > 1:
            raise ValueError(f"{path.name}: duplicate {field} header")
    name = str(metadata.get("Name", "")).strip()
    version = str(metadata.get("Version", "")).strip()
    if not name or not version:
        raise ValueError(f"{path.name}: missing Name or Version in METADATA")
    expression = str(metadata.get("License-Expression", "")).strip() or None
    record = {
        "wheel": path.name,
        "license_expression": expression,
    }
    if include_sha256:
        record["sha256"] = sha256.hexdigest()
    if not expression:
        classifiers = [
            str(value) for value in metadata.get_all("Classifier", [])
            if str(value).startswith("License ::")
        ]
        if classifiers:
            record["license_classifiers"] = classifiers
        legacy_license = str(metadata.get("License", "")).strip()
        if legacy_license:
            record["legacy_license"] = legacy_license[:MAX_LEGACY_LICENSE_CHARS]
            if len(legacy_license) > MAX_LEGACY_LICENSE_CHARS:
                record["legacy_license_truncated"] = True
    return (canonical_name(name), version), record


def sha256_digests(hashes, purl):
    if not isinstance(hashes, list) or any(not isinstance(item, dict) for item in hashes):
        raise ValueError(f"{purl}: expected hashes to be a list of objects")
    digests = set()
    for item in hashes:
        if item.get("alg") == "SHA-256":
            content = item.get("content")
            if not isinstance(content, str) or not SHA256_HEX.fullmatch(content):
                raise ValueError(f"{purl}: invalid SHA-256 digest")
            digests.add(content.lower())
    return digests


def component_sha256(component, normalized_name):
    purl = component["purl"]
    digests = sha256_digests(component.get("hashes", []), purl)
    if digests:
        return digests

    references = component.get("externalReferences", [])
    if not isinstance(references, list) or any(not isinstance(item, dict) for item in references):
        raise ValueError(f"{purl}: expected externalReferences to be a list of objects")
    implicit_references = []
    simple_url = None
    if re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", normalized_name):
        simple_url = f"https://pypi.org/simple/{normalized_name}/"
    for reference in references:
        url = reference.get("url")
        if reference.get("type") == "distribution" and isinstance(url, str):
            if unquote(urlsplit(url).path).lower().endswith(".whl"):
                digests.update(sha256_digests(reference.get("hashes", []), purl))
            elif url == simple_url and reference.get("comment") == "implicit dist url":
                implicit_references.append(reference)
    if not digests:
        for reference in implicit_references:
            digests.update(sha256_digests(reference.get("hashes", []), purl))
    return digests


def pypi_purl_match(purl):
    return PYPI_PURL.fullmatch(purl) if isinstance(purl, str) else None


def index_wheels(wheelhouse, *, include_sha256):
    wheels = defaultdict(list)
    for path in sorted(wheelhouse.glob("*.whl")):
        key, record = wheel_metadata(path, include_sha256=include_sha256)
        wheels[key].append(record)
    return wheels


def license_status(artifacts):
    expressions = {artifact["license_expression"] for artifact in artifacts}
    if not expressions - {None}:
        return "undeclared"
    if len(expressions - {None}) > 1:
        return "conflicting"
    if None in expressions:
        return "partial"
    return "declared"


def scan(wheelhouse):
    wheels = index_wheels(wheelhouse, include_sha256=True)
    return {"components": [
        {
            "purl": f"pkg:pypi/{quote(name, safe='')}@{quote(version, safe='')}",
            "bom_ref": None,
            "purl_source": "local-wheel-metadata",
            "status": license_status(artifacts),
            "artifacts": artifacts,
        }
        for (name, version), artifacts in sorted(wheels.items())
    ]}


def summary_value(value):
    # Keep metadata on one terminal line and escape runner command markers.
    return json.dumps(value).replace("::", r"\u003a\u003a").replace("##[", r"##\u005b")


def print_summary(report):
    rows = report["components"]
    counts = Counter(row["status"] for row in rows)
    breakdown = ", ".join(f"{status}={count}" for status, count in sorted(counts.items()))
    print(f"Wheel license summary: {len(rows)} package entries" + (f" ({breakdown})" if breakdown else ""),
          file=sys.stderr)
    for row in rows:
        declarations = set()
        for artifact in row["artifacts"]:
            expression = artifact["license_expression"]
            if expression:
                declarations.add(summary_value(expression))
                continue
            declarations.add("missing License-Expression")
            if "legacy_license" in artifact:
                declarations.add("legacy License: " + summary_value(artifact["legacy_license"]))
            for classifier in artifact.get("license_classifiers", []):
                declarations.add("classifier: " + summary_value(classifier))
        details = "; ".join(sorted(declarations))
        package = summary_value(row["purl"])[1:-1]
        print(f"  {package} [{row['status']}]" + (f" {details}" if details else ""), file=sys.stderr)


def audit(bom, wheelhouse, *, require_sha256=False):
    if not isinstance(bom, dict) or bom.get("bomFormat") != "CycloneDX":
        raise ValueError("expected a CycloneDX JSON SBOM")
    components = bom.get("components", [])
    if not isinstance(components, list) or any(not isinstance(item, dict) for item in components):
        raise ValueError("expected components to be a list of objects")

    wheels = index_wheels(wheelhouse, include_sha256=require_sha256)

    results = []
    for component in components:
        purl = component.get("purl")
        match = pypi_purl_match(purl)
        if not match:
            continue
        name, version = map(unquote, match.groups())
        normalized_name = canonical_name(name)
        artifacts = wheels.get((normalized_name, version), [])
        status = "missing-wheel" if not artifacts else None
        if require_sha256:
            allowed = component_sha256(component, normalized_name)
            if artifacts:
                artifacts = [artifact for artifact in artifacts if artifact["sha256"] in allowed]
                if not allowed:
                    status = "missing-sha256"
                elif not artifacts:
                    status = "sha256-mismatch"
        results.append({
            "purl": purl,
            "bom_ref": component.get("bom-ref"),
            "status": status or license_status(artifacts),
            "artifacts": artifacts,
        })
    return {"components": results}


def check_enrichment_input(bom):
    if not isinstance(bom, dict) or bom.get("bomFormat") != "CycloneDX":
        raise ValueError("expected a CycloneDX JSON SBOM")
    if bom.get("specVersion") not in ("1.5", "1.6"):
        raise ValueError("--enrich requires CycloneDX specVersion 1.5 or 1.6")
    version = bom.get("version", 1)
    if type(version) is not int or version < 1:
        raise ValueError("--enrich requires a positive integer BOM version")

    pending = [bom]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            if "signature" in item:
                raise ValueError("--enrich refuses to modify a signed BOM")
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)


def enrich_bom(bom, report):
    try:
        from packaging.licenses import InvalidLicenseExpression, canonicalize_license_expression
    except ImportError as error:
        raise ValueError("--enrich requires packaging>=24.2 (install wheel-license-audit[enrich])") from error

    rows = iter(report["components"])
    components = []
    changed = False
    for component in bom["components"]:
        if pypi_purl_match(component.get("purl")):
            row = next(rows)
            if row["status"] == "declared" and "licenses" not in component and "evidence" not in component:
                expression = row["artifacts"][0]["license_expression"]
                try:
                    expression = canonicalize_license_expression(expression)
                except InvalidLicenseExpression:
                    print(f"wheel-license-audit: skipping invalid License-Expression for {row['purl']}", file=sys.stderr)
                else:
                    component = {**component, "licenses": [{"expression": expression}]}
                    changed = True
        components.append(component)

    if changed:
        return {**bom, "components": components, "version": bom.get("version", 1) + 1}
    return bom


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument(
        "--require-sha256", action="store_true",
        help="report only wheels whose SHA-256 matches the SBOM component",
    )
    parser.add_argument(
        "--enrich", action="store_true",
        help="emit CycloneDX 1.5 or 1.6 JSON with validated wheel license expressions (requires strict SHA-256)",
    )
    parser.add_argument("--scan", type=Path, metavar="WHEELHOUSE", help="audit a local wheel directory without an SBOM")
    parser.add_argument("--summary", action="store_true", help="print a readable report to stderr")
    parser.add_argument("sbom", type=Path, nargs="?", help="CycloneDX JSON SBOM")
    parser.add_argument("wheelhouse", type=Path, nargs="?", help="directory with local .whl files")
    args = parser.parse_args(argv)
    if args.scan is not None:
        if args.sbom is not None or args.wheelhouse is not None or args.require_sha256 or args.enrich:
            parser.error("--scan cannot be combined with SBOM arguments, --require-sha256, or --enrich")
        wheelhouse = args.scan
    elif args.sbom is None or args.wheelhouse is None:
        parser.error("provide both an SBOM and a wheelhouse, or use --scan WHEELHOUSE")
    else:
        wheelhouse = args.wheelhouse
    if args.summary and args.enrich:
        parser.error("--summary cannot be combined with --enrich")
    strict = args.require_sha256 or args.enrich
    try:
        if not wheelhouse.is_dir():
            raise ValueError(f"wheelhouse is not a directory: {wheelhouse}")
        if args.scan is not None:
            report = scan(wheelhouse)
            if args.summary:
                print_summary(report)
            print(json.dumps(report, indent=2))
            if not report["components"]:
                print("wheel-license-audit: no .whl files to scan", file=sys.stderr)
                return 1
            return 0
        with args.sbom.open(encoding="utf-8") as source:
            bom = json.load(source)
        if args.enrich:
            check_enrichment_input(bom)
        report = audit(bom, wheelhouse, require_sha256=strict)
        if args.enrich:
            if not report["components"]:
                print("wheel-license-audit: no versioned PyPI components to verify", file=sys.stderr)
                return 1
            failures = {row["status"] for row in report["components"]} & VERIFICATION_FAILURES
            if failures:
                details = ", ".join(sorted(failures))
                print(f"wheel-license-audit: SHA-256 verification incomplete ({details})", file=sys.stderr)
                return 1
            report = enrich_bom(bom, report)
    except (OSError, ValueError, BadZipFile, RuntimeError) as error:
        print(f"wheel-license-audit: {error}", file=sys.stderr)
        return 2
    if args.summary:
        print_summary(report)
    print(json.dumps(report, indent=2))
    if args.require_sha256 and not args.enrich:
        if not report["components"]:
            print("wheel-license-audit: no versioned PyPI components to verify", file=sys.stderr)
            return 1
        if any(component["status"] in VERIFICATION_FAILURES for component in report["components"]):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
