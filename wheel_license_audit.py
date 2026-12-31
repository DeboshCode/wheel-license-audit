"""Report license declarations in local wheels matched to a CycloneDX SBOM."""

import argparse
import json
import re
import sys
from collections import defaultdict
from email import policy
from email.parser import BytesParser
from pathlib import Path
from urllib.parse import unquote
from zipfile import BadZipFile, ZipFile


VERSION = "0.1.0"
MAX_METADATA_BYTES = 2 * 1024 * 1024
PYPI_PURL = re.compile(r"pkg:pypi/([^/@?#]+)@([^/?#]+)(?:\?[^#]*)?$")


def canonical_name(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def wheel_metadata(path):
    with ZipFile(path) as archive:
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
    metadata = BytesParser(policy=policy.default).parsebytes(data)
    for field in ("Name", "Version", "License-Expression"):
        if len(metadata.get_all(field, [])) > 1:
            raise ValueError(f"{path.name}: duplicate {field} header")
    name = str(metadata.get("Name", "")).strip()
    version = str(metadata.get("Version", "")).strip()
    if not name or not version:
        raise ValueError(f"{path.name}: missing Name or Version in METADATA")
    expression = str(metadata.get("License-Expression", "")).strip() or None
    return (canonical_name(name), version), {
        "wheel": path.name,
        "license_expression": expression,
    }


def audit(bom, wheelhouse):
    if not isinstance(bom, dict) or bom.get("bomFormat") != "CycloneDX":
        raise ValueError("expected a CycloneDX JSON SBOM")
    components = bom.get("components", [])
    if not isinstance(components, list) or any(not isinstance(item, dict) for item in components):
        raise ValueError("expected components to be a list of objects")

    wheels = defaultdict(list)
    for path in sorted(wheelhouse.glob("*.whl")):
        key, record = wheel_metadata(path)
        wheels[key].append(record)

    results = []
    for component in components:
        purl = component.get("purl")
        match = PYPI_PURL.fullmatch(purl) if isinstance(purl, str) else None
        if not match:
            continue
        name, version = map(unquote, match.groups())
        artifacts = wheels.get((canonical_name(name), version), [])
        expressions = {artifact["license_expression"] for artifact in artifacts}
        if not artifacts:
            status = "missing-wheel"
        elif not expressions - {None}:
            status = "undeclared"
        elif len(expressions - {None}) > 1:
            status = "conflicting"
        elif None in expressions:
            status = "partial"
        else:
            status = "declared"
        results.append({
            "purl": purl,
            "bom_ref": component.get("bom-ref"),
            "status": status,
            "artifacts": artifacts,
        })
    return {"components": results}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument("sbom", type=Path, help="CycloneDX JSON SBOM")
    parser.add_argument("wheelhouse", type=Path, help="directory with local .whl files")
    args = parser.parse_args(argv)
    try:
        if not args.wheelhouse.is_dir():
            raise ValueError(f"wheelhouse is not a directory: {args.wheelhouse}")
        with args.sbom.open(encoding="utf-8") as source:
            report = audit(json.load(source), args.wheelhouse)
    except (OSError, ValueError, BadZipFile, RuntimeError) as error:
        print(f"wheel-license-audit: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
