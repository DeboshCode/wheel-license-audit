"""Pin or replay one current universal wheel per project in the prior study."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from email import policy
from email.parser import BytesParser
import json
from pathlib import Path
import re
import sys
from urllib.parse import quote
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import replay

MANIFEST = Path(__file__).with_name("manifest.json")
MAX_PROJECT_BYTES = 16 * 1024 * 1024
STABLE_VERSION = re.compile(r"(?:(\d+)!)?(\d+(?:\.\d+)*)(?:\.post(\d+))?")


def stable_key(version):
    parsed = STABLE_VERSION.fullmatch(version)
    if parsed is None:
        return None
    epoch, release, post = parsed.groups()
    release = [int(part) for part in release.split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    return int(epoch or 0), tuple(release), -1 if post is None else int(post)


def pick_latest(name):
    url = f"https://{replay.PYPI}/pypi/{quote(name, safe='')}/json"
    project = json.loads(replay.download(url, replay.PYPI, MAX_PROJECT_BYTES))
    versions = sorted(
        ((key, version) for version in project["releases"] if (key := stable_key(version))),
        reverse=True,
    )
    for _, version in versions:
        candidates = [
            resource for resource in project["releases"][version]
            if resource["packagetype"] == "bdist_wheel"
            and not resource["yanked"]
            and 0 < resource["size"] <= replay.MAX_WHEEL_BYTES
            and resource["filename"].endswith("-none-any.whl")
        ]
        if not candidates:
            continue
        selected = min(candidates, key=lambda row: (row["size"], row["filename"]))
        return {
            "name": name,
            "version": version,
            "filename": selected["filename"],
            "url": selected["url"],
            "size": selected["size"],
            "sha256": selected["digests"]["sha256"],
            "uploaded_utc": selected["upload_time_iso_8601"],
        }
    raise ValueError(f"No non-yanked universal wheel for a stable version of {name}")


def inspect_metadata(entry, wheelhouse):
    with ZipFile(wheelhouse / entry["filename"]) as wheel:
        [member] = [
            item for item in wheel.namelist()
            if re.fullmatch(r"[^/]+\.dist-info/METADATA", item)
        ]
        fields = BytesParser(policy=policy.default).parsebytes(wheel.read(member))
    classifiers = [
        str(value) for value in fields.get_all("Classifier", [])
        if str(value).startswith("License ::")
    ]
    legacy = str(fields.get("License", "")).strip()
    return {
        "name": entry["name"],
        "version": entry["version"],
        "metadata_version": str(fields["Metadata-Version"]),
        "expression": str(fields.get("License-Expression", "")).strip() or None,
        "license_classifiers": classifiers,
        "legacy_license_populated": legacy.casefold() not in ("", "unknown"),
        "license_file_fields": len(fields.get_all("License-File", [])),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--freeze", action="store_true")
    args = parser.parse_args()
    wheelhouse = args.output / "wheelhouse"
    wheelhouse.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(max_workers=8) as pool:
        if args.freeze:
            entries = list(pool.map(pick_latest, replay.VERSIONS))
        else:
            entries = json.loads(MANIFEST.read_text(encoding="utf-8"))
        list(pool.map(lambda row: replay.materialize_wheel(row, wheelhouse), entries))
    if args.freeze:
        replay.write_json(MANIFEST, entries)
    replay.write_json(args.output / "bom.json", replay.make_bom(entries))
    rows = [inspect_metadata(row, wheelhouse) for row in entries]
    replay.write_json(args.output / "metadata.json", rows)
    print(Counter(
        "expression" if row["expression"]
        else "classifiers" if row["license_classifiers"]
        else "neither"
        for row in rows
    ))


if __name__ == "__main__":
    main()
