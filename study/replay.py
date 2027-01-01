"""Reproduce the sample wheelhouse and CycloneDX SBOM without installing packages."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import re
from urllib.parse import quote, urlsplit
from urllib.request import urlopen


MANIFEST = Path(__file__).with_name("pypi-sample.json")
MAX_WHEEL_BYTES = 6 * 1024 * 1024
MAX_INDEX_BYTES = 2 * 1024 * 1024
PYPI = "pypi.org"
FILES = "files.pythonhosted.org"
# Fixed releases from two roughly year-apart points in 2024/25. A few projects
# have a single release or a later first sample from early 2025.
VERSIONS = {
    "black": ("24.10.0", "25.11.0"),
    "build": ("1.2.2.post1", "1.3.0"),
    "certifi": ("2024.12.14", "2025.11.12"),
    "click": ("8.1.8", "8.3.1"),
    "coverage": ("7.6.10", "7.12.0"),
    "filelock": ("3.16.1", "3.20.0"),
    "flit-core": ("3.10.1", "3.12.0"),
    "hatch": ("1.13.0", "1.15.1"),
    "hatchling": ("1.26.3", "1.27.0"),
    "idna": ("3.10", "3.11"),
    "installer": ("0.7.0",),
    "nox": ("2024.10.9", "2025.11.12"),
    "packaging": ("24.2", "25.0"),
    "pdm": ("2.22.3", "2.26.0"),
    "pip": ("24.3.1", "25.3"),
    "pip-tools": ("7.4.1", "7.5.2"),
    "pluggy": ("1.5.0", "1.6.0"),
    "poetry": ("2.0.1", "2.2.1"),
    "poetry-core": ("2.0.1", "2.2.1"),
    "pre-commit": ("4.0.1", "4.5.0"),
    "pytest": ("8.3.4", "9.0.1"),
    "pytest-cov": ("6.0.0", "7.0.0"),
    "requests": ("2.32.3", "2.32.5"),
    "setuptools": ("75.6.0", "80.9.0"),
    "tox": ("4.23.2", "4.32.0"),
    "twine": ("5.1.1", "6.2.0"),
    "urllib3": ("2.3.0", "2.5.0"),
    "virtualenv": ("20.28.0", "20.35.4"),
    "wheel": ("0.45.0", "0.45.1"),
}


def check_host(url, host):
    parsed = urlsplit(url)
    if parsed.scheme != "https" or parsed.netloc != host:
        raise ValueError(f"Expected HTTPS URL at {host}: {url}")


def download(url, host, limit):
    check_host(url, host)
    with urlopen(url, timeout=30) as response:
        check_host(response.geturl(), host)
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"Download exceeded {limit} bytes: {url}")
    return data


def freeze_release(release):
    name, version = release
    url = f"https://{PYPI}/pypi/{quote(name, safe='')}/{quote(version, safe='')}/json"
    try:
        version_data = json.loads(download(url, PYPI, MAX_INDEX_BYTES))
    except OSError as exc:
        raise ValueError(f"Could not query {name} {version}: {exc}") from exc
    candidates = [
        item for item in version_data["urls"]
        if item["packagetype"] == "bdist_wheel"
        and not item["yanked"]
        and 0 < item["size"] <= MAX_WHEEL_BYTES
    ]
    if not candidates:
        raise ValueError(f"No non-yanked wheel within size limit for {name} {version}")
    selected = min(
        candidates,
        key=lambda item: (
            not item["filename"].endswith("-none-any.whl"),
            item["size"],
            item["filename"],
        ),
    )
    return {
        "name": name,
        "version": version,
        "filename": selected["filename"],
        "url": selected["url"],
        "size": selected["size"],
        "sha256": selected["digests"]["sha256"],
    }


def materialize_wheel(entry, wheelhouse):
    filename = entry["filename"]
    if re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.+-]*\.whl", filename) is None:
        raise ValueError(f"Invalid wheel filename: {filename}")
    size = entry["size"]
    if not 0 < size <= MAX_WHEEL_BYTES:
        raise ValueError(f"Invalid wheel size: {size}")
    path = wheelhouse / filename
    if path.exists() and path.stat().st_size == size:
        data = path.read_bytes()
        if sha256(data).hexdigest() == entry["sha256"]:
            return
    data = download(entry["url"], FILES, size)
    if len(data) != size or sha256(data).hexdigest() != entry["sha256"]:
        raise ValueError(f"Wheel disagrees with pinned size or SHA-256: {filename}")
    path.write_bytes(data)


def make_bom(entries):
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": [
            {
                "type": "library",
                "name": row["name"],
                "version": row["version"],
                "purl": f"pkg:pypi/{row['name']}@{row['version']}",
                "hashes": [{"alg": "SHA-256", "content": row["sha256"]}],
            }
            for row in entries
        ],
    }


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="directory for bom.json and wheelhouse/")
    parser.add_argument(
        "--freeze", action="store_true", help="rebuild the manifest from the fixed PyPI release list"
    )
    args = parser.parse_args()
    wheelhouse = args.output / "wheelhouse"
    wheelhouse.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(max_workers=8) as pool:
        if args.freeze:
            releases = [(name, version) for name, versions in VERSIONS.items() for version in versions]
            entries = list(pool.map(freeze_release, releases))
        else:
            entries = json.loads(MANIFEST.read_text(encoding="utf-8"))
        list(pool.map(lambda row: materialize_wheel(row, wheelhouse), entries))
    if args.freeze:
        write_json(MANIFEST, entries)
    write_json(args.output / "bom.json", make_bom(entries))
    print(f"Verified {len(entries)} wheels in {wheelhouse}")
    print(f"SBOM: {args.output / 'bom.json'}")


if __name__ == "__main__":
    main()
