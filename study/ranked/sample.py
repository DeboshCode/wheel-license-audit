"""Freeze or replay an auditable sample from 30-day PyPI download rankings."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
from urllib.error import HTTPError
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import replay


ROOT = Path(__file__).resolve().parent
RANKING_HOST = "hugovk.dev"
RANKING_URL = f"https://{RANKING_HOST}/top-pypi-packages/top-pypi-packages-30-days.min.json"
MAX_PROJECT_BYTES = 24 * 1024 * 1024
MAX_RANKING_BYTES = 2 * 1024 * 1024
MAX_SUPPLEMENT_WHEEL_BYTES = 64 * 1024 * 1024
MAX_SUPPLEMENT_TOTAL_BYTES = 250 * 1024 * 1024
STABLE_VERSION = re.compile(r"(?:(\d+)!)?(\d+(?:\.\d+)*)(?:\.post(\d+))?")
PROJECT = re.compile(r"[a-z0-9]+(?:[-_.][a-z0-9]+)*")
RANK_COUNT = 100


def stable_key(version):
    parsed = STABLE_VERSION.fullmatch(version)
    if parsed is None:
        return None
    epoch, release, post = parsed.groups()
    release = [int(part) for part in release.split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    return int(epoch or 0), tuple(release), -1 if post is None else int(post)


def freeze_ranking():
    data = replay.download(RANKING_URL, RANKING_HOST, MAX_RANKING_BYTES)
    source = json.loads(data)
    rows = [
        {"rank": rank, "name": item["project"], "downloads": item["download_count"]}
        for rank, item in enumerate(source["rows"][:RANK_COUNT], 1)
    ]
    if len(rows) != RANK_COUNT or len({row["name"] for row in rows}) != RANK_COUNT:
        raise ValueError(f"Expected {RANK_COUNT} distinct ranked projects")
    if any(not PROJECT.fullmatch(row["name"]) for row in rows):
        raise ValueError("Ranking contains an invalid project name")
    counts = [row["downloads"] for row in rows]
    if counts != sorted(counts, reverse=True):
        raise ValueError("Ranking rows are out of download order")
    return {
        "source_url": RANKING_URL,
        "source_last_update": source["last_update"],
        "source_provider": source["source"],
        "source_sha256": sha256(data).hexdigest(),
        "retrieved_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "window_days": 30,
        "rows": rows,
    }


def select_release(row):
    name = row["name"]
    url = f"https://{replay.PYPI}/pypi/{quote(name, safe='')}/json"
    try:
        index = json.loads(replay.download(url, replay.PYPI, MAX_PROJECT_BYTES))
    except HTTPError as exc:
        if exc.code != 404:
            raise
        return {**row, "reason": "project-not-found-on-pypi"}
    stable = [
        (key, version)
        for version, artifacts in index["releases"].items()
        if (key := stable_key(version)) is not None
        and any(not item["yanked"] for item in artifacts)
    ]
    if not stable:
        return {**row, "reason": "no-stable-non-yanked-release"}
    _, version = max(stable)
    row = {**row, "version": version}
    wheels = [
        item for item in index["releases"][version]
        if not item["yanked"]
        and item["packagetype"] == "bdist_wheel"
        and item["filename"].endswith("-none-any.whl")
    ]
    if not wheels:
        return {**row, "reason": "no-non-yanked-universal-wheel"}
    wheel = min(wheels, key=lambda item: (item["size"], item["filename"]))
    if not 0 < wheel["size"] <= replay.MAX_WHEEL_BYTES:
        return {
            **row, "reason": "smallest-universal-wheel-outside-size-limit",
            "smallest_universal_bytes": wheel["size"],
        }
    return {
        **row,
        "selection_reason": "universal",
        "filename": wheel["filename"],
        "url": wheel["url"],
        "size": wheel["size"],
        "sha256": wheel["digests"]["sha256"],
        "uploaded_utc": wheel["upload_time_iso_8601"],
    }


def select_supplement(row):
    row = dict(row)
    previous_reason = row.pop("reason")
    row.setdefault("original_exclusion_reason", previous_reason)
    if "version" not in row:
        return {**row, "reason": "no-stable-release-for-supplement"}
    name = quote(row["name"], safe="")
    version = quote(row["version"], safe="")
    url = f"https://{replay.PYPI}/pypi/{name}/{version}/json"
    release = json.loads(replay.download(url, replay.PYPI, replay.MAX_INDEX_BYTES))
    wheels = [
        item for item in release["urls"]
        if not item["yanked"]
        and item["packagetype"] == "bdist_wheel"
        and item["filename"].endswith(".whl")
    ]
    if not wheels:
        return {**row, "reason": "no-non-yanked-wheel"}
    wheel = min(wheels, key=lambda item: (item["size"], item["filename"]))
    if not 0 < wheel["size"] <= MAX_SUPPLEMENT_WHEEL_BYTES:
        return {
            **row, "reason": "smallest-wheel-outside-supplemental-size-limit",
            "smallest_wheel_bytes": wheel["size"],
        }
    return {
        **row,
        "selection_reason": "supplemental-any-platform",
        "filename": wheel["filename"],
        "url": wheel["url"],
        "size": wheel["size"],
        "sha256": wheel["digests"]["sha256"],
        "uploaded_utc": wheel["upload_time_iso_8601"],
    }


def supplement(manifest, pool):
    entries = [
        {"selection_reason": "universal", **row} for row in manifest["included"]
    ]
    excluded = []
    total = sum(row["size"] for row in entries if row["selection_reason"] == "supplemental-any-platform")
    for row in pool.map(select_supplement, manifest["excluded"]):
        if "reason" in row:
            excluded.append(row)
        elif total + row["size"] > MAX_SUPPLEMENT_TOTAL_BYTES:
            excluded.append({**row, "reason": "supplemental-total-size-limit"})
        else:
            entries.append(row)
            total += row["size"]
    return {
        **manifest,
        "max_supplemental_wheel_bytes": MAX_SUPPLEMENT_WHEEL_BYTES,
        "max_supplemental_total_bytes": MAX_SUPPLEMENT_TOTAL_BYTES,
        "included": sorted(entries, key=lambda row: row["rank"]),
        "excluded": excluded,
    }


def materialize(row, wheelhouse):
    if row["selection_reason"] == "universal":
        replay.materialize_wheel(row, wheelhouse)
        return
    filename = row["filename"]
    if re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.+-]*\.whl", filename) is None:
        raise ValueError(f"Invalid wheel filename: {filename}")
    size = row["size"]
    if not 0 < size <= MAX_SUPPLEMENT_WHEEL_BYTES:
        raise ValueError(f"Invalid supplemental size: {size}")
    path = wheelhouse / filename
    if path.exists() and path.stat().st_size == size:
        with path.open("rb") as stream:
            digest = sha256()
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        if digest.hexdigest() == row["sha256"]:
            return
    data = replay.download(row["url"], replay.FILES, size)
    if len(data) != size or sha256(data).hexdigest() != row["sha256"]:
        raise ValueError(f"Supplemental wheel disagrees with pinned size or SHA-256: {filename}")
    path.write_bytes(data)


def make_requirements(entries):
    return "".join(
        f"{row['name']}=={row['version']} --hash=sha256:{row['sha256']}\n"
        for row in entries
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="directory for bom.json and wheelhouse/")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--freeze", action="store_true", help="select current wheels for the pinned ranking"
    )
    mode.add_argument("--supplement", action="store_true", help="resolve exclusions at their pinned releases")
    args = parser.parse_args()
    wheelhouse = args.output / "wheelhouse"
    wheelhouse.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(max_workers=8) as pool:
        if args.freeze:
            ranking_path = ROOT / "ranking.json"
            ranking = (
                json.loads(ranking_path.read_text(encoding="utf-8"))
                if ranking_path.exists() else freeze_ranking()
            )
            rows = list(pool.map(select_release, ranking["rows"]))
            manifest = {
                "ranking_source_url": ranking["source_url"],
                "ranking_source_last_update": ranking["source_last_update"],
                "ranking_source_sha256": ranking["source_sha256"],
                "selected_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "max_wheel_bytes": replay.MAX_WHEEL_BYTES,
                "included": [row for row in rows if "reason" not in row],
                "excluded": [row for row in rows if "reason" in row],
            }
        else:
            manifest = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
        if args.freeze or args.supplement:
            manifest = supplement(manifest, pool)
        entries = manifest["included"]
        if sum(row["size"] for row in entries if row["selection_reason"] == "supplemental-any-platform") > MAX_SUPPLEMENT_TOTAL_BYTES:
            raise ValueError("Pinned supplemental wheels exceed the total byte limit")
        ranks = sorted(row["rank"] for row in entries + manifest["excluded"])
        if ranks != list(range(1, RANK_COUNT + 1)):
            raise ValueError("Manifest must account for every rank exactly once")
        list(pool.map(lambda row: materialize(row, wheelhouse), entries))
    if args.freeze and not ranking_path.exists():
        replay.write_json(ROOT / "ranking.json", ranking)
    if args.freeze or args.supplement:
        replay.write_json(ROOT / "manifest.json", manifest)
        (ROOT / "requirements.txt").write_text(make_requirements(entries), encoding="utf-8")
    replay.write_json(args.output / "bom.json", replay.make_bom(entries))
    print(f"Verified {len(entries)} wheels, recorded {len(manifest['excluded'])} exclusions")
    print(f"SBOM: {args.output / 'bom.json'}")


if __name__ == "__main__":
    main()
