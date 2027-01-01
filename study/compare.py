"""Render a paired comparison from the strict audit of this sample."""
from collections import defaultdict, Counter
import json
from pathlib import Path
import sys


def compare(report, manifest):
    groups = defaultdict(list)
    counts = Counter()
    rows = report["components"]
    if len(rows) != len(manifest):
        raise ValueError("unexpected number of components")
    for result, pin in zip(rows, manifest):
        purl = "pkg:pypi/{name}@{version}".format(**pin)
        if result["purl"] != purl:
            raise ValueError(f"expected {purl}")
        artifact, = result["artifacts"]
        if artifact["sha256"] != pin["sha256"]:
            raise ValueError(f"unexpected digest for {purl}")
        expression = artifact["license_expression"]
        label = "expression" if expression else (
            "classifiers only" if artifact.get("license_classifiers") else "neither"
        )
        counts[label] += 1
        groups[pin["name"]].append((pin["version"], expression or label, bool(expression)))
    pairs = [items for items in groups.values() if len(items) == 2]
    first = sum(items[0][2] for items in pairs)
    second = sum(items[1][2] for items in pairs)
    print("# License metadata in Python tooling wheels\n")
    print(f"Of {len(rows)} wheels, {counts['expression']} contained a License-Expression. "
          f"Among the rest, {counts['classifiers only']} had license classifiers and "
          f"{counts['neither']} had neither field.\n")
    print(f"For the {len(pairs)} projects with two releases, {first} earlier wheels and "
          f"{second} later wheels declared an expression. "
          "These counts describe the selected files only. A missing expression says "
          "nothing about license terms in other fields or files.\n")
    print("Project | First sample | Second sample")
    print("---|---|---")
    for name, items in groups.items():
        cells = [f"{v} · {value}" for v, value, _ in items]
        print(" | ".join([name, *cells, *(["—"] if len(cells) == 1 else [])]))


if __name__ == "__main__":
    pins = Path(__file__).with_name("pypi-sample.json")
    compare(json.load(sys.stdin), json.loads(pins.read_text(encoding="utf-8")))
