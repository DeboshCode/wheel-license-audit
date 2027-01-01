"""Generate the readable results table from a verified run."""
import json
from pathlib import Path
import sys

here = Path(__file__).resolve().parent
pins = {p["rank"]: p for p in json.loads((here / "manifest.json").read_text())["included"]}
rows = json.loads(Path(sys.argv[1]).read_text())
print("# Wheel declarations in a ranked PyPI sample\n")
print("Each row describes one file. The starting export had no component licenses. "
      "A dash means the tool left that field absent. "
      "An asterisk marks a file outside the initial universal-wheel selection. "
      "The metadata column prioritizes an expression, then classifiers, then legacy text.\n")
print("[Method and limitations](README.md) · [File hashes](manifest.json) · [Machine-readable results](results.json)\n")
print("Rank | Project | Release | Expression added | Metadata")
print("---:|---|---|---|---")
for row in rows:
    pin = pins[row["rank"]]
    star = " \\*" if "original_exclusion_reason" in pin else ""
    link = f"https://pypi.org/project/{row['project']}/{row['version']}/"
    print(f"{row['rank']} | [{row['project']}]({link}){star} | {row['version']} | "
          f"{row['expression'] or '—'} | {row['metadata']}")
