"""Integration check for this three-package uv example."""
import json
from pathlib import Path
import sys

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

expected = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
expected["version"] += 1
idna, = [c for c in expected["components"] if c["name"] == "idna"]
idna["licenses"] = [{"expression": "BSD-3-Clause"}]
actual = Path(sys.argv[2]).read_text(encoding="utf-8")
error = JsonStrictValidator(SchemaVersion.V1_5).validate_str(actual)
if error:
    raise SystemExit(str(error))
if json.loads(actual) != expected:
    raise SystemExit("Unexpected change to the uv example")
print("Schema valid. Only idna licenses and BOM version changed.")
