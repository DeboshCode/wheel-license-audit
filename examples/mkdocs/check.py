"""Validate the pinned MkDocs export after enrichment, including the dependency graph."""
import json
from pathlib import Path
import sys
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

expected = json.loads(Path(__file__).with_name("bom.json").read_text())
licenses = {
    "click": "BSD-3-Clause",
    "markdown": "BSD-3-Clause",
    "markupsafe": "BSD-3-Clause",
    "mkdocs": "BSD-2-Clause",
    "mkdocs-get-deps": "MIT",
    "packaging": "Apache-2.0 OR BSD-2-Clause",
    "platformdirs": "MIT",
    "python-dateutil": "BSD-3-Clause",
    "pyyaml-env-tag": "MIT",
}
for component in expected["components"]:
    if component["name"] in licenses:
        component["licenses"] = [{"expression": licenses.pop(component["name"])}]
expected["version"] += 1
actual = Path(sys.argv[1]).read_text()
error = JsonStrictValidator(SchemaVersion.V1_5).validate_str(actual)
if error:
    raise SystemExit(str(error))
if licenses or len(expected["components"]) != 16 or json.loads(actual) != expected:
    raise SystemExit("Unexpected change to the MkDocs inventory")
print("All 16 components preserved, nine expressions added, dependency graph unchanged.")
