import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile

from wheel_license_audit import audit


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "wheel_license_audit.py"


class AuditTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(directory.cleanup)
        self.wheelhouse = Path(directory.name)

    def wheel(self, name, version, tag, expression=None):
        path = self.wheelhouse / f"{name}-{version}-{tag}.whl"
        with ZipFile(path, "w") as archive:
            headers = f"Metadata-Version: 2.4\nName: {name}\nVersion: {version}\n"
            if expression:
                headers += f"License-Expression: {expression}\n"
            archive.writestr(f"{name}-{version}.dist-info/METADATA", headers + "\n")

    def test_audits_each_artifact_and_preserves_input(self):
        self.wheel("demo_lib", "1.2", "linux", "MIT")
        self.wheel("demo_lib", "1.2", "macos", "BSD-3-Clause")
        self.wheel("demo_lib", "1.2", "windows")
        self.wheel("demo_lib", "1.3", "any", "Apache-2.0")
        self.wheel("partial", "1", "linux", "MIT")
        self.wheel("partial", "1", "macos")
        self.wheel("unknown", "1", "any")
        bom = {
            "bomFormat": "CycloneDX",
            "components": [
                {"purl": "pkg:pypi/demo-lib@1.2", "bom-ref": "a"},
                {"purl": "pkg:pypi/demo-lib@1.3"},
                {"purl": "pkg:pypi/demo-lib@1.4"},
                {"purl": "pkg:pypi/partial@1"},
                {"purl": "pkg:pypi/unknown@1"},
                {"purl": "pkg:npm/demo@1"},
            ],
            "dependencies": [{"ref": "a", "dependsOn": []}],
        }
        original = json.dumps(bom)
        result = audit(bom, self.wheelhouse)["components"]
        self.assertEqual(
            [row["status"] for row in result],
            ["conflicting", "declared", "missing-wheel", "partial", "undeclared"],
        )
        self.assertEqual(result[0]["bom_ref"], "a")
        self.assertEqual(len(result[0]["artifacts"]), 3)
        self.assertEqual(json.dumps(bom), original)
        self.assertEqual(audit(bom, self.wheelhouse)["components"], result)

    def test_cli_writes_json_and_reports_invalid_wheel(self):
        self.wheel("demo", "1", "any", "MIT")
        sbom = self.wheelhouse / "bom.json"
        sbom.write_text(
            json.dumps({"bomFormat": "CycloneDX", "components": [{"purl": "pkg:pypi/demo@1"}]}),
            encoding="utf-8",
        )
        command = [sys.executable, str(SCRIPT), str(sbom), str(self.wheelhouse)]
        result = subprocess.run(command, capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(result.stdout)["components"][0]["status"], "declared")
        (self.wheelhouse / "invalid.whl").write_text("not a wheel", encoding="utf-8")
        result = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
