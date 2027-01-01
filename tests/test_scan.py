import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "wheel_license_audit.py"


class ScanTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(temporary.cleanup)
        self.wheelhouse = Path(temporary.name)

    def write_wheel(self, name, version, tag, expression=None):
        path = self.wheelhouse / f"{name}-{version}-{tag}.whl"
        headers = f"Metadata-Version: 2.4\nName: {name}\nVersion: {version}\n"
        if expression is not None:
            headers += f"License-Expression: {expression}\n"
        with ZipFile(path, "w") as archive:
            archive.writestr(f"{name}-{version}.dist-info/METADATA", headers + "\n")
        return path

    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-B", str(SCRIPT), *args], capture_output=True, text=True)

    def test_scan_groups_wheels_and_preserves_every_artifact(self):
        artifacts = [
            self.write_wheel("demo_lib", "1.0", "linux", "MIT"),
            self.write_wheel("Demo.Lib", "1.0", "macos", "BSD-3-Clause"),
            self.write_wheel("demo-lib", "1.0", "windows"),
            self.write_wheel("demo_lib", "1.1", "any", "MIT"),
        ]
        result = self.run_cli(f"--scan={self.wheelhouse}", "--summary")
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = json.loads(result.stdout)["components"]
        self.assertEqual([row["purl"] for row in rows], ["pkg:pypi/demo-lib@1.0", "pkg:pypi/demo-lib@1.1"])
        self.assertEqual([row["status"] for row in rows], ["conflicting", "declared"])
        self.assertTrue(all(row["bom_ref"] is None for row in rows))
        self.assertTrue(all(row["purl_source"] == "local-wheel-metadata" for row in rows))
        observed = {item["wheel"]: item["sha256"] for row in rows for item in row["artifacts"]}
        self.assertEqual(observed, {item.name: hashlib.sha256(item.read_bytes()).hexdigest() for item in artifacts})
        self.assertIn("conflicting=1, declared=1", result.stderr)
        self.assertIn('"BSD-3-Clause"; "MIT"; missing License-Expression', result.stderr)

    def test_scan_reports_empty_and_rejects_incompatible_arguments(self):
        result = self.run_cli("--scan", str(self.wheelhouse))
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout), {"components": []})
        self.assertIn("no .whl files", result.stderr)
        for extra in ("--enrich", "--require-sha256", "bom.json"):
            with self.subTest(extra=extra):
                result = self.run_cli("--scan", str(self.wheelhouse), extra)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")

    def test_audit_summary_escapes_control_chars_and_workflow_commands(self):
        expression = "MIT :::warning::test ##[error]\x1b[31m"
        self.write_wheel("demo", "1", "any", expression)
        sbom = self.wheelhouse / "bom.json"
        sbom.write_text(json.dumps({
            "bomFormat": "CycloneDX",
            "components": [{"purl": "pkg:pypi/demo@1"}],
        }), encoding="utf-8")
        result = self.run_cli(str(sbom), str(self.wheelhouse), "--summary")
        self.assertEqual(result.returncode, 0, result.stderr)
        row = json.loads(result.stdout)["components"][0]
        self.assertEqual(row["artifacts"][0]["license_expression"], expression)
        self.assertEqual(len(result.stderr.splitlines()), 2)
        self.assertIn("pkg:pypi/demo@1 [declared]", result.stderr)
        self.assertNotIn("::", result.stderr)
        self.assertNotIn("##[", result.stderr)
        self.assertNotIn("\x1b", result.stderr)
