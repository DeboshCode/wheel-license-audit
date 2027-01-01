import hashlib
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

    def wheel(self, name, version, tag, expression=None, classifiers=(), legacy_license=None):
        path = self.wheelhouse / f"{name}-{version}-{tag}.whl"
        with ZipFile(path, "w") as archive:
            headers = f"Metadata-Version: 2.4\nName: {name}\nVersion: {version}\n"
            if expression:
                headers += f"License-Expression: {expression}\n"
            if legacy_license:
                headers += f"License: {legacy_license}\n"
            for value in classifiers:
                headers += f"Classifier: {value}\n"
            archive.writestr(f"{name}-{version}.dist-info/METADATA", headers + "\n")
        return path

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

    def test_license_classifiers_preserve_source_without_inferring_expression(self):
        licenses = ["License :: OSI Approved :: BSD License", "License :: Other/Proprietary License"]
        classifiers = ["Programming Language :: Python"] + licenses
        self.wheel("legacy", "1", "any", classifiers=classifiers)
        self.wheel("modern", "1", "any", expression="MIT", classifiers=classifiers)
        self.wheel("empty", "1", "any", classifiers=classifiers[:1])
        bom = {"bomFormat": "CycloneDX", "components": [
            {"purl": f"pkg:pypi/{name}@1"} for name in ("legacy", "modern", "empty")
        ]}
        legacy, modern, empty = audit(bom, self.wheelhouse)["components"]
        self.assertEqual(legacy["status"], "undeclared")
        self.assertIsNone(legacy["artifacts"][0]["license_expression"])
        self.assertEqual(legacy["artifacts"][0]["license_classifiers"], licenses)
        self.assertEqual(modern["artifacts"][0]["license_expression"], "MIT")
        self.assertNotIn("license_classifiers", modern["artifacts"][0])
        self.assertNotIn("license_classifiers", empty["artifacts"][0])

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

    def test_legacy_license_is_bounded_and_keeps_status_undeclared(self):
        long_text = "License text " * 25
        self.wheel("legacy", "1", "any", legacy_license=long_text)
        self.wheel("short", "1", "any", legacy_license="Public Domain")
        self.wheel("modern", "1", "any", "MIT", legacy_license="Old field")
        bom = {"bomFormat": "CycloneDX", "components": [
            {"purl": f"pkg:pypi/{name}@1"} for name in ("legacy", "short", "modern")
        ]}
        legacy, short, modern = audit(bom, self.wheelhouse)["components"]
        artifact = legacy["artifacts"][0]
        self.assertEqual(legacy["status"], "undeclared")
        self.assertIsNone(artifact["license_expression"])
        self.assertEqual(artifact["legacy_license"], long_text[:256])
        self.assertIs(artifact["legacy_license_truncated"], True)
        self.assertEqual(short["artifacts"][0]["legacy_license"], "Public Domain")
        self.assertNotIn("legacy_license_truncated", short["artifacts"][0])
        self.assertNotIn("legacy_license", modern["artifacts"][0])

    def test_strict_verification_filters_same_identity_wheels(self):
        matching = self.wheel("demo_lib", "1", "any", "MIT")
        self.wheel("demo_lib", "1", "other", "BSD-3-Clause")
        wrong_name = self.wheel("other", "1", "any", "MIT")
        digest = hashlib.sha256(matching.read_bytes()).hexdigest()
        wrong_digest = hashlib.sha256(wrong_name.read_bytes()).hexdigest()
        hashes = [{"alg": "SHA-256", "content": value} for value in (digest.upper(), wrong_digest)]
        bom = {"bomFormat": "CycloneDX", "components": [
            {"purl": "pkg:pypi/demo-lib@1", "hashes": hashes},
            {"purl": "pkg:pypi/demo-lib@1", "hashes": hashes[1:]},
            {"purl": "pkg:pypi/demo-lib@1", "hashes": [{"alg": "SHA-512", "content": "0" * 128}]},
            {"purl": "pkg:pypi/demo-lib@2", "hashes": hashes},
        ]}
        rows = audit(bom, self.wheelhouse, require_sha256=True)["components"]
        self.assertEqual(
            [row["status"] for row in rows],
            ["declared", "sha256-mismatch", "missing-sha256", "missing-wheel"],
        )
        self.assertEqual(rows[0]["artifacts"], [{
            "wheel": matching.name, "license_expression": "MIT", "sha256": digest,
        }])
        self.assertTrue(all(not row["artifacts"] for row in rows[1:]))
        default = audit(bom, self.wheelhouse)["components"][0]
        self.assertEqual(default["status"], "conflicting")
        self.assertTrue(all("sha256" not in artifact for artifact in default["artifacts"]))

    def test_strict_cli_exit_codes(self):
        wheel = self.wheel("demo", "1", "any", "MIT")
        digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
        sbom = self.wheelhouse / "bom.json"
        component = {"purl": "pkg:pypi/demo@1"}
        command = [sys.executable, str(SCRIPT), "--require-sha256", str(sbom), str(self.wheelhouse)]
        cases = [
            ([{**component, "hashes": [{"alg": "SHA-256", "content": digest}]}], 0, "declared"),
            ([{**component, "hashes": [{"alg": "SHA-256", "content": "0" * 64}]}], 1, "sha256-mismatch"),
            ([component], 1, "missing-sha256"),
            ([], 1, None),
            ([{**component, "hashes": [{"alg": "SHA-256", "content": "bad"}]}], 2, None),
        ]
        for components, code, status in cases:
            with self.subTest(components=components):
                sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "components": components}), encoding="utf-8")
                result = subprocess.run(command, capture_output=True, text=True)
                self.assertEqual(result.returncode, code)
                if code == 2:
                    self.assertIn("invalid SHA-256 digest", result.stderr)
                    self.assertEqual(result.stdout, "")
                else:
                    report = json.loads(result.stdout)
                    self.assertEqual([row["status"] for row in report["components"]], [status] if status else [])

    def test_strict_fallback_to_wheel_distribution_reference(self):
        wheel = self.wheel("demo", "1", "any", "MIT")
        hashes = [{"alg": "SHA-256", "content": hashlib.sha256(wheel.read_bytes()).hexdigest()}]
        base = {"purl": "pkg:pypi/demo@1"}
        wheel_url = "https://example.test/download/demo-1-any.whl"
        fallback = {"type": "distribution", "url": wheel_url + "?download=1", "hashes": hashes}
        cases = [
            ({"externalReferences": [fallback]}, "declared"),
            ({"externalReferences": [fallback], "hashes": [{"alg": "SHA-512", "content": "0" * 128}]}, "declared"),
            ({"externalReferences": [fallback], "hashes": [{"alg": "SHA-256", "content": "0" * 64}]}, "sha256-mismatch"),
            ({"externalReferences": [{**fallback, "type": "website"}]}, "missing-sha256"),
            ({"externalReferences": [{**fallback, "url": "https://example.test/download/demo.tar.gz"}]}, "missing-sha256"),
            ({"externalReferences": [{**fallback, "url": "https://example.test/download?name=demo.whl"}]}, "missing-sha256"),
        ]
        for component, status in cases:
            with self.subTest(component=component):
                bom = {"bomFormat": "CycloneDX", "components": [{**base, **component}]}
                report = audit(bom, self.wheelhouse, require_sha256=True)
                self.assertEqual(report["components"][0]["status"], status)

    def test_strict_fallback_to_cyclonedx_py_requirements_hashes(self):
        wheel = self.wheel("demo_lib", "1", "any", "MIT")
        matching = [{"alg": "SHA-256", "content": hashlib.sha256(wheel.read_bytes()).hexdigest()}]
        mismatch = [{"alg": "SHA-256", "content": "0" * 64}]
        implicit = {
            "type": "distribution", "url": "https://pypi.org/simple/demo-lib/",
            "comment": "implicit dist url", "hashes": matching,
        }
        cases = [
            ({"externalReferences": [implicit]}, "declared"),
            ({"externalReferences": [{**implicit, "hashes": mismatch}]}, "sha256-mismatch"),
            ({"externalReferences": [{**implicit, "comment": "Other source"}]}, "missing-sha256"),
            ({"externalReferences": [{**implicit, "type": "website"}]}, "missing-sha256"),
            ({"externalReferences": [{**implicit, "url": "https://pypi.org/simple/other/"}]}, "missing-sha256"),
            ({"externalReferences": [{**implicit, "url": "https://example.test/simple/demo-lib/"}]}, "missing-sha256"),
            ({"externalReferences": [{**implicit, "url": implicit["url"] + "?download=1"}]}, "missing-sha256"),
            ({"hashes": mismatch, "externalReferences": [implicit]}, "sha256-mismatch"),
            ({"externalReferences": [implicit, {
                "type": "distribution", "url": "https://example.test/demo_lib-1-any.whl",
                "hashes": mismatch,
            }]}, "sha256-mismatch"),
        ]
        for fields, status in cases:
            with self.subTest(fields=fields):
                component = {"purl": "pkg:pypi/Demo_Lib@1", **fields}
                bom = {"bomFormat": "CycloneDX", "components": [component]}
                report = audit(bom, self.wheelhouse, require_sha256=True)
                self.assertEqual(report["components"][0]["status"], status)

    def run_enrich(self, bom):
        source = self.wheelhouse / "input.cdx.json"
        original = json.dumps(bom)
        source.write_text(original, encoding="utf-8")
        command = [sys.executable, str(SCRIPT), "--enrich", str(source), str(self.wheelhouse)]
        result = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(source.read_text(encoding="utf-8"), original)
        return result

    def test_enrich_preserves_existing_data_and_only_adds_valid_declarations(self):
        try:
            import packaging.licenses
        except ImportError:
            self.skipTest("requires the optional enrichment dependency")

        def component(name, expression=None, **extra):
            artifact = self.wheel(name, "1", "any", expression, legacy_license="unparsed text")
            return {
                "type": "library", "name": name, "purl": f"pkg:pypi/{name}@1",
                "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(artifact.read_bytes()).hexdigest()}],
                **extra,
            }

        supported = component("valid", "mit OR Apache-2.0")
        components = [
            {"type": "library", "name": "npm", "purl": "pkg:npm/npm@1"},
            supported,
            component("existing", "MIT", licenses=[{"license": {"name": "Original"}}]),
            component("evidence", "MIT", evidence={"licenses": [{"license": {"id": "MIT"}}]}),
            component("invalid", "Fabricated-License"),
            component("legacy"),
        ]
        bom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 6,
               "components": components, "dependencies": [{"ref": "keep-order", "dependsOn": []}]}
        result = self.run_enrich(bom)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("skipping invalid License-Expression", result.stderr)
        enriched = json.loads(result.stdout)
        expected = list(components)
        expected[1] = {**supported, "licenses": [{"expression": "MIT OR Apache-2.0"}]}
        self.assertEqual(enriched, {**bom, "version": 7, "components": expected})
        self.assertEqual(list(enriched), list(bom))
        result = self.run_enrich(enriched)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), enriched)

    def test_enrich_emits_nothing_on_invalid_boms_or_verification_errors(self):
        self.wheel("demo", "1", "any", "MIT")
        component = {"purl": "pkg:pypi/demo@1"}
        bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [component]}
        cases = [
            (bom, 1, "missing-sha256"),
            ({**bom, "components": [{"purl": "pkg:npm/demo@1"}]}, 1, "no versioned PyPI"),
            ({**bom, "specVersion": "1.4"}, 2, "specVersion"),
            ({**bom, "signature": {}}, 2, "signed BOM"),
            ({**bom, "components": [{**component, "signature": {}}]}, 2, "signed BOM"),
        ]
        for document, code, error in cases:
            with self.subTest(document=document):
                result = self.run_enrich(document)
                self.assertEqual(result.returncode, code)
                self.assertIn(error, result.stderr)
                self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
