import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
import zipfile

spec = importlib.util.spec_from_file_location("evidence", Path(__file__).with_name("distribution-evidence.py"))
evidence = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evidence)

class DistributionEvidenceTests(unittest.TestCase):
    def fixture(self, directory, *, extra=None, traversal=False, missing=False, stale_dependency=False):
        prefix = "theme/keycloak/common/resources/"
        jar = io.BytesIO()
        with zipfile.ZipFile(jar, "w") as vendor:
            for asset in ("vendor/rfc4648/rfc4648.js", "vendor/patternfly-v5/patternfly.min.css",
                          "vendor/patternfly-v4/patternfly.min.css", "vendor/patternfly-v3/css/patternfly.min.css"):
                if not (missing and "rfc4648" in asset):
                    vendor.writestr(prefix + asset, "fixture")
            if extra:
                vendor.writestr(prefix + extra, "fixture")
        path = directory / "fixture.zip"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("server/lib/keycloak-themes-vendor-26.8.2.jar", jar.getvalue())
            for prefix, version in evidence.REVIEWED_JARS.items():
                archive.writestr("server/lib/" + prefix + ("0.0.0" if stale_dependency else version) + ".jar", b"synthetic fixture")
            if traversal:
                archive.writestr("../outside", "must not be extracted")
        return path

    def test_inventory(self):
        with tempfile.TemporaryDirectory() as work:
            p = Path(work)
            archive = self.fixture(p)
            report = evidence.inspect(archive, "a"*40, p/"unpacked")
            self.assertEqual(report["distribution"]["sha256"], evidence.file_digest(archive))
            self.assertEqual(len(report["jars"]), 3)
            self.assertEqual(len(report["vendor_javascript"]), 1)

    def test_vendor_deny_and_missing(self):
        for options in ({"extra": "vendor/patternfly-v3/js/bootstrap.js"},
                        {"extra": "vendor/react/react.js"}, {"missing": True}, {"stale_dependency": True}):
            with self.subTest(options=options), tempfile.TemporaryDirectory() as work:
                p = Path(work)
                with self.assertRaises(ValueError):
                    evidence.inspect(self.fixture(p, **options), "a"*40, p/"unpacked")

    def test_traversal(self):
        with tempfile.TemporaryDirectory() as work:
            p = Path(work)
            with self.assertRaises(ValueError):
                evidence.inspect(self.fixture(p, traversal=True), "a"*40, p/"unpacked")
            self.assertFalse((p/"outside").exists())

if __name__ == "__main__":
    unittest.main()
