import importlib.util
import io
from pathlib import Path
import tempfile
import tarfile
import unittest
import zipfile

spec = importlib.util.spec_from_file_location("evidence", Path(__file__).with_name("distribution-evidence.py"))
evidence = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evidence)

class DistributionEvidenceTests(unittest.TestCase):
    def fixture(self, directory, *, extra=None, traversal=False, missing=False, stale_dependency=False, missing_notice=False, tampered_notice=False, missing_attribution=False):
        prefix = "theme/keycloak/common/resources/"
        jar = io.BytesIO()
        with zipfile.ZipFile(jar, "w") as vendor:
            for asset in ("vendor/rfc4648/rfc4648.js", "vendor/patternfly-v5/patternfly.min.css",
                          "vendor/patternfly-v4/patternfly.min.css", "vendor/patternfly-v3/css/patternfly.min.css"):
                if not (missing and "rfc4648" in asset):
                    vendor.writestr(prefix + asset, "fixture")
            if extra:
                vendor.writestr(prefix + extra, "fixture")
            vendor.writestr(prefix + "vendor/patternfly-v5/assets/fonts/example.woff2", b"synthetic font fixture")
        path = directory / "fixture.zip"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("server/lib/keycloak-themes-vendor-26.8.2.jar", jar.getvalue())
            for prefix, version in evidence.REVIEWED_JARS.items():
                archive.writestr("server/lib/" + prefix + ("0.0.0" if stale_dependency else version) + ".jar", b"synthetic fixture")
            for i, name in enumerate(evidence.REVIEWED_NOTICES):
                if missing_notice and i == 0:
                    continue
                data = (evidence.NOTICE_ROOT / name).read_bytes()
                if tampered_notice and i == 0:
                    data += b"modified"
                archive.writestr("server/licenses/identity-reviewed/" + name, data)
            archive.writestr("server/LICENSE.txt", (evidence.ROOT / "engines/keycloak/LICENSE.txt").read_bytes())
            if not missing_attribution:
                archive.writestr("server/NOTICE", (evidence.ROOT / "NOTICE").read_bytes())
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
            self.assertEqual(len(report["reviewed_license_notices"]), 7)
            self.assertEqual(len(report["root_attribution"]), 2)
            self.assertEqual(len(report["vendor_font_inventory"]), 1)

    def test_vendor_deny_and_missing(self):
        for options in ({"extra": "vendor/patternfly-v3/js/bootstrap.js"},
                        {"extra": "vendor/react/react.js"}, {"missing": True}, {"stale_dependency": True}):
            with self.subTest(options=options), tempfile.TemporaryDirectory() as work:
                p = Path(work)
                with self.assertRaises(ValueError):
                    evidence.inspect(self.fixture(p, **options), "a"*40, p/"unpacked")

    def test_license_notice_integrity(self):
        for options in ({"missing_notice": True}, {"tampered_notice": True}):
            with self.subTest(options=options), tempfile.TemporaryDirectory() as work:
                p = Path(work)
                with self.assertRaisesRegex(ValueError, "Missing or modified reviewed license notice"):
                    evidence.inspect(self.fixture(p, **options), "a"*40, p/"unpacked")

    def tar_fixture(self, path, zip_path, defect=None):
        with zipfile.ZipFile(zip_path) as source, tarfile.open(path, "w:gz") as archive:
            for name in source.namelist():
                if defect == "missing" and name == "server/NOTICE":
                    continue
                data = source.read(name)
                if defect == "changed" and name == "server/NOTICE":
                    data += b"changed"
                info = tarfile.TarInfo(name)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
            if defect in ("duplicate", "link", "extra", "traversal"):
                name = {"duplicate": "server/NOTICE", "link": "server/link",
                        "extra": "server/extra", "traversal": "../outside"}[defect]
                info = tarfile.TarInfo(name)
                if defect == "link":
                    info.type = tarfile.SYMTYPE
                    info.linkname = "NOTICE"
                archive.addfile(info)

    def test_archive_parity(self):
        for defect in (None, "missing", "changed", "duplicate", "link", "extra", "traversal"):
            with self.subTest(defect=defect), tempfile.TemporaryDirectory() as work:
                p = Path(work)
                archive = self.fixture(p)
                tar = p / "fixture.tar.gz"
                self.tar_fixture(tar, archive, defect)
                if defect:
                    with self.assertRaises(ValueError):
                        evidence.inspect(archive, "a"*40, p/"unpacked", tar)
                else:
                    report = evidence.inspect(archive, "a"*40, p/"unpacked", tar)
                    with zipfile.ZipFile(archive) as source:
                        self.assertEqual(report["tar_distribution"]["matching_files"], len(source.namelist()))
                    self.assertEqual(report["tar_distribution"]["sha256"], evidence.file_digest(tar))

    def test_missing_root_attribution(self):
        with tempfile.TemporaryDirectory() as work:
            p = Path(work)
            with self.assertRaisesRegex(ValueError, "Missing or modified distribution attribution"):
                evidence.inspect(self.fixture(p, missing_attribution=True), "a"*40, p/"unpacked")

    def test_traversal(self):
        with tempfile.TemporaryDirectory() as work:
            p = Path(work)
            with self.assertRaises(ValueError):
                evidence.inspect(self.fixture(p, traversal=True), "a"*40, p/"unpacked")
            self.assertFalse((p/"outside").exists())

if __name__ == "__main__":
    unittest.main()
