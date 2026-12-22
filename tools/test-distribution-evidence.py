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
            vendor.writestr(prefix + "vendor/patternfly-v5/assets/images/example.svg", b"<svg/>")
            vendor.writestr("unrelated/other.png", b"not a theme asset")
        path = directory / "fixture.zip"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("server/lib/keycloak-themes-vendor-26.8.2.jar", jar.getvalue())
            for prefix, version in evidence.REVIEWED_JARS.items():
                dependency = io.BytesIO()
                with zipfile.ZipFile(dependency, "w") as jar:
                    jar.writestr("META-INF/LICENSE.txt", b"synthetic fixture")
                archive.writestr("server/lib/" + prefix + ("0.0.0" if stale_dependency else version) + ".jar", dependency.getvalue())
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
            self.assertEqual(report["schema"], 5)
            self.assertEqual(len(report["vendor_resource_inventory"]), 6)
            self.assertEqual(next(r for r in report["vendor_resource_inventory"] if r["path"].endswith("/rfc4648.js"))["sha256"], evidence.digest(b"fixture"))
            self.assertTrue(any(r["path"].endswith(".css") for r in report["vendor_resource_inventory"]))
            assets = [a for j in report["jars"] for a in j["theme_asset_candidates"]]
            self.assertEqual(len(assets), 2)
            self.assertEqual({Path(a["path"]).suffix for a in assets}, {".svg", ".woff2"})
            self.assertEqual(next(a for a in assets if a["path"].endswith(".svg"))["sha256"],
                             evidence.digest(b"<svg/>"))
            self.assertEqual(len(report["loose_files"]), 9)
            self.assertTrue(all(not f["path"].endswith(".jar") for f in report["loose_files"]))
            self.assertEqual(next(f for f in report["loose_files"] if f["path"] == "server/NOTICE")["sha256"],
                             evidence.file_digest(evidence.ROOT / "NOTICE"))
            for jar in report["jars"]:
                self.assertEqual(len(jar["content_sha256"]), 64)
                self.assertGreater(jar["content_files"], 0)
            self.assertEqual(sum(len(j["notice_candidates"]) for j in report["jars"]), 2)
            self.assertEqual(len(report["vendor_javascript"]), 1)
            self.assertEqual(len(report["reviewed_license_notices"]), 7)
            self.assertEqual(len(report["root_attribution"]), 2)
            self.assertEqual(len(report["vendor_font_inventory"]), 1)

    def test_jar_content_fingerprint(self):
        def make(entries, year, compression):
            out = io.BytesIO()
            with zipfile.ZipFile(out, "w", compression=compression) as jar:
                for name, data in entries:
                    entry = zipfile.ZipInfo(name, (year, 1, 1, 0, 0, 0))
                    jar.writestr(entry, data, compress_type=compression)
            return out.getvalue()
        entries = [("META-INF/LICENSE.txt", b"license fixture"), ("Example.class", b"class fixture")]
        a = make(entries, 2020, zipfile.ZIP_STORED)
        b = make(entries[::-1], 2021, zipfile.ZIP_DEFLATED)
        c = make([entries[0], ("Example.class", b"changed")], 2020, zipfile.ZIP_STORED)
        self.assertNotEqual(evidence.digest(a), evidence.digest(b))
        self.assertEqual(evidence.jar_content_evidence(a), evidence.jar_content_evidence(b))
        self.assertNotEqual(evidence.jar_content_evidence(a)["content_sha256"],
                            evidence.jar_content_evidence(c)["content_sha256"])
        self.assertEqual(evidence.jar_content_evidence(a)["notice_candidates"],
                         [{"path": "META-INF/LICENSE.txt", "sha256": evidence.digest(b"license fixture")}])
        renamed = make([entries[0], ("Other.class", entries[1][1])], 2020, zipfile.ZIP_STORED)
        self.assertNotEqual(evidence.jar_content_evidence(a)["content_sha256"],
                            evidence.jar_content_evidence(renamed)["content_sha256"])
        invalid = make([("../outside", b"x")], 2020, zipfile.ZIP_STORED)
        with self.assertRaises(ValueError):
            evidence.jar_content_evidence(invalid)
        with self.assertRaises(zipfile.BadZipFile):
            evidence.jar_content_evidence(b"not a JAR")

    def test_obsolete_artwork_exclusion(self):
        for path in sorted(evidence.EXCLUDED_THEME_ARTWORK):
            with self.subTest(path=path):
                out = io.BytesIO()
                with zipfile.ZipFile(out, "w") as jar:
                    jar.writestr(path, b"synthetic excluded artwork")
                with self.assertRaisesRegex(ValueError, "Excluded default artwork"):
                    evidence.jar_content_evidence(out.getvalue())
        # Do not exclude unrelated logos or the retained shared favicon.
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as jar:
            jar.writestr("theme/custom/login/resources/logo.svg", b"synthetic custom logo")
            jar.writestr("theme/custom/login/resources/background.svg", b"synthetic custom background")
            jar.writestr("theme/keycloak/common/resources/img/favicon.ico", b"synthetic favicon")
        self.assertEqual(len(evidence.jar_content_evidence(out.getvalue())["theme_asset_candidates"]), 3)
        for path in sorted(evidence.EXCLUDED_THEME_ARTWORK):
            with self.subTest(loose=path), tempfile.TemporaryDirectory() as work:
                p = Path(work)
                archive = self.fixture(p)
                with zipfile.ZipFile(archive, "a") as dist:
                    dist.writestr("server/" + path, b"synthetic loose artwork")
                with self.assertRaisesRegex(ValueError, "Excluded default artwork"):
                    evidence.inspect(archive, "a"*40, p/"unpacked")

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
                    self.assertEqual(len(report["loose_files"]) + len(report["jars"]),
                                     report["tar_distribution"]["matching_files"])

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
