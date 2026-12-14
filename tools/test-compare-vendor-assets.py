#!/usr/bin/env python3
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("compare", Path(__file__).with_name("compare-vendor-assets.py"))
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)


class VendorComparison(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = "a"*40
        self.report = {"schema":4, "source_commit":self.source, "distribution":{"sha256":"b"*64}, "jars":[{"theme_asset_candidates":[]}]}
        self.assets = self.report["jars"][0]["theme_asset_candidates"]
        self.files = []
        for group, (path, name, version, subdir) in compare.PACKAGES.items():
            package = self.root / "themes-vendor/node_modules" / path
            base = package / subdir
            base.mkdir(parents=True)
            (package / "package.json").write_text(json.dumps({"name":name,"version":version}))
            f = base / "example.svg"
            f.write_bytes(b"synthetic")
            self.files.append(f)
            self.assets.append({"path":compare.PREFIX+group+"/example.svg","sha256":hashlib.sha256(b"synthetic").hexdigest(),"bytes":9})

    def result(self):
        return compare.compare(self.report,self.root,self.source)

    def test_exact_all_groups(self):
        self.assertEqual(sum(c["exact"] for c in self.result()["groups"].values()),3)

    def test_changed_and_missing(self):
        self.files[0].write_bytes(b"changed")
        self.files[1].unlink()
        self.assertEqual({a["status"] for a in self.result()["nonmatching"]},{"different","missing"})

    def test_wrong_revision(self):
        self.report["source_commit"]="c"*40
        with self.assertRaises(ValueError): self.result()

    def test_duplicate_candidate(self):
        self.assets.append(dict(self.assets[0]))
        with self.assertRaises(ValueError): self.result()

    def test_traversal(self):
        self.assets[0]["path"]=compare.PREFIX+"patternfly-v3/../package.json"
        with self.assertRaises(ValueError): self.result()

    def test_symlink_escape(self):
        self.files[0].unlink()
        self.files[0].symlink_to(self.files[1])
        with self.assertRaises(ValueError): self.result()

    def test_missing_group(self):
        self.assets.pop()
        with self.assertRaises(ValueError): self.result()


if __name__ == "__main__":
    unittest.main()
