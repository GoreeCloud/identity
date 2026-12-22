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

    def schema5(self):
        self.report["schema"] = 5
        self.report["vendor_resource_inventory"] = []
        for group, (path, name, version, subdir) in compare.PACKAGES.items():
            root = self.root / "themes-vendor/node_modules" / path / subdir
            files, directories = compare.RESOURCE_SELECTION[group]
            for rel in list(files) + [directory + "/example.svg" for directory in directories]:
                target = root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(b"synthetic")
                self.report["vendor_resource_inventory"].append({"path":compare.PREFIX+group+"/"+rel,"bytes":9,"sha256":hashlib.sha256(b"synthetic").hexdigest()})
        package = self.root / "themes-vendor/node_modules/rfc4648"
        (package / "lib").mkdir(parents=True)
        (package / "package.json").write_text(json.dumps({"name":"rfc4648","version":"1.5.4"}))
        (package / "lib/rfc4648.js").write_bytes(b"synthetic")
        self.report["vendor_resource_inventory"].append({"path":compare.PREFIX+"rfc4648/rfc4648.js","bytes":9,"sha256":hashlib.sha256(b"synthetic").hexdigest()})

    def test_schema5_all_groups(self):
        self.schema5()
        result = self.result()
        self.assertEqual(sum(c["exact"] for c in result["groups"].values()),10)
        self.assertEqual(result["nonmatching"], [])

    def test_schema5_omitted_resource(self):
        self.schema5()
        removed = self.report["vendor_resource_inventory"].pop(0)
        self.assertIn({"path":removed["path"], "status":"omitted"}, self.result()["nonmatching"])

    def test_schema5_unselected_file(self):
        self.schema5()
        self.report["vendor_resource_inventory"].append(dict(self.assets[0]))
        self.assertIn({"path":self.assets[0]["path"], "status":"unexpected"}, self.result()["nonmatching"])

    def test_schema5_unknown_group(self):
        self.schema5()
        self.report["vendor_resource_inventory"][0]["path"]=compare.PREFIX+"unknown/example.css"
        with self.assertRaises(ValueError): self.result()

    def test_schema5_missing_script_group(self):
        self.schema5()
        self.report["vendor_resource_inventory"].pop()
        with self.assertRaises(ValueError): self.result()

    def test_missing_group(self):
        self.assets.pop()
        with self.assertRaises(ValueError): self.result()


if __name__ == "__main__":
    unittest.main()
