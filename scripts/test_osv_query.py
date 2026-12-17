#!/usr/bin/env python3
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import osv_query  # noqa: E402


def dist(root: Path, name: str, direct_url: dict | None = None, installer: str | None = None) -> str:
    d = root / f"{name}.dist-info"
    d.mkdir()
    if direct_url is not None:
        (d / "direct_url.json").write_text(json.dumps(direct_url))
    if installer:
        (d / "INSTALLER").write_text(installer + "\n")
    return str(d)


class OsvQueryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def inventory(self):
        items = [
            {"kind": "python_package", "name": "Pillow", "version": "12.3.0", "path": dist(self.root, "pillow"), "direct_url_present": False},
            {"kind": "python_package", "name": "aiohttp", "version": "3.14.5",
             "path": dist(self.root, "aiohttp", {"url": "file:///build/work", "dir_info": {}}, "conda"), "direct_url_present": True},
            {"kind": "python_package", "name": "privatepkg", "version": "1.0",
             "path": dist(self.root, "privatepkg", {"url": "file:///Users/x/src", "dir_info": {}}, "pip"), "direct_url_present": True},
            {"kind": "python_package", "name": "fromgit", "version": "0.1",
             "path": dist(self.root, "fromgit", {"url": "https://github.com/x/y", "vcs_info": {"vcs": "git"}}), "direct_url_present": True},
            {"kind": "python_package", "name": "local", "version": "1.0+local", "path": dist(self.root, "local"), "direct_url_present": False},
            {"kind": "application", "name": "X"},
        ]
        return {"items": items}

    def test_only_index_and_conda_packages_are_sent(self):
        send, not_sent = osv_query.select(self.inventory())
        self.assertEqual(sorted(send), [("aiohttp", "3.14.5"), ("pillow", "12.3.0")])
        reasons = {n["name"]: n["reason"] for n in not_sent}
        self.assertEqual(reasons, {"privatepkg": "other:file", "fromgit": "other:vcs", "local": "local version"})

    def test_query_reports_lowest_fix_and_severity(self):
        def fake(url, payload=None, timeout=60):
            if url == osv_query.OSV_BATCH:
                names = [q["package"]["name"] for q in payload["queries"]]
                self.assertNotIn("privatepkg", names)
                return {"results": [{"vulns": [{"id": "GHSA-1"}, {"id": "GHSA-2"}]} if n == "pillow" else {} for n in names]}
            vid = url.rsplit("/", 1)[1]
            fixed = {"GHSA-1": "13.0.0", "GHSA-2": "12.4.1"}[vid]
            return {"database_specific": {"severity": "HIGH" if vid == "GHSA-1" else "MODERATE"},
                    "affected": [{"package": {"name": "Pillow"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": fixed}]}]},
                                 {"package": {"name": "other"}, "ranges": [{"events": [{"fixed": "99"}]}]}]}
        send, _ = osv_query.select(self.inventory())
        with patch.object(osv_query, "http_json", side_effect=fake):
            hits = osv_query.query(send)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["lowest_fix_above_installed"], "12.4.1")
        self.assertEqual(hits[0]["severities"], ["HIGH", "MODERATE"])

    def test_main_writes_output_and_handles_errors(self):
        inv = self.root / "inventory.json"
        inv.write_text(json.dumps(self.inventory()))
        out = self.root / "out.json"
        with patch.object(osv_query, "http_json", return_value={"results": [{}, {}]}):
            self.assertEqual(osv_query.main(["--inventory", str(inv), "--output", str(out)]), 0)
        data = json.loads(out.read_text())
        self.assertEqual((data["queried"], len(data["not_sent"])), (2, 3))
        with patch.object(osv_query, "http_json", side_effect=OSError("offline")):
            self.assertEqual(osv_query.main(["--inventory", str(inv), "--output", str(out)]), 2)


if __name__ == "__main__":
    unittest.main()
