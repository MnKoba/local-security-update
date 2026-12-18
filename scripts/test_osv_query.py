#!/usr/bin/env python3
import io
import json
import os
import stat
import sys
import tempfile
import time
import unittest
import zipfile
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


def pkg(nm: Path, name: str, version: str) -> Path:
    d = nm / name
    d.mkdir(parents=True)
    (d / "package.json").write_text(json.dumps({"name": name, "version": version}))
    return d


PYPI = [
    {"id": "GHSA-1", "aliases": ["CVE-1"], "database_specific": {"severity": "HIGH"},
     "affected": [{"package": {"ecosystem": "PyPI", "name": "Pillow"},
                   "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "13.0.0"}]}]}]},
    {"id": "GHSA-2", "database_specific": {"severity": "MODERATE"},
     "affected": [{"package": {"ecosystem": "PyPI", "name": "pillow"}, "versions": ["12.3.0"],
                   "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "12.0"}, {"fixed": "12.4.1"}]}]}]},
    {"id": "GHSA-old", "affected": [{"package": {"ecosystem": "PyPI", "name": "pillow"},
                                     "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "9.0"}]}]}]},
    {"id": "GHSA-withdrawn", "withdrawn": "2026-01-01T00:00:00Z",
     "affected": [{"package": {"ecosystem": "PyPI", "name": "pillow"}, "versions": ["12.3.0"]}]},
    {"id": "MAL-py", "affected": [{"package": {"ecosystem": "PyPI", "name": "private_pkg"},
                                   "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]},
    {"id": "GHSA-w", "affected": [{"package": {"ecosystem": "PyPI", "name": "weird"}, "versions": ["1.0"]}]},
    {"id": "GHSA-npm-in-pypi-file", "affected": [{"package": {"ecosystem": "npm", "name": "pillow"}, "versions": ["12.3.0"]}]},
]
NPM = [
    {"id": "MAL-2026-1", "affected": [{"package": {"ecosystem": "npm", "name": "evil-pkg"},
                                       "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]},
    {"id": "GHSA-n1", "affected": [{"package": {"ecosystem": "npm", "name": "@scope/lib"},
                                    "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.3"}]}]}]},
    {"id": "GHSA-n2", "affected": [{"package": {"ecosystem": "npm", "name": "left-pad"},
                                    "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"last_affected": "1.0.0"}]}]}]},
]


def make_zip(path: Path, records: list) -> Path:
    with zipfile.ZipFile(path, "w") as z:
        for r in records:
            z.writestr(r["id"] + ".json", json.dumps(r))
    return path


class VersionTest(unittest.TestCase):
    def test_pep440_order(self):
        k = osv_query.pep440_key
        order = ["1.0.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1", "1.0.1", "1!0.1"]
        keys = [k(v) for v in order]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(k("1.0"), k("1.0.0"))
        self.assertEqual(k("2.0+local"), k("2.0"))
        self.assertIsNone(k("not a version"))
        self.assertEqual(k("2.6.0-cu124"), k("2.6.0"))

    def test_semver_order(self):
        k = osv_query.semver_key
        order = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.10.0"]
        keys = [k(v) for v in order]
        self.assertEqual(keys, sorted(keys))
        self.assertIsNone(k("1.0"))

    def test_range_events(self):
        k = osv_query.semver_key
        ev = [{"introduced": "1.0.0"}, {"fixed": "1.2.3"}, {"introduced": "2.0.0"}, {"last_affected": "2.1.0"}]
        got = {v: osv_query.range_affects(ev, k(v), k) for v in ["0.9.0", "1.0.0", "1.2.3", "2.1.0", "2.1.1"]}
        self.assertEqual(got, {"0.9.0": False, "1.0.0": True, "1.2.3": False, "2.1.0": True, "2.1.1": False})
        self.assertIsNone(osv_query.range_affects([{"introduced": "x.y"}], k("1.0.0"), k))


class OsvOfflineTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def inventory(self) -> Path:
        inv = self.root / "inventory.json"
        if inv.exists():
            return inv
        items = [
            {"kind": "python_package", "name": "Pillow", "version": "12.3.0", "path": dist(self.root, "pillow"), "direct_url_present": False},
            {"kind": "python_package", "name": "private-pkg", "version": "1.0",
             "path": dist(self.root, "private", {"url": "file:///Users/x/src", "dir_info": {}}, "pip"), "direct_url_present": True},
            {"kind": "python_package", "name": "weird", "version": "abc", "path": dist(self.root, "weird"), "direct_url_present": False},
            {"kind": "application", "name": "X"},
        ]
        inv.write_text(json.dumps({"items": items}))
        return inv

    def npm_tree(self) -> Path:
        proj = self.root / "proj"
        nm = proj / "node_modules"
        pkg(nm, "evil-pkg", "4.2.0")
        pkg(nm, "@scope/lib", "1.2.0")
        inner = pkg(nm, "app", "1.0.0") / "node_modules"
        pkg(inner, "left-pad", "1.0.0")
        pkg(nm / ".pnpm" / "left-pad@0.9.0" / "node_modules", "left-pad", "0.9.0")
        outside = self.root / "outside"
        pkg(outside, "evil-outside", "1.0.0")
        os.symlink(outside / "evil-outside", nm / "linked")
        return proj

    def run_main(self, *args) -> tuple[int, dict]:
        out = self.root / "out" / "osv.json"
        out.parent.mkdir(exist_ok=True)
        rc = osv_query.main([*args, "--output", str(out)])
        return rc, (json.loads(out.read_text()) if out.exists() else {})

    def test_python_and_npm_offline_with_given_databases(self):
        pz = make_zip(self.root / "PyPI-all.zip", PYPI)
        nz = make_zip(self.root / "npm-all.zip", NPM)
        with patch.object(osv_query.urllib.request, "urlopen", side_effect=AssertionError("no network")):
            rc, data = self.run_main("--inventory", str(self.inventory()), "--npm-root", str(self.npm_tree()),
                                     "--db", f"PyPI={pz}", "--db", f"npm={nz}")
        self.assertEqual(rc, 3)                                   # a malicious package matched
        hits = {(h["ecosystem"], h["name"], h["version"]): h for h in data["hits"]}
        pil = hits[("PyPI", "Pillow", "12.3.0")]
        self.assertEqual(pil["ids"], ["GHSA-1", "GHSA-2"])         # withdrawn, old and npm records ignored
        self.assertEqual(pil["lowest_fix_above_installed"], "12.4.1")
        self.assertEqual(pil["severities"], ["HIGH", "MODERATE"])
        self.assertTrue(hits[("PyPI", "private-pkg", "1.0")]["malicious"])   # private packages are matched locally
        self.assertTrue(hits[("npm", "evil-pkg", "4.2.0")]["malicious"])
        self.assertIn(("npm", "@scope/lib", "1.2.0"), hits)
        self.assertIn(("npm", "left-pad", "1.0.0"), hits)          # nested node_modules
        self.assertIn(("npm", "left-pad", "0.9.0"), hits)          # .pnpm store
        self.assertNotIn("evil-outside", {h["name"] for h in data["hits"]})  # links are not followed
        self.assertEqual(data["npm_scan"]["links_skipped"], 1)
        self.assertEqual(data["needs_review"][0]["name"], "weird")
        self.assertTrue(data["nothing_sent"])
        mode = stat.S_IMODE((self.root / "out" / "osv.json").stat().st_mode)
        self.assertEqual(mode, 0o600)

    def test_download_keeps_file_for_the_run_and_refuses_reuse_of_old_ones(self):
        body = io.BytesIO()
        with zipfile.ZipFile(body, "w") as z:
            for r in PYPI:
                z.writestr(r["id"] + ".json", json.dumps(r))
        payload = body.getvalue()
        sent = []

        class Resp(io.BytesIO):
            headers = {"Content-Length": str(len(payload)), "Last-Modified": "Fri, 18 Dec 2026 14:18:49 GMT"}

            def geturl(self):
                return "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"

        def fake(req, timeout):
            sent.append((req.full_url, req.data))
            return Resp(payload)

        with patch.object(osv_query.urllib.request, "urlopen", side_effect=fake):
            rc, data = self.run_main("--inventory", str(self.inventory()))
        self.assertEqual(rc, 3)
        self.assertEqual(sent, [("https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip", None)])  # a plain GET
        db = self.root / "out" / "osv-db" / "PyPI-all.zip"
        self.assertTrue(db.is_file())
        self.assertEqual(stat.S_IMODE(db.stat().st_mode), 0o600)
        self.assertEqual(data["databases"]["PyPI"]["last_modified"], "Fri, 18 Dec 2026 14:18:49 GMT")
        # a second download into the same folder is refused: every run starts from a new copy
        (self.root / "out" / "osv.json").unlink()
        with patch.object(osv_query.urllib.request, "urlopen", side_effect=fake):
            rc, _ = self.run_main("--inventory", str(self.inventory()))
        self.assertEqual(rc, 2)
        # reuse within the run is allowed, an old copy is not
        rc, _ = self.run_main("--inventory", str(self.inventory()), "--db", f"PyPI={db}")
        self.assertEqual(rc, 3)
        (self.root / "out" / "osv.json").unlink()
        old = time.time() - 30 * 3600
        os.utime(db, (old, old))
        rc, _ = self.run_main("--inventory", str(self.inventory()), "--db", f"PyPI={db}")
        self.assertEqual(rc, 2)

    def test_errors(self):
        with patch.object(osv_query.urllib.request, "urlopen", side_effect=OSError("offline")):
            rc, _ = self.run_main("--inventory", str(self.inventory()))
        self.assertEqual(rc, 2)
        self.assertFalse((self.root / "out" / "osv-db" / ".PyPI-all.zip.part").exists())
        bad = self.root / "bad.zip"
        bad.write_text("not a zip")
        rc, _ = self.run_main("--inventory", str(self.inventory()), "--db", f"PyPI={bad}")
        self.assertEqual(rc, 2)

    def test_lockfile(self):
        lock = self.root / "package-lock.json"
        lock.write_text(json.dumps({"lockfileVersion": 3, "packages": {
            "": {"name": "proj"}, "node_modules/evil-pkg": {"version": "1.0.0"},
            "node_modules/a/node_modules/left-pad": {"version": "1.0.0"}, "../linked": {"link": True}}}))
        found = {}
        self.assertEqual(osv_query.lock_packages(lock, found), 2)
        self.assertIn(("left-pad", "1.0.0"), found)


if __name__ == "__main__":
    unittest.main()
