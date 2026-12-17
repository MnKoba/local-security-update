"""Offline fixtures for scope, partial failures, privacy and output preservation."""

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import plistlib
import subprocess
import tempfile
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("collector", Path(__file__).with_name("collect_inventory.py"))
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.inventory = collector.Inventory()

    def write(self, relative, content):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def test_python_metadata_does_not_execute_hooks_or_copy_private_urls(self):
        site = self.root / "site-packages"
        self.write("site-packages/demo-1.dist-info/METADATA", "Name: demo\nVersion: 1.0+local\n")
        self.write("site-packages/demo-1.dist-info/direct_url.json", '{"url":"https://SECRET@example.test/private"}')
        self.write("site-packages/danger.pth", f"import pathlib; pathlib.Path({str(self.root / 'executed')!r}).touch()")
        self.write("site-packages/demo.py", "raise RuntimeError('must not import')")
        self.inventory.scan("python", site, self.inventory.site_packages)
        self.assertFalse((self.root / "executed").exists())
        result = self.inventory.data
        package = next(item for item in result["items"] if item["kind"] == "python_package")
        self.assertEqual(package["version"], "1.0+local")
        self.assertTrue(package["direct_url_present"])
        self.assertNotIn("SECRET", json.dumps(result))
        self.assertEqual(result["assessment"], "not_performed")
        hook = next(item for item in result["items"] if item["kind"] == "python_path_hook")
        self.assertTrue(hook["executes_code"])
        self.assertNotIn("pathlib", json.dumps(result))

    def test_plain_pth_paths_do_not_count_as_code(self):
        self.write("site-packages/extra.pth", "# comment\n/some/private/path\n\n")
        self.inventory.scan("python", self.root / "site-packages", self.inventory.site_packages)
        hook = self.inventory.data["items"][0]
        self.assertEqual((hook["executes_code"], hook["path_lines"]), (False, 1))
        self.assertNotIn("/some/private/path", json.dumps(self.inventory.data))

    def test_default_python_env_is_collectors_own_venv(self):
        venv = self.root / "venv"
        self.write("venv/pyvenv.cfg", "version = 3.14.1\n")
        with patch.object(collector.sys, "prefix", str(venv)), patch.object(collector.sys, "base_prefix", "/base"):
            self.assertEqual(collector.interpreter_venv(), [venv])
        with patch.object(collector.sys, "prefix", "/base"), patch.object(collector.sys, "base_prefix", "/base"):
            self.assertEqual(collector.interpreter_venv(), [])

    def test_multiple_environments_remain_distinct_and_bad_metadata_is_partial(self):
        for env, version in (("a", "1.0"), ("b", "2.0")):
            self.write(f"{env}/demo.dist-info/METADATA", f"Name: demo\nVersion: {version}\n")
            self.inventory.scan("python", self.root / env, self.inventory.site_packages)
        self.write("bad/broken.dist-info/METADATA", "Name: broken\n")
        self.inventory.scan("python", self.root / "bad", self.inventory.site_packages)
        self.assertEqual([item["version"] for item in self.inventory.data["items"]], ["1.0", "2.0"])
        self.assertNotEqual(*[item["manager"] for item in self.inventory.data["items"]])
        self.assertEqual(self.inventory.data["coverage"][-1]["status"], "partial_or_failed")

    def test_missing_explicit_root_is_not_a_clean_scan(self):
        self.inventory.scan("python", self.root / "missing", self.inventory.site_packages, required=True)
        self.assertEqual(self.inventory.data["coverage"][0]["status"], "partial_or_failed")
        self.assertEqual(len(self.inventory.data["issues"]), 1)

    def test_brew_old_and_linked_kegs_and_cask_record(self):
        for version in ("1.0", "2.0"):
            self.write(f"Cellar/demo/{version}/INSTALL_RECEIPT.json", '{"source":{"tap":"homebrew/core"}}')
        (self.root / "opt").mkdir()
        (self.root / "opt/demo").symlink_to(self.root / "Cellar/demo/2.0")
        (self.root / "Caskroom/example/3.0").mkdir(parents=True)
        self.inventory.scan("brew", self.root, self.inventory.brew)
        items = self.inventory.data["items"]
        formulae = [item for item in items if item["kind"] == "brew_formula"]
        self.assertEqual([item["linked_opt"] for item in formulae], [False, True])
        cask = next(item for item in items if item["kind"] == "brew_cask_record")
        self.assertFalse(cask["actual_installation_confirmed"])

    def test_app_metadata_and_corrupt_plist_and_symlink_loop(self):
        app = self.root / "Example.app/Contents"
        app.mkdir(parents=True)
        (app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "test.example",
             "CFBundleShortVersionString": "1.0", "CFBundleVersion": "100"}))
        self.write("Broken.app/Contents/Info.plist", "<?xml version='1.0'?><plist><broken>")
        (self.root / "loop").symlink_to(self.root, target_is_directory=True)
        self.inventory.scan("apps", self.root, self.inventory.applications)
        self.assertEqual(len(self.inventory.data["items"]), 1)
        self.assertEqual(self.inventory.data["items"][0]["build"], "100")
        self.assertEqual(self.inventory.data["coverage"][0]["status"], "partial_or_failed")

    def test_scoped_node_package_and_lifecycle_script_not_executed(self):
        self.write("node_modules/@example/tool/package.json", json.dumps({
            "name": "@example/tool", "version": "2.3.4",
            "scripts": {"postinstall": "touch SHOULD_NOT_EXIST"}}))
        self.inventory.scan("node", self.root / "node_modules", self.inventory.node_modules)
        self.assertEqual(self.inventory.data["items"][0]["name"], "@example/tool")
        self.assertEqual(len(self.inventory.data["issues"]), 0)
        self.assertFalse((self.root / "SHOULD_NOT_EXIST").exists())

    def test_curl_paths_include_system_keg_only_and_manual_without_execution(self):
        system = self.write("system/curl", "#!/bin/sh\nexit 99\n")
        brew = self.write("Cellar/curl/1.0/bin/curl", "#!/bin/sh\nexit 99\n")
        manual = self.write("manual/bin/curl", "#!/bin/sh\nexit 99\n")
        for executable in (system, brew, manual):
            executable.chmod(0o755)
        keg_link = self.root / "opt/curl/bin/curl"
        keg_link.parent.mkdir(parents=True)
        keg_link.symlink_to(brew)
        # Neither system nor keg-only curl is in PATH; duplicate PATH entries stay one row.
        with patch.dict(collector.os.environ, {"PATH": f"{manual.parent}:{manual.parent}"}), \
             patch.object(collector, "CURL_DEFAULT_PATHS", (system, keg_link)), \
             patch.object(collector.subprocess, "run") as run:
            self.inventory.executables()
            run.assert_not_called()
        expected = {str(path) for path in (system, keg_link, manual)}
        items = [item for item in self.inventory.data["items"] if item["path"] in expected]
        self.assertEqual(len(items), 3)
        self.assertTrue(all(item["name"] == "curl" and item["version"] is None for item in items))
        self.assertEqual(next(item for item in items if item["path"] == str(keg_link))["real_path"], str(brew.resolve()))

    def test_explicit_curl_cli_limits_collection_and_deduplicates_paths(self):
        executable = self.write("custom/curl-special", "#!/bin/sh\nexit 99\n")
        executable.chmod(0o755)
        output = self.root / "inventory.json"
        with patch.object(collector.sys, "platform", "darwin"), \
             patch.object(collector.Inventory, "operating_system"), \
             patch.object(collector.subprocess, "run") as run, contextlib.redirect_stdout(io.StringIO()):
            code = collector.main(["--output", str(output), "--no-defaults",
                                   "--curl-path", str(executable), "--curl-path", str(executable)])
            run.assert_not_called()
        data = json.loads(output.read_text())
        self.assertEqual(code, 0)
        self.assertEqual(len(data["items"]), 1)
        self.assertEqual(data["items"][0]["path"], str(executable))
        self.assertEqual(data["items"][0]["name"], "curl")
        self.assertEqual(data["assessment"], "not_performed")

    def test_missing_explicit_curl_is_reported_as_partial(self):
        output = self.root / "inventory.json"
        with patch.object(collector.sys, "platform", "darwin"), \
             patch.object(collector.Inventory, "operating_system"), contextlib.redirect_stdout(io.StringIO()):
            code = collector.main(["--output", str(output), "--no-defaults",
                                   "--curl-path", str(self.root / "missing-curl")])
        data = json.loads(output.read_text())
        self.assertEqual(code, 1)
        self.assertEqual(data["collection_status"], "partial")
        self.assertEqual(data["issues"][0]["operation"], "explicit_curl_missing")
        self.assertEqual(data["coverage"][-1]["status"], "partial_or_failed")

    def test_os_command_failure_retained_as_issue(self):
        with patch.object(collector.subprocess, "run", side_effect=subprocess.TimeoutExpired("probe", 10)):
            self.inventory.operating_system()
        self.assertEqual(len(self.inventory.data["issues"]), 4)
        self.assertEqual(self.inventory.data["os"], {})

    def test_existing_output_preserved_without_collecting(self):
        output = self.write("inventory.json", "original")
        with patch.object(collector.sys, "platform", "darwin"), patch.object(collector, "collect") as collect:
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                collector.main(["--output", str(output), "--no-defaults"])
            self.assertEqual(error.exception.code, 2)
            collect.assert_not_called()
        self.assertEqual(output.read_text(), "original")

    def test_limited_cli_reports_partial_and_writes_private_json(self):
        output = self.root / "inventory.json"
        with patch.object(collector.sys, "platform", "darwin"), \
             patch.object(collector.Inventory, "operating_system"), contextlib.redirect_stdout(io.StringIO()):
            code = collector.main(["--output", str(output), "--no-defaults",
                                   "--site-packages", str(self.root / "missing")])
        data = json.loads(output.read_text())
        self.assertEqual(code, 1)
        self.assertEqual(data["collection_status"], "partial")
        self.assertEqual(data["assessment"], "not_performed")
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)
        self.assertFalse(any(item["kind"] == "executable_candidate" for item in data["items"]))

    def test_elan_toolchains_and_settings_without_running_elan(self):
        self.write("elan/settings.toml", 'default_toolchain = "leanprover/lean4:v4.1.0"\nversion = "12"\n'
                   '[overrides]\n"/work/old" = "leanprover/lean4:v4.0.0"\n')
        (self.root / "elan/toolchains/leanprover--lean4---v4.1.0").mkdir(parents=True)
        (self.root / "elan/toolchains/leanprover--lean4---v4.0.0").mkdir()
        with patch.object(collector.subprocess, "run") as run:
            self.inventory.scan("elan_home", self.root / "elan", self.inventory.elan_home)
            run.assert_not_called()
        items = self.inventory.data["items"]
        settings = next(item for item in items if item["kind"] == "lean_elan_settings")
        self.assertEqual(settings["default_toolchain"], "leanprover/lean4:v4.1.0")
        self.assertEqual(settings["overrides"], {"/work/old": "leanprover/lean4:v4.0.0"})
        toolchains = [item for item in items if item["kind"] == "lean_toolchain"]
        self.assertEqual([item["name"] for item in toolchains],
                         ["leanprover/lean4:v4.0.0", "leanprover/lean4:v4.1.0"])
        self.assertEqual(toolchains[1]["version"], "v4.1.0")

    def test_lean_project_reads_manifest_and_strips_url_credentials(self):
        self.write("proj/lean-toolchain", "leanprover/lean4:v4.1.0\n")
        self.write("proj/lakefile.toml", '[[require]]\nname = "mathlib"\nscope = "leanprover-community"\n'
                   'rev = "v4.1.0"\n')
        self.write("proj/lake-manifest.json", json.dumps({"packages": [
            {"name": "mathlib", "rev": "abc", "inputRev": "v4.1.0", "type": "git",
             "url": "https://user:SECRET@github.com/leanprover-community/mathlib4?token=SECRET"},
            {"name": "batteries", "rev": "def", "inputRev": "main", "type": "git",
             "url": "https://github.com/leanprover-community/batteries", "inherited": True}]}))
        self.write("proj/lakefile.lean.bak", "SECRET")
        with patch.object(collector.subprocess, "run") as run:
            self.inventory.scan("lean_project", self.root / "proj", self.inventory.lean_project)
            run.assert_not_called()
        items = self.inventory.data["items"]
        project = next(item for item in items if item["kind"] == "lean_project")
        self.assertEqual(project["version"], "leanprover/lean4:v4.1.0")
        self.assertEqual(project["mathlib_input_rev"], "v4.1.0")
        self.assertEqual(project["requires"][0]["rev"], "v4.1.0")
        packages = [item for item in items if item["kind"] == "lake_package"]
        self.assertEqual([item["name"] for item in packages], ["mathlib", "batteries"])
        self.assertEqual(packages[0]["url"], "https://github.com/leanprover-community/mathlib4")
        self.assertNotIn("SECRET", json.dumps(self.inventory.data))

    def test_lakefile_lean_is_recorded_but_not_parsed(self):
        self.write("proj/lakefile.lean", 'require mathlib from git "https://u:SECRET@example.test/m"\n')
        self.inventory.scan("lean_project", self.root / "proj", self.inventory.lean_project)
        project = self.inventory.data["items"][0]
        self.assertTrue(project["lakefile_lean_present"])
        self.assertNotIn("SECRET", json.dumps(self.inventory.data))

    def test_directory_without_lean_files_is_partial(self):
        (self.root / "empty").mkdir()
        self.inventory.scan("lean_project", self.root / "empty", self.inventory.lean_project, required=True)
        self.assertEqual(self.inventory.data["coverage"][0]["status"], "partial_or_failed")

    def test_mcp_config_records_only_lean_entries_without_secrets(self):
        config = self.write("claude.json", json.dumps({
            "mcpServers": {
                "cleaner": {"command": "node", "args": ["--api-key", "SECRET", "boolean-lean"],
                            "env": {"TOKEN": "SECRET"}},
                "lean": {"command": "/x/uvx", "args": ["lean-lsp-mcp@0.33.0", "--token", "SECRET"],
                         "env": {"LEAN_PROJECT_PATH": str(self.root / "proj"), "API_KEY": "SECRET"}}},
            "projects": {"/p": {"mcpServers": {"other": {"command": "python",
                                                         "args": ["-m", "lean_lsp_mcp"]}}}}}))
        found = self.inventory.mcp_config("claude_code", config)
        items = self.inventory.data["items"]
        self.assertEqual(sorted(item["name"] for item in items), ["lean", "other"])
        entry = next(item for item in items if item["name"] == "lean")
        self.assertEqual(entry["matched_tokens"], ["lean-lsp-mcp@0.33.0"])
        self.assertEqual(entry["arg_count"], 3)
        self.assertEqual(entry["env_keys"], ["API_KEY", "LEAN_PROJECT_PATH"])
        self.assertEqual(found["lean_projects"][0][0], self.root / "proj")
        self.assertEqual(next(item for item in items if item["name"] == "other")["project"], "/p")
        self.assertNotIn("SECRET", json.dumps(self.inventory.data))
        self.assertNotIn("cleaner", json.dumps(self.inventory.data))

    def test_mcp_token_redacts_non_version_specs_and_reads_vscode_servers(self):
        config = self.write("mcp.json", json.dumps({"servers": {
            "lean": {"command": "uvx", "args": ["lean-lsp-mcp@git+https://u:SECRETVALUE@github.com/x/y"]},
            "pinned": {"command": "pipx", "args": ["run", "lean-lsp-mcp==0.33.0"]}}}))
        self.inventory.mcp_config("explicit", config)
        tokens = {item["name"]: item["matched_tokens"] for item in self.inventory.data["items"]}
        self.assertEqual(tokens, {"lean": ["lean-lsp-mcp@<redacted>"], "pinned": ["lean-lsp-mcp==0.33.0"]})
        self.assertNotIn("SECRETVALUE", json.dumps(self.inventory.data))

    def test_oversized_mcp_config_reports_cause(self):
        config = self.write("big.json", "{}")
        with patch.object(collector, "MAX_METADATA_BYTES", 1):
            self.inventory.mcp_config("claude_code", config)
        self.assertIn("exceeds", self.inventory.data["issues"][0]["error"])

    def test_codex_toml_pythonpath_is_split_and_scanned_with_origin(self):
        site_a, site_b = self.root / "site-a", self.root / "site-b"
        self.write("site-a/lean_lsp_mcp-1.0.dist-info/METADATA", "Name: lean-lsp-mcp\nVersion: 1.0\n")
        config = self.write("config.toml", '[mcp_servers.lean-lsp]\ncommand = "/venv/bin/python"\n'
                            'args = ["-m", "lean_lsp_mcp"]\n'
                            f'env = {{ PYTHONPATH = "{site_a}{collector.os.pathsep}{site_b}", '
                            'API_TOKEN = "SECRETVALUE" }\n')
        output = self.root / "inventory.json"
        with patch.object(collector.sys, "platform", "darwin"), \
             patch.object(collector.Inventory, "operating_system"), contextlib.redirect_stdout(io.StringIO()):
            code = collector.main(["--output", str(output), "--no-defaults", "--mcp-config", str(config)])
        data = json.loads(output.read_text())
        self.assertEqual(code, 0)  # missing site-b is a hint, not a collection error
        package = next(item for item in data["items"] if item["kind"] == "python_package")
        self.assertEqual(package["version"], "1.0")
        coverage = [c for c in data["coverage"] if c["kind"] == "python_site_packages"]
        self.assertEqual({c["status"] for c in coverage}, {"collected", "not_present"})
        self.assertTrue(all("lean-lsp" in c["discovered_from"] for c in coverage))
        self.assertNotIn("SECRETVALUE", json.dumps(data))

    def test_broken_mcp_config_does_not_leak_content(self):
        config = self.write("bad.json", '{"mcpServers": {"x": "SECRET_TOKEN_VALUE"')
        self.inventory.mcp_config("claude_code", config)
        self.assertEqual(self.inventory.data["issues"][0]["operation"], "read_mcp_config")
        self.assertNotIn("SECRET", json.dumps(self.inventory.data))

    def test_no_defaults_skips_mcp_configs_and_elan(self):
        output = self.root / "inventory.json"
        with patch.object(collector.sys, "platform", "darwin"), \
             patch.object(collector.Inventory, "operating_system"), \
             patch.object(collector.Inventory, "mcp_config") as mcp, \
             patch.object(collector.Inventory, "elan_home") as elan, contextlib.redirect_stdout(io.StringIO()):
            collector.main(["--output", str(output), "--no-defaults"])
            mcp.assert_not_called()
            elan.assert_not_called()

    def test_uvx_cache_finds_only_lean_lsp_mcp(self):
        self.write("archive/abc/lib/python3.13/site-packages/lean_lsp_mcp-0.9.dist-info/METADATA",
                   "Name: lean-lsp-mcp\nVersion: 0.9\n")
        self.write("archive/abc/lib/python3.13/site-packages/other-1.dist-info/METADATA",
                   "Name: other\nVersion: 1\n")
        self.inventory.scan("uvx_cache", self.root / "archive", self.inventory.uvx_cache)
        self.assertEqual([(i["name"], i["version"]) for i in self.inventory.data["items"]],
                         [("lean-lsp-mcp", "0.9")])

    def test_other_os_rejected_before_collection(self):
        with patch.object(collector.sys, "platform", "linux"), patch.object(collector, "collect") as collect:
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                collector.main(["--output", str(self.root / "inventory.json")])
            self.assertEqual(error.exception.code, 2)
            collect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
