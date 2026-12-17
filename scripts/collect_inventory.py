"""Bounded, offline macOS inventory. Run with the shared Python and -I -S -B.

Reads metadata, never imports inspected packages or invokes package managers.
Writes only the explicitly requested output, refusing to overwrite it.
Exit 0: collected; 1: partial collection; 2: unsupported OS/invalid output.
Inventory is not a vulnerability assessment.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import plistlib
import subprocess
import sys
from datetime import datetime, timezone
from email.parser import Parser
from urllib.parse import urlsplit, urlunsplit
from xml.parsers.expat import ExpatError

try:
    import tomllib
except ImportError:  # Python < 3.11: TOML-based records become issues, not crashes.
    tomllib = None


MAX_METADATA_BYTES = 4 * 1024 * 1024
EXECUTABLE_NAMES = (
    "python", "python3", "node", "npm", "pnpm", "yarn", "uv", "pipx",
    "conda", "brew", "rustc", "cargo", "go", "java", "ruby", "gem",
    "docker", "mise", "asdf", "volta", "pyenv", "curl",
    "elan", "lean", "lake", "lean-lsp-mcp",
)
# MCP client configurations that may register lean-lsp-mcp. Only Lean-related
# entries are recorded; other servers, tokens and env values are never copied.
MCP_CONFIG_DEFAULTS = (
    ("claude_code", Path("~/.claude.json")),
    ("codex", Path("~/.codex/config.toml")),
    ("claude_desktop", Path("~/Library/Application Support/Claude/claude_desktop_config.json")),
)
MCP_PATH_ENV_KEYS = ("PYTHONPATH", "LEAN_PROJECT_PATH")
# Include Apple's curl even when PATH omits /usr/bin, and keg-only Homebrew curl.
CURL_DEFAULT_PATHS = (
    Path("/usr/bin/curl"),
    Path("/opt/homebrew/opt/curl/bin/curl"),
    Path("/usr/local/opt/curl/bin/curl"),
)


class Inventory:
    def __init__(self):
        self.data = {
            "schema_version": 1,
            "collected_at_utc": datetime.now(timezone.utc).isoformat(),
            "mode": "offline_metadata_only",
            "assessment": "not_performed",
            "collector": {"interpreter": sys.executable, "python_version": platform.python_version()},
            "os": {}, "items": [], "coverage": [], "issues": [],
            "not_covered": [
                "Online release/advisory checks and vulnerability assessment",
                "Applications outside selected roots; embedded libraries and extensions",
                "Python environments other than the collector's own venv unless given by --python-env",
                "Private/custom environment roots, conda packages and project dependencies",
                "Contents of .pth files (only whether they run code at startup; review flagged items)",
                "Full transitive Node.js dependencies; custom pnpm/Volta/asdf/mise stores",
                "VM/container contents, firmware, drivers and runtime process state",
                "Actual versions of executable candidates (not executed)",
                "Lean projects outside --lean-project / Lean MCP LEAN_PROJECT_PATH (no recursive search)",
                "Project-level .mcp.json/.codex/config.toml, Cursor/VS Code MCP settings, VS Code lean4 extension",
                "Versions uvx would fetch next time (only cached lean-lsp-mcp metadata is read)",
                "MCP entries launching lean-lsp-mcp via an absolute binary path inside sh -c strings",
                "Lean MCP detection when a config file exceeds 4 MiB (reported as an issue)",
                "elan release version (binary not executed; use elan --version during discovery)",
            ],
        }

    def issue(self, path, operation, exc):
        self.data["issues"].append({"path": str(path), "operation": operation,
                                    "error": f"{type(exc).__name__}: {exc}"})

    def children(self, path):
        try:
            return sorted(path.iterdir(), key=lambda p: p.name)
        except OSError as exc:
            self.issue(path, "list_directory", exc)
            return []

    def read(self, path):
        # Bound reads even if the metadata file changes between stat and open.
        with path.open("rb") as source:
            value = source.read(MAX_METADATA_BYTES + 1)
        if len(value) > MAX_METADATA_BYTES:
            raise ValueError("metadata exceeds 4 MiB; not read")
        return value

    def add(self, kind, name, version, path, manager, **extra):
        self.data["items"].append({
            "kind": kind, "name": str(name),
            "version": str(version) if version is not None else None,
            "path": str(path), "manager": manager, **extra,
        })

    def scan(self, kind, path, callback, required=False, origin=None):
        path = Path(path).expanduser().absolute()
        before = len(self.data["items"])
        errors_before = len(self.data["issues"])
        state = "collected"
        try:
            path.stat()
            if not path.is_dir():
                raise NotADirectoryError(str(path))
            callback(path)
        except FileNotFoundError as exc:
            state = "not_present"
            if required:
                self.issue(path, "explicit_root_missing", exc)
        except (OSError, ValueError) as exc:
            self.issue(path, "scan_root", exc)
        if len(self.data["issues"]) > errors_before:
            state = "partial_or_failed"
        self.data["coverage"].append({
            "kind": kind, "root": str(path), "status": state,
            "item_count": len(self.data["items"]) - before,
            **({"discovered_from": origin} if origin else {}),
        })

    def applications(self, root, depth=0):
        candidates = [root] if root.suffix == ".app" else self.children(root)
        for app in candidates:
            if app.suffix == ".app":
                info = app / "Contents/Info.plist"
                try:
                    meta = plistlib.loads(self.read(info))
                    if not isinstance(meta, dict):
                        raise ValueError("Info.plist is not a dictionary")
                    bundle_id = meta.get("CFBundleIdentifier")
                    self.add("application", meta.get("CFBundleName") or app.stem,
                             meta.get("CFBundleShortVersionString"), app, "unconfirmed",
                             bundle_id=str(bundle_id) if bundle_id is not None else None,
                             build=str(meta["CFBundleVersion"]) if "CFBundleVersion" in meta else None,
                             real_path=str(app.resolve()), evidence=str(info),
                             app_store_receipt=(app / "Contents/_MASReceipt/receipt").is_file())
                except (OSError, ValueError, ExpatError, plistlib.InvalidFileException) as exc:
                    self.issue(info, "read_app_metadata", exc)
            elif app.is_dir() and not app.is_symlink() and not app.name.startswith("."):
                if depth < 2:
                    self.applications(app, depth + 1)
                else:
                    self.data["not_covered"].append(f"Application search depth limit: {app}")

    def brew(self, root):
        for directory, kind in (("Cellar", "brew_formula"), ("Caskroom", "brew_cask_record")):
            base = root / directory
            if not base.exists():
                continue
            for package in self.children(base):
                if not package.is_dir() or package.name.startswith("."):
                    continue
                for version in self.children(package):
                    if not version.is_dir() or version.name.startswith("."):
                        continue
                    if kind == "brew_cask_record":
                        self.add(kind, package.name, version.name, version, str(root),
                                 evidence="Caskroom directory; verify application version",
                                 actual_installation_confirmed=False)
                        continue
                    receipt = version / "INSTALL_RECEIPT.json"
                    try:
                        meta = json.loads(self.read(receipt))
                        source = meta.get("source") or {}
                        if not isinstance(source, dict):
                            raise ValueError("unexpected Homebrew source metadata")
                        self.add(kind, package.name, version.name, version, str(root),
                                 evidence=str(receipt), tap=source.get("tap"),
                                 linked_opt=(root / "opt" / package.name).resolve() == version.resolve())
                    except (OSError, ValueError, AttributeError) as exc:
                        self.issue(receipt, "read_brew_receipt", exc)

    def site_packages(self, root):
        for entry in self.children(root):
            if entry.name.endswith(".dist-info"):
                metadata = entry / "METADATA"
            elif entry.name.endswith(".egg-info"):
                metadata = entry / "PKG-INFO" if entry.is_dir() else entry
            elif entry.name.endswith(".pth"):
                self.path_hook(entry, root)
                continue
            elif entry.name.endswith(".egg-link"):
                self.data["not_covered"].append(f"Python path hook not followed: {entry}")
                continue
            else:
                continue
            try:
                headers = Parser().parsestr(self.read(metadata).decode("utf-8"), headersonly=True)
                name, version = headers.get("Name"), headers.get("Version")
                if not name or not version:
                    raise ValueError("missing Name or Version")
                # Do not copy direct_url.json, which can contain private URLs/tokens.
                self.add("python_package", name, version, entry, str(root),
                         evidence=str(metadata),
                         direct_url_present=(entry / "direct_url.json").is_file())
            except (OSError, ValueError) as exc:
                self.issue(metadata, "read_python_metadata", exc)

    def path_hook(self, entry, root):
        """Record a .pth file. Lines starting with "import" run at every interpreter start.

        Only counts and a hash are kept: the content may hold private paths and is never executed.
        """
        try:
            data = self.read(entry)
            lines = [line for line in data.decode("utf-8", "replace").splitlines()
                     if line.strip() and not line.startswith("#")]
            code = [line for line in lines if line.startswith(("import ", "import\t"))]
            self.add("python_path_hook", entry.name, None, entry, str(root),
                     executes_code=bool(code), code_lines=len(code), path_lines=len(lines) - len(code),
                     sha256=hashlib.sha256(data).hexdigest(),
                     version_basis="file metadata only; content not copied or executed")
        except (OSError, ValueError) as exc:
            self.issue(entry, "read_python_path_hook", exc)

    def python_env(self, root):
        config = root / "pyvenv.cfg"
        version = None
        if config.is_file():
            try:
                for line in self.read(config).decode("utf-8").splitlines():
                    key, sep, value = line.partition("=")
                    if sep and key.strip() == "version":
                        version = value.strip()
            except (OSError, ValueError) as exc:
                self.issue(config, "read_python_env", exc)
        self.add("python_environment", root.name, version, root, "unconfirmed",
                 version_basis="pyvenv.cfg creation metadata; runtime may have changed",
                 interpreter_target=str((root / "bin/python").resolve()))
        count = 0
        lib = root / "lib"
        if lib.exists():
            for candidate in self.children(lib):
                if candidate.name.startswith("python") and candidate.is_dir():
                    site = candidate / "site-packages"
                    if site.is_dir():
                        self.scan("python_site_packages", site, self.site_packages)
                        count += 1
        if not count:
            self.data["not_covered"].append(f"No standard lib/python*/site-packages found: {root}")

    def python_env_store(self, root):
        for candidate in self.children(root):
            if candidate.is_dir() and not candidate.name.startswith("."):
                self.scan("python_environment", candidate, self.python_env)

    def node_modules(self, root):
        packages = []
        for entry in self.children(root):
            if entry.name.startswith("@") and entry.is_dir():
                packages.extend(self.children(entry))
            elif not entry.name.startswith("."):
                packages.append(entry)
        for package in packages:
            metadata = package / "package.json"
            try:
                meta = json.loads(self.read(metadata))
                if not meta.get("name") or not meta.get("version"):
                    raise ValueError("package.json missing name or version")
                self.add("node_global_package", meta["name"], meta["version"], package, str(root),
                         real_path=str(package.resolve()), evidence=str(metadata))
            except (OSError, ValueError, AttributeError) as exc:
                self.issue(metadata, "read_node_metadata", exc)

    def nvm_store(self, root):
        for candidate in self.children(root):
            if candidate.is_dir() and not candidate.name.startswith("."):
                self.add("node_runtime_record", "node", candidate.name, candidate, "nvm",
                         version_basis="directory name; executable not run")
                self.scan("node_global_packages", candidate / "lib/node_modules", self.node_modules)

    def toml(self, path):
        if tomllib is None:
            raise ValueError("tomllib unavailable in this Python")
        return tomllib.loads(self.read(path).decode("utf-8"))

    def elan_home(self, root):
        """Record elan settings and installed Lean toolchains without running elan."""
        settings = root / "settings.toml"
        if settings.is_file():
            try:
                meta = self.toml(settings)
                overrides = meta.get("overrides") or {}
                self.add("lean_elan_settings", "elan", meta.get("version"), settings, "elan",
                         version_basis="settings.toml format version, not the elan release",
                         default_toolchain=meta.get("default_toolchain"),
                         overrides={str(k): str(v) for k, v in overrides.items()}
                         if isinstance(overrides, dict) else None)
            except (OSError, ValueError, UnicodeDecodeError) as exc:
                self.issue(settings, "read_elan_settings", exc)
        toolchains = root / "toolchains"
        if not toolchains.is_dir():
            return
        for candidate in self.children(toolchains):
            if not candidate.is_dir() or candidate.name.startswith("."):
                continue
            # elan stores "origin/repo:channel" as "origin--repo---channel".
            name = candidate.name.replace("---", ":").replace("--", "/")
            self.add("lean_toolchain", name, name.rpartition(":")[2] or None, candidate, "elan",
                     version_basis="toolchain directory name; lean not executed",
                     linked=candidate.is_symlink(), real_path=str(candidate.resolve()))

    @staticmethod
    def public_url(value):
        """Drop userinfo, query and fragment so tokens in git URLs are not copied."""
        if not isinstance(value, str):
            return None
        try:
            parts = urlsplit(value)
        except ValueError:
            return None
        netloc = parts.hostname or ""
        if parts.port:
            netloc += f":{parts.port}"
        return urlunsplit((parts.scheme, netloc, parts.path, "", ""))

    def lean_project(self, root):
        """Read lean-toolchain, lakefile and lake-manifest.json; never run lake."""
        toolchain = None
        path = root / "lean-toolchain"
        if path.is_file():
            try:
                toolchain = self.read(path).decode("utf-8").strip()
            except (OSError, ValueError, UnicodeDecodeError) as exc:
                self.issue(path, "read_lean_toolchain", exc)
        requires = []
        lakefile_toml, lakefile_lean = root / "lakefile.toml", root / "lakefile.lean"
        if lakefile_toml.is_file():
            try:
                for entry in self.toml(lakefile_toml).get("require") or []:
                    if isinstance(entry, dict):
                        requires.append({key: str(entry[key]) for key in ("name", "scope", "rev", "version")
                                         if key in entry})
                        if "git" in entry:
                            requires[-1]["git"] = self.public_url(entry["git"])
            except (OSError, ValueError, UnicodeDecodeError) as exc:
                self.issue(lakefile_toml, "read_lakefile", exc)
        packages = []
        manifest = root / "lake-manifest.json"
        if manifest.is_file():
            try:
                meta = json.loads(self.read(manifest))
                for package in meta.get("packages") or []:
                    packages.append({"name": package.get("name"), "rev": package.get("rev"),
                                     "input_rev": package.get("inputRev"), "scope": package.get("scope"),
                                     "type": package.get("type"),
                                     "url": self.public_url(package.get("url")),
                                     "inherited": package.get("inherited")})
            except (OSError, ValueError, AttributeError) as exc:
                self.issue(manifest, "read_lake_manifest", exc)
        if toolchain is None and not requires and not packages and not lakefile_lean.is_file():
            self.issue(root, "lean_project", ValueError("no lean-toolchain, lakefile or lake-manifest.json"))
            return
        mathlib = next((p for p in packages if str(p.get("name")).lower() == "mathlib"), None)
        self.add("lean_project", root.name, toolchain, root, "lake",
                 version_basis="lean-toolchain file; lake not executed",
                 requires=requires, manifest_present=manifest.is_file(),
                 lakefile_lean_present=lakefile_lean.is_file(),
                 lakefile_basis="lakefile.toml parsed" if lakefile_toml.is_file()
                 else "lakefile.lean present, not parsed (use lake-manifest.json)"
                 if lakefile_lean.is_file() else "no lakefile",
                 mathlib_rev=mathlib.get("rev") if mathlib else None,
                 mathlib_input_rev=mathlib.get("input_rev") if mathlib else None,
                 build_dir_present=(root / ".lake").is_dir())
        for package in packages:
            self.add("lake_package", package["name"], package.get("input_rev") or package.get("rev"),
                     root / ".lake/packages" / str(package["name"]), f"lake:{root}",
                     version_basis="lake-manifest.json inputRev (rev is the pinned commit)",
                     **{k: v for k, v in package.items() if k != "name"})

    def mcp_config(self, source, path):
        """Record Lean-related MCP server entries; returns paths worth scanning."""
        found = {"site_packages": [], "lean_projects": []}
        try:
            raw = self.read(path)
        except (OSError, ValueError) as exc:
            self.issue(path, "read_mcp_config", exc)  # size/permission; no content involved
            return found
        try:
            if path.suffix == ".toml":
                if tomllib is None:
                    raise ValueError("tomllib unavailable in this Python")
                meta = tomllib.loads(raw.decode("utf-8"))
                tables = [("", meta.get("mcp_servers") or {})]
            else:
                meta = json.loads(raw)
                # Claude/Codex use "mcpServers"; VS Code's mcp.json uses "servers".
                tables = [("", meta.get("mcpServers") or {}), ("", meta.get("servers") or {})]
                for project, settings in (meta.get("projects") or {}).items():
                    if isinstance(settings, dict):
                        tables.append((project, settings.get("mcpServers") or {}))
        except (OSError, ValueError, UnicodeDecodeError, AttributeError) as exc:
            # Parser messages may quote config content (tokens); keep only the type.
            self.issue(path, "read_mcp_config", ValueError(f"{type(exc).__name__}; content not recorded"))
            return found
        for project, servers in tables:
            if not isinstance(servers, dict):
                continue
            for name, entry in servers.items():
                if not isinstance(entry, dict):
                    continue
                command = entry.get("command")
                args = [a for a in entry.get("args") or [] if isinstance(a, str)]
                matched = lean_mcp_tokens(name, command, args)
                if not matched:
                    continue
                env = entry.get("env") if isinstance(entry.get("env"), dict) else {}
                env_paths = {key: str(env[key]) for key in MCP_PATH_ENV_KEYS
                             if key in env and isinstance(env[key], str)}
                # Record only the identifying tokens; other args may carry secrets.
                self.add("mcp_server_entry", name, None, path, source,
                         project=project or None,
                         command_name=Path(str(command)).name if command else None,
                         command_is_absolute=bool(command) and Path(str(command)).is_absolute(),
                         matched_tokens=matched, arg_count=len(args),
                         env_keys=sorted(str(key) for key in env), env_paths=env_paths,
                         version_basis="configuration only; server not started")
                origin = f"{source}:{path}:{name}"
                for item in env_paths.get("PYTHONPATH", "").split(os.pathsep):
                    if item:
                        found["site_packages"].append((Path(item).expanduser(), origin))
                if env_paths.get("LEAN_PROJECT_PATH"):
                    found["lean_projects"].append((Path(env_paths["LEAN_PROJECT_PATH"]).expanduser(), origin))
        return found

    def uvx_cache(self, root):
        """Find lean-lsp-mcp environments cached by `uvx` (uv's archive store)."""
        for archive in self.children(root):
            lib = archive / "lib"
            if not lib.is_dir():
                continue
            for python_dir in self.children(lib):
                site = python_dir / "site-packages"
                if not python_dir.name.startswith("python") or not site.is_dir():
                    continue
                for entry in self.children(site):
                    if entry.name.lower().startswith("lean_lsp_mcp-") and entry.name.endswith(".dist-info"):
                        try:
                            headers = Parser().parsestr(self.read(entry / "METADATA").decode("utf-8"),
                                                        headersonly=True)
                            self.add("python_package", headers.get("Name") or "lean-lsp-mcp",
                                     headers.get("Version"),
                                     entry, "uv cache (uvx)", evidence=str(entry / "METADATA"),
                                     environment=str(archive))
                        except (OSError, ValueError, UnicodeDecodeError) as exc:
                            self.issue(entry, "read_python_metadata", exc)

    def executables(self, curl_paths=(), include_defaults=True):
        candidates = {}
        if include_defaults:
            roots = [Path(p) for p in os.environ.get("PATH", "").split(os.pathsep) if p]
            roots += [Path("/opt/homebrew/bin"), Path("/usr/local/bin"), Path.home() / ".local/bin",
                      elan_root() / "bin"]
            for root in roots:
                for name in EXECUTABLE_NAMES:
                    candidates[(root / name).absolute()] = (name, False)
            for path in CURL_DEFAULT_PATHS:
                candidates[path] = ("curl", False)
        for path in curl_paths:
            candidates[Path(path).expanduser().absolute()] = ("curl", True)
        errors_before = len(self.data["issues"])
        for path, (name, required) in candidates.items():
            try:
                path.stat()
                if not path.is_file() or not os.access(path, os.X_OK):
                    if required:
                        raise ValueError("explicit curl path is not an executable file")
                    continue
                # Preserve separate paths and link targets; do not run discovered binaries.
                real_path = path.resolve()
                manager = "macOS" if name == "curl" and real_path == Path("/usr/bin/curl") else "unconfirmed"
                self.add("executable_candidate", name, None, path, manager,
                         real_path=str(real_path), version_basis="not executed")
            except FileNotFoundError as exc:
                if required:
                    self.issue(path, "explicit_curl_missing", exc)
            except (OSError, ValueError, RuntimeError) as exc:
                self.issue(path, "inspect_executable", exc)
        state = "partial_or_failed" if len(self.data["issues"]) > errors_before else "paths_only"
        self.data["coverage"].append({"kind": "executables", "status": state,
                                     "root": "PATH, standard binaries and curl locations" if include_defaults
                                     else "Explicit curl paths only"})

    def operating_system(self):
        env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"}
        for key, command in (
            ("product_version", ["/usr/bin/sw_vers", "-productVersion"]),
            ("build", ["/usr/bin/sw_vers", "-buildVersion"]),
            ("running_kernel", ["/usr/bin/uname", "-r"]),
            ("process_architecture", ["/usr/bin/uname", "-m"]),
        ):
            try:
                result = subprocess.run(command, capture_output=True, text=True, timeout=10,
                                        check=True, env=env)
                self.data["os"][key] = {"value": result.stdout.strip(), "command": command}
            except (OSError, subprocess.SubprocessError) as exc:
                self.issue(command[0], key, exc)


LEAN_MCP_NAMES = {"lean-lsp-mcp", "lean_lsp_mcp"}
VERSION_SPEC = re.compile(r"[0-9A-Za-z.*+!-]{1,64}")


def lean_mcp_tokens(name, command, args):
    """Exact-token match for lean-lsp-mcp in server name, command basename or args."""
    matched = []
    candidates = [str(name)] + ([Path(str(command)).name] if command else []) + list(args)
    for value in candidates:
        token = value.strip()
        for separator in ("@", "=="):
            base, sep, spec = token.partition(separator)
            if sep and base.lower() in LEAN_MCP_NAMES:
                # Only version-like pins are kept; git URLs etc. may embed credentials.
                spec = spec if VERSION_SPEC.fullmatch(spec) else "<redacted>"
                matched.append(f"{base.lower()}{separator}{spec}")
                break
        else:
            if token.lower() in LEAN_MCP_NAMES:
                matched.append(token.lower())
    return sorted(set(matched))


def interpreter_venv():
    """The venv running this collector, which the procedure requires to be the approved shared Python."""
    prefix = Path(sys.prefix)
    if sys.prefix != sys.base_prefix and (prefix / "pyvenv.cfg").is_file():
        return [prefix]
    return []


def elan_root():
    return Path(os.environ.get("ELAN_HOME") or Path.home() / ".elan").expanduser()


def uv_cache_root():
    return Path(os.environ.get("UV_CACHE_DIR") or Path.home() / ".cache/uv").expanduser()


def collect(args):
    inventory = Inventory()
    inventory.operating_system()
    home = Path.home()
    defaults = not args.no_defaults
    groups = [
        ("applications", args.app_root, [Path("/Applications"), home / "Applications",
                                         Path("/System/Applications")], inventory.applications),
        ("homebrew", args.brew_prefix, [Path("/opt/homebrew"), Path("/usr/local")], inventory.brew),
        ("python_environment", args.python_env, interpreter_venv(), inventory.python_env),
        ("python_site_packages", args.site_packages, [], inventory.site_packages),
        ("node_global_packages", args.node_modules,
         [Path("/opt/homebrew/lib/node_modules"), Path("/usr/local/lib/node_modules"),
          home / ".local/lib/node_modules", home / "Library/pnpm/global/5/node_modules"],
         inventory.node_modules),
    ]
    # Lean-related MCP registrations point at extra site-packages and Lean projects.
    discovered = {"site_packages": [], "lean_projects": []}
    mcp_configs = [(source, path.expanduser(), False) for source, path in MCP_CONFIG_DEFAULTS] \
        if defaults else []
    mcp_configs += [("explicit", Path(path).expanduser().absolute(), True) for path in args.mcp_config]
    seen_configs = set()
    for source, path, required in mcp_configs:
        if str(path) in seen_configs:
            continue
        seen_configs.add(str(path))
        before = len(inventory.data["items"])
        if path.is_file():
            for key, values in inventory.mcp_config(source, path).items():
                discovered[key].extend(values)
            status = "collected"
        else:
            status = "not_present"
            if required:
                inventory.issue(path, "explicit_mcp_config_missing", FileNotFoundError(str(path)))
                status = "partial_or_failed"
        inventory.data["coverage"].append({"kind": "mcp_config", "root": str(path), "status": status,
                                           "item_count": len(inventory.data["items"]) - before})
    groups.append(("lean_project", args.lean_project, [], inventory.lean_project))
    extras = {"python_site_packages": discovered["site_packages"],
              "lean_project": discovered["lean_projects"]}
    for kind, explicit, standard, callback in groups:
        # Merge repeated aliases without conflating genuinely different environments.
        roots = {}
        for path in (standard if defaults else []):
            roots[str(path.resolve())] = (path, False, None)
        # Paths found in MCP configs are hints: missing ones are not collection errors.
        for path, origin in extras.get(kind, []):
            path = path.absolute()
            roots.setdefault(str(path.resolve()), (path, False, origin))
        for path in explicit:
            path = Path(path).expanduser().absolute()
            roots[str(path.resolve())] = (path, True, None)
        for path, required, origin in roots.values():
            inventory.scan(kind, path, callback, required=required, origin=origin)
    if defaults:
        for root in (home / ".local/share/uv/tools", home / ".local/share/pipx/venvs",
                     home / ".local/pipx/venvs"):
            inventory.scan("python_tool_store", root, inventory.python_env_store)
        inventory.scan("nvm_store", home / ".nvm/versions/node", inventory.nvm_store)
        inventory.scan("uvx_cache", uv_cache_root() / "archive-v0", inventory.uvx_cache)
    else:
        inventory.data["not_covered"].append("Default roots and PATH inspection disabled by --no-defaults")
    elan_roots = {str(elan_root().absolute()): (elan_root(), False)} if defaults else {}
    for path in args.elan_home:
        path = Path(path).expanduser().absolute()
        elan_roots[str(path)] = (path, True)
    for path, required in elan_roots.values():
        inventory.scan("elan_home", path, inventory.elan_home, required=required)
    if defaults or args.curl_path:
        inventory.executables(args.curl_path, include_defaults=defaults)
    inventory.data["collection_status"] = "partial" if inventory.data["issues"] else "completed"
    return inventory.data


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="New JSON file; parent must exist")
    parser.add_argument("--no-defaults", action="store_true", help="Only explicit roots, plus OS metadata")
    for option in ("app-root", "brew-prefix", "python-env", "site-packages", "node-modules"):
        parser.add_argument("--" + option, action="append", default=[], type=Path)
    parser.add_argument("--lean-project", action="append", default=[], type=Path,
                        help="Lean/Lake project root; reads lean-toolchain, lakefile, lake-manifest.json")
    parser.add_argument("--elan-home", action="append", default=[], type=Path,
                        help="Additional elan home (default: $ELAN_HOME or ~/.elan)")
    parser.add_argument("--mcp-config", action="append", default=[], type=Path,
                        help="Additional MCP client config (.json/.toml); only Lean entries are recorded")
    parser.add_argument("--curl-path", action="append", default=[], type=Path,
                        help="Additional curl executable path; inspected but never executed")
    args = parser.parse_args(argv)
    if sys.platform != "darwin":
        parser.error("This collector supports macOS only")
    if args.output.exists() or args.output.is_symlink() or not args.output.parent.is_dir():
        parser.error("Output must be a new file in an existing directory")
    data = collect(args)
    try:
        # Exclusive creation also prevents overwriting a symlink created during collection.
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            json.dump(data, output, ensure_ascii=False, indent=2)
            output.write("\n")
    except OSError as exc:
        print(f"Could not write inventory: {exc}", file=sys.stderr)
        return 2
    print(f"Collected {len(data['items'])} records; {len(data['issues'])} issues; "
          f"assessment not performed. Output: {args.output}")
    return 1 if data["issues"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
