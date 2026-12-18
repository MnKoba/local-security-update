#!/usr/bin/env python3
"""Match installed Python and npm packages against the OSV database, offline.

Nothing about the machine leaves it. The script downloads OSV's complete
public export for each ecosystem it needs (the same file for everyone:
https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip) and
compares the installed names and versions with it locally. No package name,
version, path or host name is sent anywhere, so private packages are safe to
include. Malicious-package reports (IDs starting with MAL-) are in the same
export and are matched too.

Inputs (at least one):
  --inventory FILE       inventory.json from collect_inventory.py (Python packages)
  --npm-root DIR         a node_modules folder, or a folder that contains one
                         (repeatable; symbolic links are not followed)
  --npm-default-roots    add the usual global npm locations of this user
                         (nvm, Homebrew, npx cache, pnpm and Bun globals)
  --npm-lock FILE        a package-lock.json / npm-shrinkwrap.json (repeatable)

Database:
  --db-dir DIR           where the downloads are kept (default: <output dir>/osv-db).
                         They stay for the rest of the run (phase 2 re-checks
                         use them) and are deleted in phase 3. Every run
                         downloads a fresh copy.
  --db ECOSYSTEM=FILE    reuse a download of this run (e.g. PyPI=osv-db/PyPI-all.zip)
                         for a phase 2 re-check. Refused if older than --max-db-age-hours.

Usage:
  python -I -S -B osv_query.py --inventory 01-discovery/inventory.json \
      --npm-default-roots --output 01-discovery/osv-offline.json

stdout is a short summary. The output file (created new, mode 0600) has every
match with its advisory IDs, aliases, the lowest fixed version above the
installed one, severities, the paths, and the download's URL, Last-Modified,
size and sha256.
Exit codes: 0 done, no malicious package; 3 done, a malicious package (MAL-)
matched; 2 input, download or database error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

EXPORT = "https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip"
UA = {"User-Agent": "local-security-update osv-offline"}
ECOSYSTEMS = ("PyPI", "npm")
MAX_DOWNLOAD = 2 << 30        # bytes; the npm export is about 0.25 GB
MAX_ENTRY = 16 << 20          # bytes for one record; larger ones are reported, not parsed
MAX_NPM_PACKAGES = 500_000
MAX_DEPTH = 64


class DbError(Exception):
    pass


# ---------------------------------------------------------------- versions

_PEP440 = re.compile(
    r"^\s*v?(?:(?P<epoch>\d+)!)?(?P<release>\d+(?:\.\d+)*)"
    r"(?:[-_.]?(?P<pre_l>alpha|a|beta|b|preview|pre|c|rc)[-_.]?(?P<pre_n>\d+)?)?"
    r"(?:-(?P<post_n1>\d+)|[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>\d+)?)?"
    r"(?:[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>\d+)?)?"
    r"(?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?\s*$", re.I)
_PRE_ORDER = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}


def pep440_key(v: str):
    """Sort key following PEP 440 (local labels ignored); None if not a PEP 440 version."""
    m = _PEP440.match(v)
    if not m:
        # Build tags such as "2.6.0-cu124" are written in some records; read them as local labels.
        m = _PEP440.match(re.sub(r"-(?=[a-z])", "+", v, count=1, flags=re.I))
        if not m or not m["local"]:
            return None
    release = [int(x) for x in m["release"].split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    pre = (int(_PRE_ORDER[m["pre_l"].lower()]), int(m["pre_n"] or 0)) if m["pre_l"] else None
    post = m["post_n1"] or (m["post_n2"] or "0" if m["post_l"] else None)
    dev = (m["dev_n"] or "0") if m["dev_l"] else None
    if pre is None and post is None and dev is not None:
        pre_k = (0, 0, 0)            # 1.0.dev1 sorts before 1.0a1
    elif pre is None:
        pre_k = (2, 0, 0)
    else:
        pre_k = (1, *pre)
    post_k = (0, 0) if post is None else (1, int(post))
    dev_k = (1, 0) if dev is None else (0, int(dev))
    return (int(m["epoch"] or 0), tuple(release), pre_k, post_k, dev_k)


_SEMVER = re.compile(r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?\s*$")


def semver_key(v: str):
    """Sort key following SemVer 2.0 (build metadata ignored); None if not SemVer."""
    m = _SEMVER.match(v)
    if not m:
        return None
    if m[4]:
        ids = tuple((0, int(x), "") if x.isdigit() else (1, 0, x) for x in m[4].split("."))
        pre = (0, ids)
    else:
        pre = (1, ())
    return (int(m[1]), int(m[2]), int(m[3]), pre)


VERSION_KEY = {"PyPI": pep440_key, "npm": semver_key}
RANGE_TYPES = {"PyPI": {"ECOSYSTEM"}, "npm": {"SEMVER", "ECOSYSTEM"}}


def norm_name(eco: str, name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if eco == "PyPI" else name


def range_affects(events: list, key, vk) -> bool | None:
    """OSV range evaluation for one installed version key; None if an event is unreadable."""
    parsed = []
    limits = []
    for e in events:
        if not isinstance(e, dict) or not e:
            continue
        kind, ver = next(iter(e.items()))
        if not isinstance(ver, str):
            return None
        if kind == "limit":
            k = vk(ver)
            if k is None:
                return None
            limits.append(k)
            continue
        if kind not in ("introduced", "fixed", "last_affected"):
            continue
        k = None if ver == "0" else vk(ver)
        if k is None and ver != "0":
            return None
        parsed.append((k, kind))
    parsed.sort(key=lambda p: (p[0] is not None, p[0] if p[0] is not None else ()))
    affected = False
    for k, kind in parsed:
        if kind == "introduced" and (k is None or key >= k):
            affected = True
        elif kind == "fixed" and k is not None and key >= k:
            affected = False
        elif kind == "last_affected" and k is not None and key > k:
            affected = False
    if affected and limits and not any(key < lim for lim in limits):
        affected = False
    return affected


# ---------------------------------------------------------------- inputs

def source_of(dist_info: Path) -> str:
    """'index', 'conda' or 'other:<reason>' for one installed distribution."""
    du = dist_info / "direct_url.json"
    if not du.exists():
        return "index"
    try:
        installer = (dist_info / "INSTALLER").read_text(encoding="utf-8").strip()
    except OSError:
        installer = ""
    if installer == "conda":
        return "conda"
    try:
        info = json.loads(du.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return "other:direct_url.json unreadable"
    if "vcs_info" in info:
        return "other:vcs"
    if info.get("dir_info", {}).get("editable"):
        return "other:editable"
    return "other:" + str(info.get("url", "")).split(":", 1)[0]


def python_packages(inventory: dict) -> dict:
    """(normalized name, version) -> {"name", "paths", "sources"} for the Python packages."""
    out: dict = {}
    for item in inventory.get("items", []):
        if item.get("kind") != "python_package":
            continue
        name, version, path = item.get("name"), item.get("version"), item.get("path", "")
        if not name or not version:
            continue
        src = source_of(Path(path)) if item.get("direct_url_present") else "index"
        rec = out.setdefault((norm_name("PyPI", name), version), {"name": name, "paths": [], "sources": set()})
        rec["paths"].append(path)
        rec["sources"].add(src)
    return out


def _read_package_json(d: Path):
    pj = d / "package.json"
    try:
        if pj.is_symlink() or not pj.is_file() or pj.stat().st_size > 5 << 20:
            return None
        data = json.loads(pj.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    if isinstance(data, dict) and isinstance(data.get("name"), str) and isinstance(data.get("version"), str):
        return data["name"], data["version"]
    return None


def scan_node_modules(root: Path, found: dict, stats: dict) -> None:
    """Add every package under a node_modules tree to found; never follows links."""
    nm = root if root.name == "node_modules" else root / "node_modules"
    if nm.is_symlink() or not nm.is_dir():
        stats["missing"].append(str(root))
        return
    stats["roots"].append(str(nm))

    def add(pkg_dir: Path, depth: int) -> None:
        if stats["packages"] >= MAX_NPM_PACKAGES:
            stats["truncated"] = True
            return
        nv = _read_package_json(pkg_dir)
        if nv:
            stats["packages"] += 1
            rec = found.setdefault(nv, {"name": nv[0], "paths": [], "sources": {"node_modules"}})
            rec["paths"].append(str(pkg_dir))
        inner = pkg_dir / "node_modules"
        if not inner.is_symlink() and inner.is_dir():
            walk(inner, depth + 1)

    def walk(nm_dir: Path, depth: int) -> None:
        if depth > MAX_DEPTH:
            stats["too_deep"].append(str(nm_dir))
            return
        try:
            entries = sorted(os.scandir(nm_dir), key=lambda e: e.name)
        except OSError:
            stats["unreadable"].append(str(nm_dir))
            return
        for e in entries:
            if e.is_symlink():
                stats["links_skipped"] += 1
                continue
            if not e.is_dir(follow_symlinks=False):
                continue
            p = Path(e.path)
            if e.name == ".pnpm":
                try:
                    subs = sorted(os.scandir(p), key=lambda s: s.name)
                except OSError:
                    stats["unreadable"].append(str(p))
                    continue
                for s in subs:
                    inner = Path(s.path) / "node_modules"
                    if s.is_dir(follow_symlinks=False) and not inner.is_symlink() and inner.is_dir():
                        walk(inner, depth + 1)
            elif e.name.startswith("@"):
                try:
                    subs = sorted(os.scandir(p), key=lambda s: s.name)
                except OSError:
                    stats["unreadable"].append(str(p))
                    continue
                for s in subs:
                    if s.is_symlink():
                        stats["links_skipped"] += 1
                    elif s.is_dir(follow_symlinks=False):
                        add(Path(s.path), depth)
            elif not e.name.startswith("."):
                add(p, depth)

    walk(nm, 0)


def default_npm_roots(home: Path) -> list[Path]:
    pats = [
        (home / ".nvm/versions/node", "*/lib/node_modules"),
        (Path("/opt/homebrew/lib"), "node_modules"),
        (Path("/usr/local/lib"), "node_modules"),
        (home / ".npm/_npx", "*/node_modules"),
        (home / "Library/pnpm/global", "*/node_modules"),
        (home / ".local/share/pnpm/global", "*/node_modules"),
        (home / ".bun/install/global", "node_modules"),
        (home / ".volta/tools/image/packages", "*/lib/node_modules"),
    ]
    roots = []
    for base, pat in pats:
        if base.is_dir():
            roots += sorted(p for p in base.glob(pat) if p.is_dir() and not p.is_symlink())
    return roots


def lock_packages(lock: Path, found: dict) -> int:
    data = json.loads(lock.read_text(encoding="utf-8"))
    n = 0
    pkgs = data.get("packages")
    if isinstance(pkgs, dict):                       # lockfileVersion 2 and 3
        for key, info in pkgs.items():
            if not key or not isinstance(info, dict) or info.get("link"):
                continue
            name = info.get("name") or key.rsplit("node_modules/", 1)[-1]
            version = info.get("version")
            if isinstance(name, str) and isinstance(version, str):
                found.setdefault((name, version), {"name": name, "paths": [], "sources": set()})
                found[(name, version)]["paths"].append(f"{lock}:{key}")
                found[(name, version)]["sources"].add("lockfile")
                n += 1
        return n

    def walk(deps: dict, where: str) -> None:        # lockfileVersion 1
        nonlocal n
        for name, info in (deps or {}).items():
            if isinstance(info, dict) and isinstance(info.get("version"), str):
                found.setdefault((name, info["version"]), {"name": name, "paths": [], "sources": set()})
                found[(name, info["version"])]["paths"].append(f"{lock}:{where}{name}")
                found[(name, info["version"])]["sources"].add("lockfile")
                n += 1
                walk(info.get("dependencies"), f"{where}{name}>")
    walk(data.get("dependencies"), "")
    return n


# ---------------------------------------------------------------- database

def _exclusive(path: Path, mode: str = "wb"):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    return os.fdopen(fd, mode)


def download(eco: str, db_dir: Path) -> tuple[Path, dict]:
    url = EXPORT.format(eco=eco)
    db_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if db_dir.is_symlink():
        raise DbError(f"{db_dir} is a symbolic link")
    dest = db_dir / f"{eco}-all.zip"
    if dest.exists() or dest.is_symlink():
        raise DbError(f"{dest} already exists: every run downloads a new copy (delete the old one, or pass --db for a re-check in the same run)")
    part = db_dir / f".{eco}-all.zip.part"
    if part.exists() or part.is_symlink():
        raise DbError(f"{part} exists (an interrupted download?); delete it and run again")
    h = hashlib.sha256()
    size = 0
    req = urllib.request.Request(url, headers=UA)
    try:
        with urllib.request.urlopen(req, timeout=120) as r, _exclusive(part) as f:
            if not r.geturl().startswith("https://"):
                raise DbError(f"redirected away from https: {r.geturl()}")
            length = r.headers.get("Content-Length")
            last_modified = r.headers.get("Last-Modified")
            while chunk := r.read(1 << 20):
                size += len(chunk)
                if size > MAX_DOWNLOAD:
                    raise DbError(f"{url} is larger than {MAX_DOWNLOAD} bytes")
                h.update(chunk)
                f.write(chunk)
        if length is not None and int(length) != size:
            raise DbError(f"{url}: got {size} bytes, Content-Length was {length}")
        os.replace(part, dest)
    except BaseException:
        part.unlink(missing_ok=True)
        raise
    meta = {"url": url, "last_modified": last_modified, "size": size, "sha256": h.hexdigest(),
            "downloaded_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "path": str(dest)}
    return dest, meta


def reuse(path: Path, max_age_hours: float) -> dict:
    if path.is_symlink() or not path.is_file():
        raise DbError(f"{path} is not a regular file")
    age = (time.time() - path.stat().st_mtime) / 3600
    if age > max_age_hours:
        raise DbError(f"{path} is {age:.1f} h old (limit {max_age_hours} h): download a new copy")
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return {"url": None, "last_modified": None, "size": path.stat().st_size, "sha256": h.hexdigest(),
            "reused_file_age_hours": round(age, 1), "path": str(path)}


def match(eco: str, db: Path, installed: dict) -> tuple[list, list, int]:
    """Return (hits, needs_review, records read) for one ecosystem."""
    vk = VERSION_KEY[eco]
    by_name: dict[str, list] = {}
    for (name, version), rec in installed.items():
        by_name.setdefault(norm_name(eco, name), []).append((version, rec))
    hits: dict = {}
    review: dict = {}
    try:
        z = zipfile.ZipFile(db)
    except (OSError, zipfile.BadZipFile) as exc:
        raise DbError(f"{db}: {exc}") from exc
    count = 0
    with z:
        for info in z.infolist():
            if info.is_dir() or not info.filename.endswith(".json"):
                continue
            if info.file_size > MAX_ENTRY:
                review.setdefault(("(database)", info.filename), {"reason": f"record larger than {MAX_ENTRY} bytes, not read"})
                continue
            try:
                v = json.loads(z.read(info))
            except (ValueError, zipfile.BadZipFile, OSError) as exc:
                raise DbError(f"{db}:{info.filename}: {exc}") from exc
            count += 1
            if v.get("withdrawn"):
                continue
            for a in v.get("affected", []):
                pkg = a.get("package") or {}
                if pkg.get("ecosystem") != eco:
                    continue
                cands = by_name.get(norm_name(eco, str(pkg.get("name", ""))))
                if not cands:
                    continue
                listed = {vk(x) for x in a.get("versions") or []} - {None}
                for version, rec in cands:
                    key = vk(version.split("+", 1)[0] if eco == "PyPI" else version)
                    if key is None:
                        review.setdefault((rec["name"], version), {"reason": "version not comparable", "ids": set()})["ids"].add(v["id"])
                        continue
                    how = "versions" if key in listed else None
                    unreadable = False
                    fixes = []
                    for rng in a.get("ranges") or []:
                        if rng.get("type") not in RANGE_TYPES[eco]:
                            continue
                        res = range_affects(rng.get("events") or [], key, vk)
                        if res is None:
                            unreadable = True
                        elif res and how is None:
                            how = "range"
                        for e in rng.get("events") or []:
                            fk = vk(e["fixed"]) if "fixed" in e else None
                            if fk is not None and fk > key:
                                fixes.append((fk, e["fixed"]))
                    if how is None:
                        if unreadable:
                            review.setdefault((rec["name"], version), {"reason": "range not comparable", "ids": set()})["ids"].add(v["id"])
                        continue
                    h = hits.setdefault((rec["name"], version), {
                        "ecosystem": eco, "name": rec["name"], "version": version, "ids": set(), "aliases": set(),
                        "malicious": False, "matched_by": set(), "fixes": [], "severities": set(),
                        "paths": rec["paths"], "sources": sorted(rec["sources"])})
                    h["ids"].add(v["id"])
                    h["aliases"].update(v.get("aliases") or [])
                    h["matched_by"].add(how)
                    h["fixes"] += fixes
                    if v["id"].startswith("MAL-") or "malicious-packages-origins" in (v.get("database_specific") or {}):
                        h["malicious"] = True
                    sev = (v.get("database_specific") or {}).get("severity")
                    if sev:
                        h["severities"].add(str(sev))
    out = []
    for h in hits.values():
        fixes = h.pop("fixes")
        h["lowest_fix_above_installed"] = min(fixes)[1] if fixes else None
        for k in ("ids", "aliases", "matched_by", "severities"):
            h[k] = sorted(h[k])
        out.append(h)
    out.sort(key=lambda h: (not h["malicious"], h["ecosystem"], h["name"].lower(), h["version"]))
    rv = [{"name": n, "version": ver, "reason": r["reason"], "ids": sorted(r.get("ids", []))}
          for (n, ver), r in sorted(review.items())]
    return out, rv, count


# ---------------------------------------------------------------- main

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--inventory")
    ap.add_argument("--npm-root", action="append", default=[])
    ap.add_argument("--npm-default-roots", action="store_true")
    ap.add_argument("--npm-lock", action="append", default=[])
    ap.add_argument("--output", required=True)
    ap.add_argument("--db-dir")
    ap.add_argument("--db", action="append", default=[], metavar="ECOSYSTEM=FILE")
    ap.add_argument("--max-db-age-hours", type=float, default=24.0)
    a = ap.parse_args(argv)
    if not (a.inventory or a.npm_root or a.npm_default_roots or a.npm_lock):
        ap.error("give --inventory, --npm-root, --npm-default-roots or --npm-lock")
    output = Path(a.output)
    if output.exists() or output.is_symlink():
        print(f"error: {output} already exists (the output is always a new file)", file=sys.stderr)
        return 2
    reuse_db = {}
    for spec in a.db:
        eco, _, file = spec.partition("=")
        if eco not in ECOSYSTEMS or not file:
            ap.error(f"--db must be one of {ECOSYSTEMS} followed by =FILE: {spec}")
        reuse_db[eco] = Path(file)
    db_dir = Path(a.db_dir) if a.db_dir else output.parent / "osv-db"

    try:
        installed = {eco: {} for eco in ECOSYSTEMS}
        npm_stats = {"roots": [], "missing": [], "packages": 0, "links_skipped": 0,
                     "unreadable": [], "too_deep": [], "truncated": False, "lockfiles": {}}
        if a.inventory:
            installed["PyPI"] = python_packages(json.loads(Path(a.inventory).read_text(encoding="utf-8")))
        roots = [Path(r) for r in a.npm_root]
        if a.npm_default_roots:
            roots += default_npm_roots(Path.home())
        for r in roots:
            scan_node_modules(r, installed["npm"], npm_stats)
        for lock in a.npm_lock:
            npm_stats["lockfiles"][lock] = lock_packages(Path(lock), installed["npm"])

        result = {"mode": "offline", "nothing_sent": True, "databases": {}, "checked": {},
                  "hits": [], "needs_review": [], "npm_scan": npm_stats}
        for eco in ECOSYSTEMS:
            if not installed[eco]:
                continue
            if eco in reuse_db:
                db, meta = reuse_db[eco], reuse(reuse_db[eco], a.max_db_age_hours)
            else:
                db, meta = download(eco, db_dir)
            hits, review, n = match(eco, db, installed[eco])
            meta["records"] = n
            result["databases"][eco] = meta
            result["checked"][eco] = len(installed[eco])
            result["hits"] += hits
            result["needs_review"] += [dict(r, ecosystem=eco) for r in review]
    except (OSError, ValueError, KeyError, DbError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    with _exclusive(output, "w") as f:
        json.dump(result, f, ensure_ascii=False, indent=1)
    mal = [h for h in result["hits"] if h["malicious"]]
    print(f"offline (nothing sent) checked={result['checked']} affected={len(result['hits'])} "
          f"malicious={len(mal)} needs_review={len(result['needs_review'])} output={output}")
    for eco, m in result["databases"].items():
        print(f"  db {eco}: {m['path']} last_modified={m.get('last_modified')} records={m['records']} sha256={m['sha256'][:16]}")
    for h in result["hits"]:
        where = sorted({str(Path(p.split(':', 1)[0]).parent) for p in h["paths"]})[:3]
        tag = "MALICIOUS " if h["malicious"] else ""
        print(f"  {tag}{h['ecosystem']} {h['name']} {h['version']}: {len(h['ids'])} advisories, "
              f"fix>={h['lowest_fix_above_installed']}, severity={','.join(h['severities']) or '-'}, in {'; '.join(where)}")
    if npm_stats["truncated"]:
        print(f"  npm scan stopped at {MAX_NPM_PACKAGES} packages: the rest is not checked")
    return 3 if mal else 0


if __name__ == "__main__":
    sys.exit(main())
