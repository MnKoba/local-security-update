#!/usr/bin/env python3
"""Query OSV for the public Python packages recorded in inventory.json.

Only the package name and version leave the machine, and only for packages
that came from a public index: no direct_url.json, or installed by conda
(INSTALLER is "conda"). Packages installed from a VCS URL, a local path or an
unknown source are not sent; they are listed under "not_sent" for manual review.

Usage:
  python -I -S -B osv_query.py --inventory 01-discovery/inventory.json \
      --output 01-discovery/osv-python.json

stdout is a short summary (counts and one line per affected package). The full
result, with every advisory ID, the lowest fixed version above the installed one
and the severities, is in the output file.
Exit codes: 0 done (with or without hits), 2 input or network error.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from pathlib import Path

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
UA = {"User-Agent": "local-security-update osv_query"}
BATCH = 500


def http_json(url: str, payload: dict | None = None, timeout: int = 60):
    data = json.dumps(payload).encode() if payload is not None else None
    headers = dict(UA)
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def vtuple(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4])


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


def select(inventory: dict) -> tuple[dict, list]:
    """(name, version) -> locations to send, and the packages not sent."""
    send: dict[tuple[str, str], list[str]] = {}
    not_sent = []
    for item in inventory.get("items", []):
        if item.get("kind") != "python_package":
            continue
        name, version, path = item.get("name"), item.get("version"), item.get("path", "")
        if not name or not version:
            continue
        if "+" in version:
            not_sent.append({"name": name, "version": version, "path": path, "reason": "local version"})
            continue
        src = source_of(Path(path)) if item.get("direct_url_present") else "index"
        if src.startswith("other"):
            not_sent.append({"name": name, "version": version, "path": path, "reason": src})
            continue
        send.setdefault((name.lower(), version), []).append(path)
    return send, not_sent


def query(send: dict) -> list[dict]:
    keys = list(send)
    results = []
    for s in range(0, len(keys), BATCH):
        q = {"queries": [{"package": {"ecosystem": "PyPI", "name": n}, "version": v} for n, v in keys[s:s + BATCH]]}
        results += http_json(OSV_BATCH, q)["results"]
    hits = []
    for (name, version), r in zip(keys, results):
        ids = [x["id"] for x in r.get("vulns", [])]
        if not ids:
            continue
        fixes, severities = set(), set()
        for vid in ids:
            v = http_json(OSV_VULN + vid, timeout=30)
            sev = (v.get("database_specific") or {}).get("severity")
            if sev:
                severities.add(sev)
            for a in v.get("affected", []):
                if a.get("package", {}).get("name", "").lower() != name:
                    continue
                for rng in a.get("ranges", []):
                    for e in rng.get("events", []):
                        if "fixed" in e and vtuple(e["fixed"]) > vtuple(version):
                            fixes.add(e["fixed"])
        hits.append({"name": name, "version": version, "ids": ids,
                     "lowest_fix_above_installed": min(fixes, key=vtuple) if fixes else None,
                     "severities": sorted(severities), "paths": send[(name, version)]})
    return hits


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--inventory", required=True)
    ap.add_argument("--output", required=True)
    a = ap.parse_args(argv)
    try:
        inventory = json.loads(Path(a.inventory).read_text(encoding="utf-8"))
        send, not_sent = select(inventory)
        hits = query(send)
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    out = {"queried": len(send), "hits": hits, "not_sent": not_sent}
    Path(a.output).write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"queried={len(send)} affected={len(hits)} not_sent={len(not_sent)} output={a.output}")
    for h in hits:
        where = sorted({str(Path(p).parent) for p in h["paths"]})
        print(f"  {h['name']} {h['version']}: {len(h['ids'])} advisories, fix>={h['lowest_fix_above_installed']}, "
              f"severity={','.join(h['severities']) or '-'}, in {'; '.join(where)}")
    for n in not_sent:
        print(f"  not sent: {n['name']} {n['version']} ({n['reason']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
