#!/usr/bin/env python3
"""Check the skill's internal Markdown links and heading anchors (for maintaining the skill).

Usage: <python> -I -S -B scripts/check_links.py [SKILL_ROOT]
Exit 0 when every link to a .md file (and its #anchor) resolves, 1 otherwise.
Anchors follow the GitHub rule: lower case, punctuation removed, spaces to '-'.
"""
import os
import re
import sys
from pathlib import Path


def slug(heading: str) -> str:
    h = heading.strip().lower()
    h = re.sub(r"[^\w\- ]", "", h)
    return h.replace(" ", "-")


def main(argv):
    root = Path(argv[1] if len(argv) > 1 else Path(__file__).resolve().parent.parent)
    files = sorted(p for p in root.rglob("*.md") if ".git" not in p.parts)
    anchors, links = {}, []
    for f in files:
        rel = f.relative_to(root).as_posix()
        anchors[rel] = set()
        fence = False
        for i, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            if line.startswith("```"):
                fence = not fence
                continue
            if fence:
                continue
            m = re.match(r"^#+\s+(.*)", line)
            if m:
                anchors[rel].add(slug(m.group(1)))
            for lm in re.finditer(r"\]\(([^)\s]+?\.md)(#[^)\s]*)?\)", line):
                links.append((rel, i, lm.group(1), (lm.group(2) or "")[1:]))
            for lm in re.finditer(r"\]\((#[^)\s]+)\)", line):
                links.append((rel, i, f.name, lm.group(1)[1:]))
    bad = []
    for src, line, target, anchor in links:
        if re.match(r"^[a-z]+://", target):
            continue
        tp = os.path.normpath(os.path.join(os.path.dirname(src), target)) if target != Path(src).name else src
        if tp not in anchors:
            bad.append(f"{src}:{line}: {target} がない")
        elif anchor and anchor not in anchors[tp]:
            bad.append(f"{src}:{line}: {target}#{anchor} の見出しがない")
    print(f"links={len(links)} files={len(files)} bad={len(bad)}")
    for b in bad:
        print("  " + b)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
