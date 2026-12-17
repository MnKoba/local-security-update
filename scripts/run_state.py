#!/usr/bin/env python3
"""Progress ledger for one local-security-update run (state.json).

The ledger lists every check ID of references/checklist.md with its status,
evidence and reason. It is the machine-readable side of run.md: run.md keeps
the narrative, state.json keeps what was done and what was not.

Commands (all output is short on purpose, so the ledger can be consulted
after a context compaction without flooding the conversation):

  init    --run-dir DIR [--scope TEXT] [--limit TEXT] [--runtime TEXT]
          Create DIR/state.json from the checklist. Refuses to overwrite.
  set     --run-dir DIR ID [ID ...] --status STATUS [--evidence PATH ...] [--reason TEXT] [--note TEXT]
          Record the status of one or more checks.
  status  --run-dir DIR [--all]
          Counts per status, per phase, and the next checks to do.
  verify  --run-dir DIR [--phase N | --before-report]
          Gate before a phase ends (--phase N: that phase plus the PRE checks)
          or before the final report (--before-report: all but RPT): fails
          (exit 1) while any check is open, or when a status lacks its
          reason/evidence.
  show    --run-dir DIR ID [ID ...]
          The checklist row and the ledger entry of the given checks.

Only the standard library is used. Run it with the approved Python and -I -S -B.
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as _dt
try:
    import fcntl
except ImportError:  # Windows: no flock; units must not update the ledger in parallel
    fcntl = None
import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path

SKILL_ROOT = Path(__file__).resolve().parent.parent
CHECKLIST = SKILL_ROOT / "references" / "checklist.md"
STATE_NAME = "state.json"
SCHEMA = 1

OPEN = ("未着手", "進行中")
# status -> (needs reason, needs evidence)
TERMINAL = {
    "完了": (False, True),
    "対象なし": (True, False),
    "未確認": (True, False),
    "保留": (True, False),
    "失敗": (True, False),
    "限定指示により未実施": (True, False),
}
STATUSES = OPEN + tuple(TERMINAL)
ID_RE = re.compile(r"^[A-Z]{2,5}-\d{2}[a-z]?$")
HASHED_DIRS = ("references", "scripts", "agents", "assets")


class LedgerError(Exception):
    pass


def now() -> str:
    return _dt.datetime.now().astimezone().isoformat(timespec="seconds")


def skill_version(root: Path = SKILL_ROOT) -> str:
    """sha256 over the skill's own text files (not caches), stable across copies."""
    h = hashlib.sha256()
    paths = [root / "SKILL.md"]
    for d in HASHED_DIRS:
        base = root / d
        if base.is_dir():
            paths += [p for p in base.rglob("*") if p.is_file()]
    for p in sorted(paths, key=lambda x: x.relative_to(root).as_posix()):
        rel = p.relative_to(root).as_posix()
        if "__pycache__" in rel or p.name == ".DS_Store" or p.suffix == ".pyc":
            continue
        try:
            data = p.read_bytes()
        except OSError:
            data = b"<unreadable>"
        h.update(rel.encode() + b"\0" + data + b"\0")
    return h.hexdigest()[:16]


def parse_checklist(path: Path = CHECKLIST) -> list[dict]:
    """Rows of the tables in checklist.md whose first cell is a check ID.

    Expected header (column names are matched, order may vary):
    | ID | 工程 | 単位 | 区分 | 内容 | 手順 | 出力 |
    """
    rows: list[dict] = []
    header: list[str] | None = None
    seen: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s.startswith("|"):
            header = None
            continue
        cells = [c.strip() for c in s.strip("|").split("|")]
        if cells and cells[0] == "ID":
            header = cells
            continue
        if header is None or set("".join(cells)) <= set("-: "):
            continue
        cid = cells[0].strip("`")
        if not ID_RE.match(cid):
            continue
        if cid in seen:
            raise LedgerError(f"checklist has duplicate ID {cid}")
        seen.add(cid)
        row = {header[i]: cells[i] for i in range(min(len(header), len(cells)))}
        row["ID"] = cid
        rows.append(row)
    if not rows:
        raise LedgerError(f"no check IDs found in {path}")
    return rows


def state_path(run_dir: Path) -> Path:
    return run_dir / STATE_NAME


@contextlib.contextmanager
def locked(run_dir: Path):
    """Serialize read-modify-write of state.json (units may update it in parallel)."""
    if not run_dir.is_dir():
        raise LedgerError(f"run dir {run_dir} does not exist")
    if fcntl is None:
        yield
        return
    fd = os.open(run_dir / ".state.lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def load(run_dir: Path) -> dict:
    p = state_path(run_dir)
    if not p.is_file():
        raise LedgerError(f"{p} not found; run init first")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise LedgerError(f"{p} cannot be read: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("checks"), dict):
        raise LedgerError(f"{p} is not a ledger written by run_state.py")
    return data


def save(run_dir: Path, data: dict) -> None:
    p = state_path(run_dir)
    data["updated"] = now()
    fd, tmp = tempfile.mkstemp(prefix=".state.", dir=run_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=1)
            f.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, p)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def prereqs(row: dict) -> list[str]:
    """IDs in the 前提 column (checks to finish first)."""
    return re.findall(r"[A-Z]{2,5}-\d{2}[a-z]?", row.get("前提", ""))


def phase_of(row: dict) -> str:
    return (row.get("工程") or "").strip() or "?"


def cmd_init(a) -> int:
    run_dir = Path(a.run_dir)
    if not run_dir.is_dir():
        raise LedgerError(f"run dir {run_dir} does not exist")
    rows = parse_checklist(Path(a.checklist) if a.checklist else CHECKLIST)
    with locked(run_dir):
        if state_path(run_dir).exists():
            raise LedgerError(f"{state_path(run_dir)} already exists; resume with status instead")
        return _init(a, run_dir, rows)


def _init(a, run_dir: Path, rows: list[dict]) -> int:
    data = {
        "schema": SCHEMA,
        "created": now(),
        "skill": {"path": str(SKILL_ROOT), "version": skill_version(),
                  "installed_copy": (SKILL_ROOT / ".installed.json").is_file()},
        "run": {"scope": a.scope or "", "limit": a.limit or "", "runtime": a.runtime or ""},
        "checks": {
            r["ID"]: {"phase": phase_of(r), "unit": r.get("単位", ""), "kind": r.get("区分", ""),
                      "after": prereqs(r), "status": "未着手", "evidence": [], "reason": "", "note": "", "at": ""}
            for r in rows
        },
    }
    save(run_dir, data)
    print(f"state.json created: {len(rows)} checks; skill version {data['skill']['version']}")
    if not data["skill"]["installed_copy"]:
        print(f"注意: {SKILL_ROOT} に .installed.json がない。正本（同期フォルダ）や未導入の写しから"
              "直接実行せず、scripts/install_local.sh でこのPCのローカルに導入して使う"
              "（SKILL.md「導入した写しで動かす」）。", file=sys.stderr)
    return 0


def cmd_set(a) -> int:
    run_dir = Path(a.run_dir)
    with locked(run_dir):
        return _set(a, run_dir)


def _set(a, run_dir: Path) -> int:
    data = load(run_dir)
    if a.status not in STATUSES:
        raise LedgerError(f"unknown status {a.status!r}; use one of: {' / '.join(STATUSES)}")
    need_reason, need_evidence = TERMINAL.get(a.status, (False, False))
    if need_reason and not (a.reason or "").strip():
        kept = [cid for cid in a.ids if cid in data["checks"]
                and data["checks"][cid]["status"] == a.status and data["checks"][cid]["reason"]]
        if len(kept) != len(a.ids):
            raise LedgerError(f"status {a.status} needs --reason")
    evidence = a.evidence or []
    if need_evidence and not evidence:
        raise LedgerError(f"status {a.status} needs --evidence (a file in the run folder)")
    for e in evidence:
        if os.path.isabs(e) or ".." in Path(e).parts:
            raise LedgerError(f"evidence must be a path relative to the run folder: {e}")
        target = run_dir / e.split("#", 1)[0]
        if not target.exists():
            raise LedgerError(f"evidence {e} does not exist in {run_dir}")
        if not target.is_file() or target.name in (STATE_NAME, ".state.lock"):
            raise LedgerError(f"evidence must be an output file of the check, not {e}")
    for cid in a.ids:
        if cid not in data["checks"]:
            raise LedgerError(f"unknown check ID {cid}")
    for cid in a.ids:
        c = data["checks"][cid]
        if c["status"] != a.status:
            # reason and note belong to the status they explained
            if a.reason is None:
                c["reason"] = ""
            if a.note is None:
                c["note"] = ""
        if a.status == "未着手":
            c["evidence"] = []  # reopened: old evidence no longer proves anything
        c["status"] = a.status
        if evidence:
            c["evidence"] = sorted(set(c["evidence"]) | set(evidence))
        if a.reason is not None:
            c["reason"] = a.reason
        if a.note is not None:
            c["note"] = a.note
        c["at"] = now()
    save(run_dir, data)
    print(f"{', '.join(a.ids)} -> {a.status}")
    return 0


def summarize(data: dict) -> tuple[dict, dict]:
    total: dict[str, int] = {}
    by_phase: dict[str, dict[str, int]] = {}
    for c in data["checks"].values():
        total[c["status"]] = total.get(c["status"], 0) + 1
        ph = by_phase.setdefault(c["phase"], {})
        ph[c["status"]] = ph.get(c["status"], 0) + 1
    return total, by_phase


def phase_state(counts: dict[str, int]) -> str:
    """Map check statuses to the phase vocabulary used in run.md."""
    n = sum(counts.values())
    if not n:
        return "対象なし"
    if counts.get("未着手", 0) == n:
        return "未着手"
    if counts.get("限定指示により未実施", 0) == n:
        return "限定指示により未実施"
    if any(counts.get(s, 0) for s in OPEN):
        return "進行中"
    if counts.get("対象なし", 0) == n:
        return "対象なし"
    if any(counts.get(s, 0) for s in ("未確認", "保留", "失敗")):
        return "一部未完了"
    return "完了"


def cmd_status(a) -> int:
    run_dir = Path(a.run_dir)
    data = load(run_dir)
    total, by_phase = summarize(data)
    cur = skill_version()
    if data["skill"].get("version") != cur:
        print(f"注意: スキルが開始時から変わっている（{data['skill'].get('version')} → {cur}）。"
              "完了済みの結果を使う前に、変わった手順に関わる検査の再実施を判断する")
    print("全体: " + "、".join(f"{k} {v}" for k, v in sorted(total.items())))
    for ph in sorted(by_phase):
        label = "開始・最終報告の検査" if ph == "全体" else f"工程{ph}の検査"
        print(f"{label}: {phase_state(by_phase[ph])}（" + "、".join(f"{k} {v}" for k, v in sorted(by_phase[ph].items())) + "）")
    print("（検査の進み具合。工程の結果は results.md の対象の状態と合わせて決める）")
    running = [f"{cid}（{c['note']}）" if c.get("note") else cid
               for cid, c in data["checks"].items() if c["status"] == "進行中"]
    if running:
        print("進行中: " + " ".join(running))
    def ready(c: dict) -> bool:
        return all(data["checks"].get(d, {}).get("status") not in OPEN for d in c.get("after", []))
    open_ids = [cid for cid, c in data["checks"].items() if c["status"] == "未着手" and ready(c)]
    waiting = sum(1 for c in data["checks"].values() if c["status"] == "未着手" and not ready(c))
    if open_ids:
        limit = None if a.all else 12
        shown = open_ids[:limit]
        print("次に行う検査（前提が終わったもの）: " + " ".join(shown) + (" …" if limit and len(open_ids) > limit else ""))
    if waiting:
        print(f"前提を待つ検査: {waiting} 件")
    flagged = [f"{cid}={c['status']}" for cid, c in data["checks"].items() if c["status"] in ("未確認", "保留", "失敗")]
    if flagged:
        print("報告に残すもの: " + " ".join(flagged))
    return 0


def in_scope(cid: str, c: dict, phase: str | None, before_report: bool) -> bool:
    if before_report:
        return not cid.startswith("RPT-")
    if phase:
        return c["phase"] == phase or cid.startswith("PRE-")
    return True


def problems(data: dict, run_dir: Path, phase: str | None, before_report: bool = False) -> list[str]:
    out = []
    for cid, c in data["checks"].items():
        if not in_scope(cid, c, phase, before_report):
            continue
        st = c["status"]
        if st in OPEN:
            out.append(f"{cid}: {st}（終えていない）")
            continue
        need_reason, need_evidence = TERMINAL.get(st, (False, False))
        if need_reason and not c.get("reason"):
            out.append(f"{cid}: {st} の理由がない")
        if need_evidence:
            if not c.get("evidence"):
                out.append(f"{cid}: 完了の証拠がない")
            for e in c.get("evidence", []):
                if not (run_dir / e.split("#", 1)[0]).exists():
                    out.append(f"{cid}: 証拠 {e} が見つからない")
    return out


def cmd_verify(a) -> int:
    run_dir = Path(a.run_dir)
    data = load(run_dir)
    errs = problems(data, run_dir, a.phase, a.before_report)
    scope = "最終報告の前（RPT 以外）" if a.before_report else (f"工程{a.phase}（と PRE）" if a.phase else "全工程")
    if errs:
        print(f"{scope}: 未解決 {len(errs)} 件")
        for e in errs[:40]:
            print("  " + e)
        if len(errs) > 40:
            print(f"  …ほか {len(errs) - 40} 件")
        return 1
    scoped = [(cid, c) for cid, c in data["checks"].items() if in_scope(cid, c, a.phase, a.before_report)]
    flagged = [(cid, c) for cid, c in scoped if c["status"] in ("未確認", "保留", "失敗", "限定指示により未実施")]
    print(f"{scope}: 全検査が終了状態（未確認・保留・失敗・限定指示により未実施 {len(flagged)} 件は合格ではない。報告に理由と共に残す）")
    for cid, c in flagged:
        print(f"  {cid}: {c['status']} — {c['reason']}")
    na_required = [(cid, c) for cid, c in scoped if c["status"] == "対象なし" and c.get("kind") == "必須"]
    if na_required:
        print("必須の検査で対象なし（理由が妥当か確かめる）: " + " ".join(f"{cid}（{c['reason']}）" for cid, c in na_required))
    return 0


def cmd_show(a) -> int:
    data = load(Path(a.run_dir))
    rows = {r["ID"]: r for r in parse_checklist(Path(a.checklist) if a.checklist else CHECKLIST)}
    for cid in a.ids:
        r = rows.get(cid)
        c = data["checks"].get(cid)
        if r is None and c is None:
            print(f"{cid}: 不明な ID")
            continue
        if r:
            print(f"{cid}: " + " | ".join(f"{k}={v}" for k, v in r.items() if k != "ID"))
        if c:
            print(f"  状態={c['status']} 証拠={','.join(c['evidence']) or '-'} 理由={c['reason'] or '-'} 注記={c['note'] or '-'}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("init"); p.add_argument("--run-dir", required=True)
    p.add_argument("--scope"); p.add_argument("--limit"); p.add_argument("--runtime"); p.add_argument("--checklist")
    p = sub.add_parser("set"); p.add_argument("--run-dir", required=True); p.add_argument("ids", nargs="+")
    p.add_argument("--status", required=True); p.add_argument("--evidence", action="append")
    p.add_argument("--reason"); p.add_argument("--note")
    p = sub.add_parser("status"); p.add_argument("--run-dir", required=True); p.add_argument("--all", action="store_true")
    p = sub.add_parser("verify"); p.add_argument("--run-dir", required=True)
    g = p.add_mutually_exclusive_group(); g.add_argument("--phase"); g.add_argument("--before-report", action="store_true")
    p = sub.add_parser("show"); p.add_argument("--run-dir", required=True); p.add_argument("ids", nargs="+")
    p.add_argument("--checklist")
    a = ap.parse_args(argv)
    try:
        return {"init": cmd_init, "set": cmd_set, "status": cmd_status, "verify": cmd_verify, "show": cmd_show}[a.cmd](a)
    except LedgerError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
