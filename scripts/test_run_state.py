#!/usr/bin/env python3
"""Tests for run_state.py. Run: <approved python> -I -S -B scripts/test_run_state.py"""
import contextlib
import importlib.util
import io
import json
import multiprocessing
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("run_state", HERE / "run_state.py")
rs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rs)

CHECKLIST = """# 検査項目

| ID | 工程 | 単位 | 区分 | 内容 | 手順 | 出力 |
| --- | --- | --- | --- | --- | --- | --- |
| PRE-01 | 1 | 本体 | 必須 | 開始前の確認 | preflight.md | run.md |
| SYS-01 | 1 | SYS | 必須 | システム設定 | system-security-checks.md | 01-discovery/system-settings.md |
| DEV-01 | 1 | DEV | 必須 | 開発環境 | dev-environment-checks.md | 01-discovery/dev-environment.md |
| APL-01 | 2 | 本体 | 必須 | 計画 | apply.md | 02-apply/plan.md |
| CLN-01 | 3 | 本体 | 必須 | 削除 | cleanup.md | 03-cleanup/results.md |

本文中の | 表ではない行 | も無視される |
"""


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = rs.main([str(a) for a in argv])
    return code, out.getvalue(), err.getvalue()


def _worker(args):
    run_dir, checklist, cid = args
    with contextlib.redirect_stdout(io.StringIO()):
        return rs.main(["set", "--run-dir", run_dir, cid, "--status", "対象なし", "--reason", "並行試験"])


class RunStateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name) / "run"
        self.dir.mkdir()
        self.cl = Path(self.tmp.name) / "checklist.md"
        self.cl.write_text(CHECKLIST, encoding="utf-8")
        code, out, err = run("init", "--run-dir", self.dir, "--checklist", self.cl, "--scope", "全工程")
        self.assertEqual(code, 0, err)

    def tearDown(self):
        self.tmp.cleanup()

    def state(self):
        return json.loads((self.dir / "state.json").read_text(encoding="utf-8"))

    def test_init_lists_every_id_as_not_started(self):
        s = self.state()
        self.assertEqual(list(s["checks"]), ["PRE-01", "SYS-01", "DEV-01", "APL-01", "CLN-01"])
        self.assertTrue(all(c["status"] == "未着手" for c in s["checks"].values()))
        self.assertEqual(s["checks"]["SYS-01"]["unit"], "SYS")
        self.assertEqual((self.dir / "state.json").stat().st_mode & 0o777, 0o600)

    def test_init_warns_when_not_an_installed_copy(self):
        for installed in (False, True):
            with self.subTest(installed=installed), tempfile.TemporaryDirectory() as t:
                root = Path(t) / "skill"
                root.mkdir()
                if installed:
                    (root / ".installed.json").write_text("{}", encoding="utf-8")
                run_dir = Path(t) / "run"
                run_dir.mkdir()
                saved = rs.SKILL_ROOT
                rs.SKILL_ROOT = root
                try:
                    code, _, err = run("init", "--run-dir", run_dir, "--checklist", self.cl)
                finally:
                    rs.SKILL_ROOT = saved
                self.assertEqual(code, 0, err)
                self.assertEqual("導入した写しで動かす" in err, not installed)
                s = json.loads((run_dir / "state.json").read_text(encoding="utf-8"))
                self.assertIs(s["skill"]["installed_copy"], installed)

    def test_init_refuses_to_overwrite(self):
        code, _, err = run("init", "--run-dir", self.dir, "--checklist", self.cl)
        self.assertEqual(code, 2)
        self.assertIn("already exists", err)

    def test_duplicate_ids_rejected(self):
        bad = Path(self.tmp.name) / "dup.md"
        bad.write_text(CHECKLIST + "\n| ID | 工程 | 単位 | 区分 | 内容 | 手順 | 出力 |\n| --- | --- | --- | --- | --- | --- | --- |\n| SYS-01 | 1 | SYS | 必須 | 重複 | x | y |\n", encoding="utf-8")
        with self.assertRaises(rs.LedgerError):
            rs.parse_checklist(bad)

    def test_done_needs_existing_evidence(self):
        code, _, err = run("set", "--run-dir", self.dir, "SYS-01", "--status", "完了")
        self.assertEqual(code, 2)
        self.assertIn("--evidence", err)
        code, _, err = run("set", "--run-dir", self.dir, "SYS-01", "--status", "完了", "--evidence", "01-discovery/system-settings.md")
        self.assertEqual(code, 2)
        self.assertIn("does not exist", err)
        (self.dir / "01-discovery").mkdir()
        (self.dir / "01-discovery/system-settings.md").write_text("x")
        code, out, err = run("set", "--run-dir", self.dir, "SYS-01", "--status", "完了", "--evidence", "01-discovery/system-settings.md")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.state()["checks"]["SYS-01"]["status"], "完了")

    def test_evidence_must_stay_inside_run_folder(self):
        for e in ("/etc/passwd", "../outside.md"):
            code, _, err = run("set", "--run-dir", self.dir, "SYS-01", "--status", "完了", "--evidence", e)
            self.assertEqual(code, 2)
            self.assertIn("relative", err)

    def test_unconfirmed_needs_reason_and_is_not_a_pass(self):
        code, _, err = run("set", "--run-dir", self.dir, "DEV-01", "--status", "未確認")
        self.assertEqual(code, 2)
        self.assertIn("--reason", err)
        run("set", "--run-dir", self.dir, "DEV-01", "--status", "未確認", "--reason", "サンドボックスで権限不足")
        code, out, _ = run("status", "--run-dir", self.dir)
        self.assertIn("DEV-01=未確認", out)

    def test_unknown_status_and_id_rejected(self):
        self.assertEqual(run("set", "--run-dir", self.dir, "SYS-01", "--status", "合格")[0], 2)
        self.assertEqual(run("set", "--run-dir", self.dir, "XYZ-99", "--status", "対象なし", "--reason", "r")[0], 2)
        # a failed batch changes nothing
        run("set", "--run-dir", self.dir, "SYS-01", "XYZ-99", "--status", "対象なし", "--reason", "r")
        self.assertEqual(self.state()["checks"]["SYS-01"]["status"], "未着手")

    def test_verify_fails_while_open_then_passes_and_lists_non_passes(self):
        code, out, _ = run("verify", "--run-dir", self.dir)
        self.assertEqual(code, 1)
        self.assertIn("未着手", out)
        for d in ("01-discovery", "02-apply", "03-cleanup"):
            (self.dir / d).mkdir(exist_ok=True)
        (self.dir / "run.md").write_text("x")
        run("set", "--run-dir", self.dir, "PRE-01", "--status", "完了", "--evidence", "run.md")
        run("set", "--run-dir", self.dir, "SYS-01", "DEV-01", "--status", "未確認", "--reason", "通信不可")
        code, out, _ = run("verify", "--run-dir", self.dir, "--phase", "1")
        self.assertEqual(code, 0, out)
        self.assertIn("合格ではない", out)
        self.assertIn("SYS-01: 未確認 — 通信不可", out)
        code, _, _ = run("verify", "--run-dir", self.dir)
        self.assertEqual(code, 1)  # phases 2 and 3 still open
        run("set", "--run-dir", self.dir, "APL-01", "CLN-01", "--status", "限定指示により未実施", "--reason", "調査のみ")
        self.assertEqual(run("verify", "--run-dir", self.dir)[0], 0)

    def test_verify_detects_evidence_removed_later(self):
        (self.dir / "run.md").write_text("x")
        run("set", "--run-dir", self.dir, "PRE-01", "--status", "完了", "--evidence", "run.md")
        (self.dir / "run.md").unlink()
        code, out, _ = run("verify", "--run-dir", self.dir, "--phase", "1")
        self.assertEqual(code, 1)
        self.assertIn("見つからない", out)

    def test_phase_state_vocabulary(self):
        self.assertEqual(rs.phase_state({"未着手": 3}), "未着手")
        self.assertEqual(rs.phase_state({"完了": 2, "進行中": 1}), "進行中")
        self.assertEqual(rs.phase_state({"完了": 2, "未確認": 1}), "一部未完了")
        self.assertEqual(rs.phase_state({"完了": 2, "対象なし": 1}), "完了")
        self.assertEqual(rs.phase_state({"対象なし": 2}), "対象なし")
        self.assertEqual(rs.phase_state({"限定指示により未実施": 2}), "限定指示により未実施")

    def test_status_warns_when_skill_changed(self):
        s = self.state()
        s["skill"]["version"] = "0000"
        (self.dir / "state.json").write_text(json.dumps(s, ensure_ascii=False), encoding="utf-8")
        _, out, _ = run("status", "--run-dir", self.dir)
        self.assertIn("スキルが開始時から変わっている", out)

    def test_before_report_ignores_rpt_and_phase_gate_includes_pre(self):
        cl = Path(self.tmp.name) / "cl2.md"
        cl.write_text(CHECKLIST + "\n| ID | 工程 | 単位 | 区分 | 内容 | 手順 | 出力 |\n| --- | --- | --- | --- | --- | --- | --- |\n"
                      "| RPT-01 | 全体 | 本体 | 必須 | 最終報告 | phases.md | report.md |\n", encoding="utf-8")
        d = Path(self.tmp.name) / "run2"; d.mkdir()
        run("init", "--run-dir", d, "--checklist", cl)
        run("set", "--run-dir", d, "SYS-01", "DEV-01", "--status", "未確認", "--reason", "r")
        code, out, _ = run("verify", "--run-dir", d, "--phase", "1")
        self.assertEqual(code, 1)
        self.assertIn("PRE-01", out)  # the phase gate also needs the start checks
        run("set", "--run-dir", d, "PRE-01", "APL-01", "CLN-01", "--status", "対象なし", "--reason", "r")
        self.assertEqual(run("verify", "--run-dir", d, "--phase", "1")[0], 0)
        self.assertEqual(run("verify", "--run-dir", d)[0], 1)                     # RPT-01 still open
        code, out, _ = run("verify", "--run-dir", d, "--before-report")
        self.assertEqual(code, 0, out)
        self.assertIn("必須の検査で対象なし", out)

    def test_reason_is_cleared_when_status_changes(self):
        run("set", "--run-dir", self.dir, "SYS-01", "--status", "保留", "--reason", "wait")
        (self.dir / "out.md").write_text("x")
        run("set", "--run-dir", self.dir, "SYS-01", "--status", "完了", "--evidence", "out.md")
        self.assertEqual(self.state()["checks"]["SYS-01"]["reason"], "")

    def test_evidence_must_be_an_output_file(self):
        for e in (".", "state.json"):
            code, _, err = run("set", "--run-dir", self.dir, "SYS-01", "--status", "完了", "--evidence", e)
            self.assertEqual(code, 2, e)
            self.assertIn("output file", err)

    def test_broken_state_and_missing_dir_exit_2(self):
        (self.dir / "state.json").write_text("{broken", encoding="utf-8")
        code, _, err = run("status", "--run-dir", self.dir)
        self.assertEqual(code, 2)
        self.assertIn("cannot be read", err)
        self.assertEqual(run("set", "--run-dir", Path(self.tmp.name) / "nope", "SYS-01", "--status", "未着手")[0], 2)

    def test_status_shows_running_units(self):
        run("set", "--run-dir", self.dir, "SYS-01", "--status", "進行中", "--note", "unit=SYS 依頼 09:10")
        _, out, _ = run("status", "--run-dir", self.dir)
        self.assertIn("進行中: SYS-01（unit=SYS 依頼 09:10）", out)
        self.assertNotIn("SYS-01 ", out.split("次に行う検査")[-1] if "次に行う検査" in out else "")

    def test_next_checks_respect_prerequisites(self):
        cl = Path(self.tmp.name) / "deps.md"
        cl.write_text("| ID | 工程 | 単位 | 区分 | 内容 | 手順 | 出力 | 前提 |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n"
                      "| SYS-01 | 1 | SYS | 必須 | a | x | y | — |\n| DEV-01 | 1 | DEV | 必須 | b | x | y | SYS-01 |\n"
                      "| AGC-01 | 1 | AGC | 必須 | c | x | y | SYS-01 |\n| INV-01 | 1 | 本体 | 必須 | d | x | y | DEV-01、AGC-01 |\n", encoding="utf-8")
        d = Path(self.tmp.name) / "run3"; d.mkdir()
        run("init", "--run-dir", d, "--checklist", cl)
        self.assertEqual(json.loads((d / "state.json").read_text(encoding="utf-8"))["checks"]["INV-01"]["after"], ["DEV-01", "AGC-01"])
        _, out, _ = run("status", "--run-dir", d)
        self.assertIn("（前提が終わったもの）: SYS-01\n", out)
        run("set", "--run-dir", d, "SYS-01", "--status", "進行中", "--note", "unit=SYS")
        _, out, _ = run("status", "--run-dir", d)
        self.assertNotIn("前提が終わったもの", out)
        self.assertIn("前提を待つ検査: 3 件", out)
        run("set", "--run-dir", d, "SYS-01", "--status", "未確認", "--reason", "r")
        _, out, _ = run("status", "--run-dir", d)
        self.assertIn("DEV-01 AGC-01\n", out)
        self.assertNotIn("INV-01", out.split("前提が終わったもの")[1].split("\n")[0])

    def test_reopen_clears_evidence_and_note(self):
        (self.dir / "out.md").write_text("x")
        run("set", "--run-dir", self.dir, "SYS-01", "--status", "進行中", "--note", "unit=SYS")
        run("set", "--run-dir", self.dir, "SYS-01", "--status", "完了", "--evidence", "out.md")
        c = self.state()["checks"]["SYS-01"]
        self.assertEqual((c["note"], c["evidence"]), ("", ["out.md"]))
        run("set", "--run-dir", self.dir, "SYS-01", "--status", "未着手", "--note", "結果がなかった")
        c = self.state()["checks"]["SYS-01"]
        self.assertEqual((c["evidence"], c["note"]), ([], "結果がなかった"))

    def test_same_status_keeps_existing_reason(self):
        run("set", "--run-dir", self.dir, "SYS-01", "--status", "保留", "--reason", "許可待ち")
        code, _, err = run("set", "--run-dir", self.dir, "SYS-01", "--status", "保留", "--note", "再確認")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.state()["checks"]["SYS-01"]["reason"], "許可待ち")

    def test_parallel_updates_are_not_lost(self):
        ids = ["PRE-01", "SYS-01", "DEV-01", "APL-01", "CLN-01"] * 4
        ctx = multiprocessing.get_context("fork")
        with ctx.Pool(8) as pool:
            codes = pool.map(_worker, [(str(self.dir), str(self.cl), i) for i in ids])
        self.assertEqual(set(codes), {0})
        self.assertTrue(all(c["status"] == "対象なし" for c in self.state()["checks"].values()))

    def test_real_checklist_parses_if_present(self):
        if not rs.CHECKLIST.exists():
            self.skipTest("references/checklist.md not written yet")
        rows = rs.parse_checklist()
        self.assertGreater(len(rows), 10)
        for r in rows:
            self.assertIn(r["工程"], {"1", "2", "3", "全体"}, r["ID"])
            for col in ("単位", "区分", "内容", "手順", "出力"):
                self.assertTrue(r.get(col), f"{r['ID']} lacks {col}")


if __name__ == "__main__":
    unittest.main()
