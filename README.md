# local-security-update

[English](#english) | [日本語](#日本語)

---

## English

An agent skill (for Claude Code and Codex) for routine security maintenance of personal computers. It is meant to be shared across several machines.

The skill first checks the host's OS and management policy. It then runs three phases:

1. **Inspect and research (read-only)**: system settings and SSH; the development environment and supply chain (credential files, PATH, shell init files, package sources, known-compromised packages, local HTTP servers); auto-run settings placed in working folders; and the configuration of every installed AI tool (skills, MCP servers, plugins, hooks, permission settings, app-internal settings). It also looks for update candidates for the OS, apps, Homebrew, curl, Node.js, Python, AI clients and their helper tools, and Lean. Lean toolchains and Mathlib are reported only, by default.
2. **Apply and verify**: updates each candidate through its existing package manager. It then checks the effective version, that the tool still works, and that the original vulnerability is gone.
3. **Clean up**: removes the old versions, caches, installers and update backups of targets it has verified, and checks that the current environment is intact.

Restrictions from the user, such as "research only" or "do not delete", always take priority. Creating, editing or explaining the skill never triggers updates or deletions on the machine.

> **Note:** The instructions (`SKILL.md`, `references/`) are written in Japanese. The detailed update and cleanup procedures and the collection scripts target **macOS**. On other OSes, only the common read-only checks are mapped. Undocumented updates and deletions are left as unsupported.

### Layout

| Path | Contents |
| --- | --- |
| `SKILL.md` | Entry point: scope, principles, run flow |
| `references/` | Detailed procedures for each phase and check (checklist, discovery, apply, cleanup, …) |
| `scripts/` | Helper scripts: inventory collection, run-state tracking, offline OSV matching, agent-asset scan, local installer, tests |
| `agents/openai.yaml` | Display metadata for Codex |

### Installation

The skill is designed to run from a **local installed copy**, not directly from a synced folder or a clone:

```bash
git clone https://github.com/MnKoba/local-security-update.git
bash local-security-update/scripts/install_local.sh --output-root "<folder for run records>"
```

By default this copies the skill to `~/work/skills/local-security-update`. It also links that copy from `~/.claude/skills/` and `~/.agents/skills/`. Use `--dry-run` to preview the changes, or `--check` to compare the installed copy with the source. The installer is for macOS and Linux only. After installing, start a new agent session and ask it to run `local-security-update`.

To update later, run `git pull` and then run `install_local.sh` again.

### Privacy and safety

- **Package vulnerabilities are matched offline.** `scripts/osv_query.py` downloads OSV's complete public export for PyPI and npm (the same file for everyone) and compares the installed packages with it on the machine, including known malicious packages (`MAL-` entries). No package name, version or path is sent to a query service, so private packages stay private. Every run downloads a fresh copy, copies older than 24 hours are refused, and the download is deleted at the end of the run.
- Secrets found in agent configuration (command-line arguments, `NAME=value` assignments, URL query strings, `Authorization` headers, known token prefixes) are masked before anything is written to the run records.
- Shell init files are only reported by default. To let the skill remove exact duplicate lines, set `"fix_init_duplicates": true` in `~/.config/local-security-update/config.json`. Changes to AI skills or hooks always need your approval, item by item.
- If the agent runs in a mode that skips confirmations, the skill still stops and waits for your answer before deleting anything or editing init files.
- Updates from npm and PyPI avoid versions published less than 72 hours ago, unless a fix for a vulnerability affecting the machine requires it.

### Requirements

- Claude Code or Codex (or another agent that loads `SKILL.md`-style skills)
- Python 3 for the helper scripts
- macOS for the full update and cleanup procedures

### Disclaimer

This skill tells an AI agent to update software and delete files on your machine. Review what the agent plans to do before it acts, and keep backups of your own data. It is provided "as is", without warranty (see [LICENSE](LICENSE)).

---

## 日本語

複数のPCで共通に使う、セキュリティ保守のためのエージェント用スキル（Claude Code・Codex 向け）です。

実行するPCのOSと管理方針を最初に確かめ、次の三工程を続けて行います。

1. **点検・調査（読み取りのみ）**: 次の項目を点検します。
   - システム設定と SSH
   - 開発環境とサプライチェーン（認証ファイル、PATH、シェルの初期化ファイル、パッケージの取得元、既知の侵害パッケージ、ローカルの HTTP サーバー）
   - 作業フォルダに置かれた自動実行の設定
   - 導入済みの全AIツールの構成（スキル、MCP、プラグイン、フック、権限設定、アプリの内部設定）

   あわせて、OS、アプリ、Homebrew、curl、Node.js、Python、AIクライアントと補助ツール、Lean の更新候補を調べます。Lean の toolchain と Mathlib は、既定では報告だけにします。
2. **適用・検証**: 各候補を既存の管理元で更新します。そのうえで、実際に使われる版、動作、元の脆弱性が解消したかを確かめます。
3. **後片付け**: 検証済みの対象について、旧版、キャッシュ、インストーラ、更新用バックアップを削除します。最後に、現行環境が保たれているかを確かめます。

「調査のみ」「削除しない」などの限定指示を優先します。スキルの作成・編集・説明を頼んだだけでは、実機の更新や削除は行いません。

> **注意:** 詳細な更新・整理の手順と収集スクリプトは **macOS** 向けです。他のOSでは共通の点検だけを対応付けます。手順のない更新・削除は行わず、未対応として残します。

### 構成

| パス | 内容 |
| --- | --- |
| `SKILL.md` | 入口。実行範囲・原則・実行の流れ |
| `references/` | 工程・検査ごとの詳細手順（検査項目の一覧、調査、適用、後片付け など） |
| `scripts/` | 補助スクリプト（実体の収集、検査状態の記録、OSV のオフライン照合、エージェント資産の走査、ローカル導入、テスト） |
| `agents/openai.yaml` | Codex 用の表示情報 |

### 導入

同期フォルダや clone したフォルダから直接は実行せず、**ローカルに導入した写し**で動かす設計です。

```bash
git clone https://github.com/MnKoba/local-security-update.git
bash local-security-update/scripts/install_local.sh --output-root "<作業記録の保存先>"
```

既定では `~/work/skills/local-security-update` にコピーし、`~/.claude/skills/` と `~/.agents/skills/` からリンクします。`--dry-run` を付けると変更内容の確認だけ、`--check` を付けると導入済みの写しとの差分確認だけを行います。導入スクリプトは macOS・Linux 用です。導入後は新しいセッションを開き、`local-security-update` の実行を指示してください。

更新するときは `git pull` の後に、`install_local.sh` をもう一度実行します。

### プライバシーと安全

- **パッケージの脆弱性はオフラインで照合します。** `scripts/osv_query.py` は、OSV が公開している PyPI と npm の全データ（誰が取得しても同じファイル）をダウンロードし、導入済みのパッケージとこのPCの中で照合します。既知の悪性パッケージ（`MAL-` の項目）も対象です。パッケージの名前・版・パスを照会サービスへ送らないので、非公開のパッケージも外に出ません。全データは実行のたびに新しく取得し、24時間より古いものは使わず、実行の最後に削除します。
- AIツールの設定にある秘密情報（コマンドの引数、`NAME=値` の代入、URL のクエリ、`Authorization` ヘッダー、既知のトークンの接頭辞）は、作業記録に書く前に伏せます。
- シェルの初期化ファイルの重複は、既定では報告だけです。完全に同じ行の重複を削除させるには、`~/.config/local-security-update/config.json` に `"fix_init_duplicates": true` を書きます。AIのスキルやフックの書き換えは、どの場合も項目ごとに許可を求めます。
- 確認を省くモードでエージェントを動かしていても、削除と初期化ファイルの修正の前には止まり、返事を待ちます。
- npm・PyPI からの更新では、公開から72時間未満の版を避けます。このPCに当てはまる脆弱性の修正で必要な場合は例外です。

### 必要なもの

- Claude Code または Codex（`SKILL.md` 形式のスキルを読み込めるエージェント）
- 補助スクリプト用の Python 3
- 更新・整理の全手順を使う場合は macOS

### 免責

このスキルは、AIエージェントにソフトウェアの更新やファイルの削除を行わせます。実行前にエージェントの計画を確認し、ご自身のデータのバックアップを保ってください。本スキルは無保証で提供します（[LICENSE](LICENSE) 参照）。
