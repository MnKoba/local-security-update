# Lean・Mathlib・lean-lsp-mcp の更新確認

Lean 4 の証明環境（elan、Lean toolchain、Mathlib を使う Lake プロジェクト、lean-lsp-mcp）が導入されているPCでは、毎回の実行でこの手順を三工程に組み込む。導入されていないPCでは「対象なし」と記録し、新規導入はしない。

## 既定の扱い

| 対象 | 工程1（調査） | 工程2（適用） | 工程3（後片付け） |
| --- | --- | --- | --- |
| elan 本体 | 版と最新版を照合 | 既定で適用 | 旧版は残らない（自己更新） |
| lean-lsp-mcp と依存ライブラリ | 版・脆弱性を照合 | 既定で適用 | 一時退避物・不要キャッシュを削除 |
| Lean toolchain | 新しい stable を照合 | **既定は報告のみ** | 未参照の旧 toolchain を削除 |
| Mathlib（Lake プロジェクト） | 新しいタグを照合 | **既定は報告のみ** | 適用したプロジェクトのキャッシュだけ |

Lean toolchain と Mathlib の更新は、改名・非推奨化を伴い利用者の証明が壊れ得るため、[通常の互換更新](apply.md)に当たらない。新しい toolchain を追加しても、プロジェクトが旧版を参照する限り使われず容量が増えるだけである。以下のどちらかに該当するときだけ工程2で適用する。

- 利用者がプロジェクトを名指しして Mathlib／Lean の更新を指示した。
- 提供元のセキュリティアドバイザリ（leanprover/lean4・leanprover/elan・mathlib4 の GitHub Security Advisories 等）が、検出した版に該当した。

それ以外は「新版あり・セキュリティ関連未確認」として報告に残し、次回も照合する。

## 工程1：検出と照合

### 検出

`collect_inventory.py` は標準で次を読む（実行ファイルの起動・`lake`・`uvx` の実行はしない）。

- `$ELAN_HOME`（未設定なら `~/.elan`）の `settings.toml`（default toolchain・override）と `toolchains/` 配下。`elan`・`lean`・`lake`・`lean-lsp-mcp` の実行ファイル候補（`$ELAN_HOME/bin` を含む）。
- MCP クライアント設定（`~/.claude.json` のトップと各プロジェクト、`~/.codex/config.toml`、Claude Desktop の `claude_desktop_config.json`）のうち、サーバ名・コマンド名・引数に `lean-lsp-mcp`／`lean_lsp_mcp` が完全一致するエントリだけ。記録するのは一致した語・引数の件数・環境変数の鍵名と、`PYTHONPATH`・`LEAN_PROJECT_PATH` のパスに限る。他のサーバ、引数本体、環境変数の値は記録しない。
- 上記の `PYTHONPATH` 先を専用 site-packages として、`LEAN_PROJECT_PATH` を Lean プロジェクトとして追加で走査する（存在しなければ `not_present`）。
- uv キャッシュ（`$UV_CACHE_DIR` または `~/.cache/uv`）の `archive-v0` に残る lean-lsp-mcp のメタデータ。これは過去に `uvx` が取得した版であり、次回起動時の版ではない。

Lean プロジェクトは `--lean-project PATH`（繰返し可）と MCP 設定の `LEAN_PROJECT_PATH` からだけ読む。ホーム全体を再帰探索しない。プロジェクトの所在は、利用者の指示、`AGENTS.md`、MCP 設定、エディタの最近使った項目などから確認し、補う場合は深さを限定した探索（例：`find ~/Desktop -maxdepth 4 -name lake-manifest.json -not -path '*/.lake/*'`）とし、探索範囲を報告する。その他の MCP 設定（プロジェクト単位の `.mcp.json`、Cursor の設定、VS Code の `mcp.json`（最上位キー `servers`））は `--mcp-config PATH` で追加できる。コマンドを絶対パスの実行ファイルや `sh -c "..."` で起動する登録は検出できないので、設定を目視で補う。

収集結果に次を補足する。

1. `$ELAN_HOME/bin/elan --version` と `elan toolchain list` で elan 本体の版と導入済み toolchain を確認する。elan の導入元（elan-init スクリプトか Homebrew の `elan-init` か）を実体パスで区別する。`elan show`・`lean`・`lake` は、作業ディレクトリの `lean-toolchain` や default に応じて toolchain を自動取得し得るため、調査では実行しない。default toolchain が `leanprover/lean4:stable` のようなチャネル名の場合、プロジェクト外で `lean`・`lake`・`elan show` を実行しただけで新しい stable が取得され得る。これは「報告のみ」の方針と食い違う構成なので所見に挙げる。
2. 各プロジェクトの `lean-toolchain`、`lakefile.toml`／`lakefile.lean`、`lake-manifest.json` の Mathlib の `inputRev`（タグ・ブランチ・コミット）を確認する。`lakefile.lean` は収集スクリプトでは解析しないので、manifest を主な根拠にする。Mathlib 以外の Lake 依存（batteries、aesop、ProofWidgets 等）も manifest から把握する。
3. lean-lsp-mcp の導入形態を区別する：専用 `--target` site-packages、uv tool、pipx、共有 venv、`uvx` による都度取得。版固定のない `uvx lean-lsp-mcp` 登録は、起動のたびに任意の新版を取得し得る構成として所見に挙げる。調査のために `uvx` を実行しない（実行＝取得になる）。
4. 稼働中の `lean-lsp-mcp`・`lake serve`・`lean --server` のプロセスの有無を記録する（停止はしない）。

### 照合

調査時点の公式情報と照合し、確認日時と URL を記録する。版番号をスキルに固定しない。

- elan：[leanprover/elan releases](https://github.com/leanprover/elan/releases) とセキュリティアドバイザリ。
- Lean：[leanprover/lean4 releases](https://github.com/leanprover/lean4/releases) の最新 stable と、検出 toolchain の系列。release candidate を stable と混同しない。
- Mathlib：[mathlib4 のタグ](https://github.com/leanprover-community/mathlib4/tags)。Mathlib は Lean のリリースに対応するタグ（例：Lean `v4.X.0` に対する `v4.X.0`）を付ける。最新 Lean stable に対応するタグがまだ無い期間は「更新先なし」とする。master 追従・コミット固定のプロジェクトは、その旨と現在のコミットを記録する。
- lean-lsp-mcp：[PyPI](https://pypi.org/project/lean-lsp-mcp/) と [GitHub](https://github.com/oOo0oOo/lean-lsp-mcp) のリリースノート（対応する Lean／leanclient の条件を含む）。専用 site-packages 全体（leanclient、mcp、cryptography、httpx 等）は [Python の監査手順](macos-checks.md#python本体とライブラリ)で環境別に pip-audit 等にかける。
- lean-lsp-mcp は外部検索サービス（LeanSearch、Loogle 等）へ問い合わせるツールを持つ。更新とは別に、利用状況と送信内容の所見として一行残す。

`01-discovery/report.md` では、各プロジェクトについて「現行 Lean／Mathlib」「対応する最新タグ」「報告のみ／適用対象」を一覧にする。

## 工程2：適用

### elan 本体

- elan-init 由来なら `$ELAN_HOME/bin/elan self update`、Homebrew 由来なら [Homebrew の手順](platform-updates.md#homebrew)で対象指定の更新を行う。管理元をまたいで上書きしない。
- 更新後に `elan --version` と `elan toolchain list` を確認する。`elan default` は変更しない（`lean-toolchain` の無いディレクトリでの挙動が変わるため）。

### lean-lsp-mcp

- 専用 `--target` site-packages：[専用 site-packages の手順](dependency-updates.md#専用site-packages別管理環境)に従い、更新前のパッケージ一覧と版を `02-apply/` に保存し、許可された共有 Python と `uv pip install --target 専用DIR --python 共有Python lean-lsp-mcp==VERSION` の形で対象を明示する（dry-run で target 外への影響を先に確認）。依存の脆弱性修正も同じ target に限定して行う。
- uv tool／pipx：その管理元の対象指定更新（現行ヘルプで確認）。
- `uvx` 登録：版固定済み（`lean-lsp-mcp@X`）なら、新版へ固定値を変える設定変更が必要になる。MCP 設定の書換えは許可範囲を確認し、範囲外なら保留として提案だけ残す。版固定なしなら、次回起動時の取得版を `uvx lean-lsp-mcp@VERSION --help` 等で事前取得・確認できるが、設定の変更はしない。
- 検証：Lean プロジェクトの中で、登録と同じコマンド・引数で lean-lsp-mcp を起動する（stdio で JSON-RPC を送る短いスクリプトを共有 Python で実行）。`initialize` → `notifications/initialized` → `tools/list` の順に送り、続けて既存の `.lean` ファイル1つに対してローカルだけで完結するツール（診断メッセージ取得など。名前は `tools/list` の結果で確認する）を1回呼ぶ。lean-lsp-mcp は最初のツール呼出しまで `lake serve` を起動しないため、`tools/list` までの成功では leanclient と現行 toolchain の組合せは確認できない。ツール呼出しまでできなかった場合は確認範囲を「起動とツール一覧まで」と正直に記録する。外部検索ツールは呼ばない。起動に使う環境変数の値は記録へ写さない。版固定のない `uvx` 登録では、登録どおりの起動がそのまま新版の取得になる点に注意する。稼働中の MCP プロセスがあれば、反映は「再起動待ち」として記録し、勝手に終了しない。

### Lean toolchain と Mathlib（指定・アドバイザリ該当時のみ）

1. 対象プロジェクトの `lean-toolchain`、`lakefile.*`、`lake-manifest.json` を `02-apply/` に保存し、git の状態を記録する。コミットの無いプロジェクトや未コミット変更がある場合は、復元が保存ファイルに依存することを計画に明記する。利用者の `.lean` ファイルは変更しない。
2. 更新先は対象 Mathlib タグを先に決める。実行前に、そのタグの `lean-toolchain` と `lake-manifest.json` を GitHub 上で読み、Lean の版と各依存の URL が leanprover／leanprover-community 等の既知の取得元であることを確認する（事前確認）。プロジェクトの `lean-toolchain` はそのタグの値に合わせ、Lean の最新 stable を独自に書き込まない。
3. `lakefile` の Mathlib の `rev` を対象タグへ変更し、`lake update mathlib` を実行する。`lake update` は依存の lakefile を評価し、Mathlib の post-update hook でキャッシュ取得（`cache get`）を走らせ、新しい toolchain の取得も起こし得る。つまり「コード実行と取得を伴う操作」であり、[ビルドフックの扱い](dependency-updates.md#プロジェクトの依存ライブラリ)と同じ基準で、手順2の事前確認が済んでから実行する。挙動は Lake の版で異なり得るため、実行前に現行の `lake help update` と Mathlib の公式手順を確認する。実行後は新しい manifest と `lean-toolchain` を手順2の内容と照合する（事後照合）。続けて `lake exe cache get`（取得済みなら確認のみ）と `lake build` を行う。
4. 成功条件は、`lake build` の成功に加え、既定ターゲット外の利用者ファイルがあれば `lake env lean FILE` 等で個別に確認し、エラーと新たな非推奨警告を記録すること。失敗した場合は保存した3ファイルを戻し、`lake exe cache get` で元の依存とキャッシュを再取得して元の build が通ることを確認し、「失敗（復元済み）」として報告する。証明の修正は行わない。
5. 新 toolchain は `lean-toolchain` 経由で elan が自動取得する。`elan toolchain install` で使われない版を先回りして入れない。

## 工程3：後片付け

- 旧 toolchain：`elan toolchain list`、default、`settings.toml` の override、既知プロジェクトの `lean-toolchain` を照合し、`elan toolchain gc`（`--delete` を付けない報告のみ。Experimental 扱い）の結果も参考にする。どれからも参照されない具体的な旧版だけを `elan toolchain uninstall TOOLCHAIN` で削除する。未知のプロジェクトが参照していても、次回利用時に elan が再取得する（オフラインでは不可）ことを削除根拠と残存リスクとして記録する。`gc --delete` で一括削除しない。
- Mathlib キャッシュ（既定は `~/.cache/mathlib`。`MATHLIB_CACHE_DIR`・`XDG_CACHE_HOME` で変わるので実際の場所を確認する）：複数のプロジェクトで共有される。新しい Lake が持つ独自のアーティファクトキャッシュは、場所と整理方法を現行ヘルプで確認できた場合だけ扱う。`lake exe cache clean` はそのプロジェクトで参照されないファイルを消すため、他の Mathlib プロジェクトが使う版まで消し得る。既知の Mathlib プロジェクトが一つだけで、更新を適用した場合に限り、現行ヘルプで範囲を確認して実行する。`cache clean!`（全削除）は使わない。報告のみの工程では触らない。
- `.lake/packages`・`.lake/build` は Lake の管理物であり、手作業で削除しない。
- lean-lsp-mcp の更新で一時保存した旧 site-packages や配布物は、検証後に [管理元別の整理](cleanup-methods.md) に従って削除する。uv キャッシュの扱いも同じ節に従う。

## 未対応範囲

VS Code の lean4 拡張など、エディタ拡張の更新はこのスキルに手順が無いため、検出した場合も「未対応範囲」として報告に残す。Lean プロジェクトを iCloud 等の同期領域に置いている場合は、`.lake`（数 GB になり得る）が同期対象になる点を所見として記録する。
