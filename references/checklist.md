# 検査項目の一覧

実行で行う検査の全体と順序。開始時に `scripts/run_state.py init` がこの表から `state.json` を作り、全IDを「未着手」で並べる。各IDは、終えたら `run_state.py set` で状態を記録する（状態の語と必要な理由・証拠は[作業記録と状態](run-records.md#検査の状態)）。

- 各工程では、その工程の行の「手順」に挙げた文書だけを読む。表にない文書を先回りして読まない。手順に節が挙がっていても、その文書の冒頭（最初の節より前）は必ず読む。SYS・DEV・AGC の単位では、その文書の冒頭と「共通の制約」を必ず読む。
- 工程1の行を行う間は、[工程1の要点](phases.md#工程1点検と更新候補の調査)の制約（インストール・更新・削除・再起動・設定変更をしない）に従う。
- 「区分」が条件付きで、条件に当たらない場合は「対象なし」とし、理由（何を確かめて当たらないと判断したか）を残す。限定指示で行わない工程のIDは「限定指示により未実施」とする。
- 「単位」が SYS・DEV・AGC の行は読み取りの点検で、[点検単位の分担](units.md)に従ってサブエージェントに任せられる。DEV と AGC は SYS の結果を照合に使うので、SYS を先に終える。単位をまたぐ照合は XCK-01 で本体が行う。「本体」の行は、スキルを動かしているエージェントが行う。
- 手順の本文が別の文書の節を名指ししている場合（例: discovery.md の5節から npm-followup.md）は、その節だけを読んでよい。
- 「前提」は、先に終えておく検査（終了状態であれば完了以外でもよい）。`run_state.py status` は前提の終わった検査だけを「次に行う検査」に出す。条件付きの行や限定指示で行わない行も、状態を記録すれば後の行へ進める。
- 検査ID（3文字の接頭辞）は「すべきこと」、所見ID（SY・DV・AG・L・U・C 等）は「見つけたこと」で、別物である。

## 全体・工程1

| ID | 工程 | 単位 | 区分 | 内容 | 手順 | 出力 | 前提 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| PRE-01 | 全体 | 本体 | 必須 | スキルのフォルダに `.installed.json` がなければ（正本や未導入の写しから動いている）、[導入した写しで動かす](../SKILL.md#導入した写しで動かす)に従って止める。実行範囲・限定指示・除外指定を確かめ、エージェント自身の承認方式・サンドボックスを記録する。ローカルの写し（`.installed.json` がある）で動いているなら、その `source` の正本の `scripts/install_local.sh --check` で写しが最新かを確かめ、正本が新しければ（終了コード10）利用者に伝える。実行中にスキル自身を更新しない | [導入した写しで動かす](../SKILL.md#導入した写しで動かす)、[実行範囲](../SKILL.md#実行範囲)、[共通の原則](../SKILL.md#共通の原則) | `run.md` | — |
| PRE-02 | 全体 | 本体 | 必須 | 保存先を決め（同期フォルダかを確かめて記録する）、作業フォルダ・`run.md`・`state.json` を作り、同じPCの前回の記録を特定する | [作業記録](run-records.md#作業記録)、[保存先と前回の記録](run-records.md#保存先と前回の記録) | `run.md`、`state.json` | PRE-01 |
| PRE-03 | 全体 | 本体 | 必須 | 開始前の実行環境の確認（通信・書込み先・署名の検証・状態取得のコマンド） | [開始前の実行環境の確認](preflight.md) | `run.md` | PRE-02 |
| SYS-01 | 1 | SYS | 必須 | OSと適用範囲の対応付け（macOS 以外では共通の点検を対応付け、未対応範囲を残す） | [OS別の適用範囲](system-security-checks.md#os別の適用範囲) | `01-discovery/system-settings.md` | PRE-03 |
| SYS-02 | 1 | SYS | 必須 | システム設定の点検 | [1. システム設定](system-security-checks.md#1-システム設定)、[公式資料](system-security-checks.md#実行時に参照する公式資料) | `01-discovery/system-settings.md` | SYS-01 |
| SYS-03 | 1 | SYS | 必須 | SSH の点検（`ssh-add -l` は、ssh-agent が動いていなければ launchd がエージェントを起こす。先に `pgrep -x ssh-agent` で確かめ、動いていなければ実行せず「エージェント未起動（鍵の登録なし）」と記録する） | [2. SSH](system-security-checks.md#2-ssh) | `01-discovery/system-settings.md` | SYS-02 |
| SYS-04 | 1 | SYS | 必須 | 常駐処理・自動化・特権実行経路・待受・バックアップ等の優先項目の点検（3節の「開発環境」「AIエージェント構成」の行は DEV・AGC の単位で扱い、SYS では扱わない） | [3. 優先して確認する項目](system-security-checks.md#3-優先して確認する項目) | `01-discovery/system-settings.md` | SYS-03 |
| SYS-05 | 1 | SYS | 必須 | 所見の記録と前回との対応付け。侵害が疑われる所見があれば対応を優先する | [所見の記録と次回への引継ぎ](system-security-checks.md#所見の記録と次回への引継ぎ)、[侵害疑い時の対応](system-security-checks.md#侵害疑い時の対応) | `01-discovery/system-settings.md` | SYS-04 |
| DEV-01 | 1 | DEV | 必須 | 開発ツールの認証ファイル | [共通の制約](dev-environment-checks.md#共通の制約)、[1節](dev-environment-checks.md#1-開発ツールの認証ファイル) | `01-discovery/dev-environment.md` | SYS-05 |
| DEV-02 | 1 | DEV | 必須 | PATH と同名の実行ファイル・シェルの初期化・フォルダに入ると動くコード・履歴ファイル・ターミナルアプリ。初期化ファイルの重複の調査 | [2節](dev-environment-checks.md#2-pathシェルの初期化ターミナル)、[初期化ファイルの重複](dev-init-files.md) | `01-discovery/dev-environment.md`、`01-discovery/dev-config-hashes.json` | DEV-01 |
| DEV-03 | 1 | DEV | 必須 | git の全体設定（PATH 上の git の実体は DEV-02 で確かめてから使う） | [3節](dev-environment-checks.md#3-git-の全体設定) | `01-discovery/dev-environment.md` | DEV-02 |
| DEV-04 | 1 | DEV | 必須 | パッケージの取得元と導入時のスクリプト（`pip config debug` は Python を起動するので使わず、設定ファイルをテキストで読む。必要なら DEV-05 の後に本体が行う） | [4節](dev-environment-checks.md#4-パッケージの取得元と導入時のスクリプト) | `01-discovery/dev-environment.md` | DEV-03 |
| DEV-06 | 1 | DEV | 必須 | 既知の侵害パッケージとの照合 | [6節](dev-environment-checks.md#6-既知の侵害パッケージとの照合) | `01-discovery/dev-environment.md` | DEV-04 |
| DEV-07 | 1 | DEV | 必須 | ローカルの HTTP サーバーとブラウザのリモートデバッグ | [7節](dev-environment-checks.md#7-ローカルの-http-サーバーとブラウザのリモートデバッグ) | `01-discovery/dev-environment.md` | DEV-06 |
| DEV-08 | 1 | DEV | 必須 | Docker・コンテナ・VM | [8節](dev-environment-checks.md#8-dockerコンテナvm) | `01-discovery/dev-environment.md` | DEV-07 |
| DEV-09 | 1 | DEV | 必須 | 作業フォルダに置かれた設定で動くコード（段1は毎回、段2は外から来たフォルダと前回から変わったもの）。AIツールのプロジェクト設定（`.mcp.json`・`.claude/`・`.codex/`・`.vscode/mcp.json` 等）も、見つけたらパス・sha256・更新時刻を `dev-config-hashes.json` に記録する（次回の差分のため。中身の点検は AGC） | [9節](dev-environment-checks.md#9-作業フォルダに置かれた設定で動くコード) | `01-discovery/dev-environment.md`、`01-discovery/dev-config-hashes.json` | DEV-08 |
| AGC-01 | 1 | AGC | 必須 | 導入済みのAIツール（CLIと生成AIデスクトップアプリ）の洗い出し。製品を限定しない | [共通の制約](agent-config-security.md#共通の制約)、[1. 洗い出す](agent-config-security.md#1-導入済みのaiツールを洗い出す) | `01-discovery/agent-security.md` | SYS-05 |
| AGC-02 | 1 | AGC | 必須 | 各AIツールの点検項目 | [2. 点検項目](agent-config-security.md#2-点検項目) | `01-discovery/agent-security.md` | AGC-01 |
| AGC-03 | 1 | AGC | 条件付き：生成AIデスクトップアプリが導入済み | デスクトップアプリの内部設定 | [3. 内部設定](agent-config-security.md#3-生成aiデスクトップアプリの内部設定) | `01-discovery/agent-security.md` | AGC-02 |
| AGC-04 | 1 | AGC | 必須 | スキル・プラグイン・フック・MCP の中身の走査（`scan_agent_assets.py`）と、走査していないものの確認（プラグインの導入先も走査するので数分かかることがある。ツールの時間制限を長くするか、終わるまで待つ） | [4. 中身の走査](agent-config-security.md#4-中身の走査) | `01-discovery/agent-assets.json`、`01-discovery/agent-security.md` | AGC-03 |
| AGC-05 | 1 | AGC | 必須 | 通信の観察と取得できない範囲の記録、所見の記録 | [5〜7節](agent-config-security.md#5-通信の観察) | `01-discovery/agent-security.md` | AGC-04 |
| INV-01 | 1 | 本体 | 必須 | ローカルの実体の収集（`collect_inventory.py`）。`coverage`・`issues`・`not_covered` を読む | [1. 収集](discovery.md#1-ローカルの実体を収集する) | `01-discovery/inventory.json` | DEV-09、AGC-05 |
| DEV-05 | 1 | 本体 | 必須 | Python の起動時に動くコード（INV-01 の `python_path_hook` を使うので INV-01 の後。DEV の単位が戻ってから書き込む） | [共通の制約](dev-environment-checks.md#共通の制約)、[5節](dev-environment-checks.md#5-python-の起動時に動くコード) | `01-discovery/dev-environment.md` | INV-01 |
| XCK-01 | 1 | 本体 | 必須 | 単位をまたぐ照合: DEV と AGC が互いの結果を使う照合（初期化ファイルの重複の原因（DEV-02）と AGC-04 の `persistence`、AGC-02 の常駐・自己改変と DEV-02・DEV-09）を行い、SYS の結果を使う照合（DEV-07 の HTTP サーバーと SYS-04 の待受、AGC-02 の権限と SYS-02 の付与状況等）が各単位で済んでいるかを確かめる。照合の結果は各単位の出力の該当する検査IDの節に追記する | 各文書の共通の制約、[7節](dev-environment-checks.md#7-ローカルの-http-サーバーとブラウザのリモートデバッグ)、[初期化ファイルの重複](dev-init-files.md)、[2. 点検項目](agent-config-security.md#2-点検項目) | `01-discovery/system-settings.md`・`dev-environment.md`・`agent-security.md` | DEV-05、AGC-05 |
| INV-02 | 1 | 本体 | 必須 | macOS の追加調査（検出した管理元と不足範囲だけ。macOS 以外は対応付け） | [macOSの追加調査](macos-checks.md) | `01-discovery/report.md` | XCK-01 |
| ATU-01 | 1 | 本体 | 必須 | AIクライアントとそれが使うランタイム・MCP・補助ツールの版の調査（AGC-01 の洗い出しを使う。工程1では適用しない。エージェントのシェルでは `rg`・`claude` 等が関数・エイリアスのことがあるので、`type -a`・`whence -a` で種類を見て、実体は `whence -p` や絶対パスで確かめる。zsh の `which -a` は関数の本体を出すので使わない） | [調査](agent-tool-updates.md#調査)、[毎回照合する補助ツール](agent-tool-updates.md#毎回照合する補助ツール) | `01-discovery/report.md` | INV-02 |
| LEN-01 | 1 | 本体 | 条件付き：elan・Lean・lean-lsp-mcp のいずれかが導入済み（`inventory.json` の Lean の記録、`~/.elan`、MCP 設定で判断） | Lean系の検出と照合 | [既定の扱い](lean-updates.md#既定の扱い)、[Lean系の工程1](lean-updates.md#工程1検出と照合)、[未対応範囲](lean-updates.md#未対応範囲) | `01-discovery/report.md` | ATU-01 |
| CMP-01 | 1 | 本体 | 必須 | 公式情報・脆弱性情報との照合（通信できなければ未確認とする）。Python・npm のパッケージは `scripts/osv_query.py` でオフラインに照合する（OSV の全データを毎回新しく `01-discovery/osv-db/` に取得し、このPCの中で照合する。名前・版は外部へ送らない。悪性パッケージの一致は終了コード3で、侵害疑いとして扱う。取得したデータは CLN-06 で削除する） | [2. 照合](discovery.md#2-実行時の更新情報を照合する) | `01-discovery/report.md` | LEN-01 |
| CMP-02 | 1 | 本体 | 必須 | 候補の判定と報告（候補と要確認項目にIDを付けて工程2へ渡す） | [3. 判定](discovery.md#3-候補を判定する)、[4. 報告](discovery.md#4-日本語で報告する) | `01-discovery/report.md` | CMP-01 |
| PRV-01 | 1 | 本体 | 条件付き：同じPCの前回の記録がある（探しても場所が分からないときは対象なしではなく未確認） | 前回の未解消項目の追跡（npm 系の残存指摘を含む） | [5. 前回からの継続確認](discovery.md#5-前回からの継続確認) | `01-discovery/report.md` | CMP-02 |

## 工程2

| ID | 工程 | 単位 | 区分 | 内容 | 手順 | 出力 | 前提 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| APL-01 | 2 | 本体 | 必須 | 全候補・要確認項目の実体・配布元・更新先の確かめ直しと、更新対象の確定 | [工程2の要点](phases.md#工程2全候補の更新を適用検証する)、[1. 確定](apply.md#1-更新対象を確定する) | `02-apply/plan.md` | PRV-01 |
| APL-02 | 2 | 本体 | 必須 | 計画と復元情報の保存 | [2. 計画・復元情報](apply.md#2-計画復元情報を保存する)、[再取得で戻すための記録](run-records.md#再取得で戻すための記録) | `02-apply/plan.md`、`02-apply/rollback-manifest.json` | APL-01 |
| APL-03 | 2 | 本体 | 必須 | 管理元ごとの適用（macOS・アプリ・Homebrew・Node.js、Python・依存、npm 系、AIクライアント、Lean系） | [3. 適用](apply.md#3-管理元ごとに適用する) と、そこから案内される管理元の文書（[platform](platform-updates.md)・[dependency](dependency-updates.md)・[npm](npm-followup.md)・[AIクライアント](agent-tool-updates.md#適用と検証)・[Lean](lean-updates.md#工程2適用)）のうち対象のあるものだけ | `02-apply/results.md` | APL-02 |
| APL-04 | 2 | 本体 | 条件付き：新版があるのに旧版が選ばれている、または利用中で更新・反映が止まった対象がある | 実際に使われる版の切替と、利用者に案内する手順 | [版の切替](agent-tool-updates.md#実際に使われる版の切替)、[利用中で止まったとき](agent-tool-updates.md#利用中で更新や反映が止まったとき) | `02-apply/results.md` | APL-03 |
| APL-05 | 2 | 本体 | 条件付き：工程1で初期化ファイルの重複が見つかり、PCごとの設定で修正が有効（`fix_init_duplicates`。無効なら推奨対応として報告し「対象なし」） | 初期化ファイルの重複の修正と検証 | [初期化ファイルの重複](dev-init-files.md) | `02-apply/results.md` | APL-04 |
| APL-06 | 2 | 本体 | 必須 | 更新後の検証（実体・有効版・動作・元の脆弱性） | [4. 検証](apply.md#4-更新後を検証する) | `02-apply/results.md` | APL-05 |
| APL-07 | 2 | 本体 | 必須 | 全候補に結果を一つずつ割り当てて報告する | [5. 報告](apply.md#5-全件の結果を報告する) | `02-apply/results.md`、`run.md` | APL-06 |

## 工程3

| ID | 工程 | 単位 | 区分 | 内容 | 手順 | 出力 | 前提 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CLN-01 | 3 | 本体 | 必須 | 工程2の結果と現在の状態から削除の範囲を確かめる | [工程3の要点](phases.md#工程3検証済み対象の不要物を削除検証する)、[1. 確認](cleanup.md#1-更新結果と削除範囲を確認する) | `03-cleanup/plan.md` | APL-07 |
| CLN-02 | 3 | 本体 | 必須 | 不要物と保護対象を分ける（管理元別の整理、Lean系の後片付け。工程2で作った初期化ファイルの写しも、[初期化ファイルの重複](dev-init-files.md)の定めに従って候補に含める） | [2. 分ける](cleanup.md#2-不要物と保護対象を分ける)、[管理元別の整理](cleanup-methods.md)、[Lean系](lean-updates.md#工程3後片付け) | `03-cleanup/plan.md` | CLN-01 |
| CLN-03 | 3 | 本体 | 必須 | 削除台帳を作って共有する | [3. 削除台帳](cleanup.md#3-削除台帳を作る) | `03-cleanup/plan.md`、`03-cleanup/manifest.json` | CLN-02 |
| CLN-04 | 3 | 本体 | 必須 | 計画にある不要物を削除する | [4. 削除](cleanup.md#4-計画にある不要物を削除する) | `03-cleanup/manifest.json` | CLN-03 |
| CLN-05 | 3 | 本体 | 必須 | 削除後の検証と容量の実測、報告 | [5. 検証](cleanup.md#5-削除後を検証して報告する) | `03-cleanup/results.md` | CLN-04 |
| CLN-06 | 全体 | 本体 | 必須 | このスキルが照合用に取得した OSV の全データ（`01-discovery/osv-db/`）を削除し、消えたことを確かめる。「削除しない」等で工程3を行わない場合も、最終報告の前に行う（利用者の環境ではなく、次回も新しいデータで照合するための一時データ） | [照合用データの削除](cleanup.md#6-照合用データの削除) | `03-cleanup/results.md`（工程3を行わないときは `run.md`） | CMP-01 |

## 最終報告

| ID | 工程 | 単位 | 区分 | 内容 | 手順 | 出力 | 前提 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| RPT-01 | 全体 | 本体 | 必須 | `run_state.py verify --before-report` で全検査IDの終了を確かめ、候補・削除候補の対応を照合して最終報告を書く | [最終報告](phases.md#最終報告) | `report.md` | PRV-01、APL-07、CLN-05、CLN-06 |
| RPT-02 | 全体 | 本体 | 必須 | `run.md` の最終状態と、保存先の `作業ログ.md`（あれば）への1行の追記 | [保存先と前回の記録](run-records.md#保存先と前回の記録) | `run.md` | RPT-01 |
