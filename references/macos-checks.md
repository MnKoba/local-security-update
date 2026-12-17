# macOSの追加調査

この手順は収集後の不足補完とオンライン照合用。コマンドは実在するバイナリとその `--help` を確認して使い、1コマンドに時間制限を設ける。非0の終了コードはstderrとJSONを確認し、「検出あり」と「監査失敗」を区別する。失敗した同一コマンドを繰り返さず、公開情報への切替または未確認として報告する。

## OS・カーネル・Apple配布コンポーネント

- `sw_vers` の製品版とビルド、`uname -r` の稼働カーネルをセットで扱う。マシン名・シリアル番号は不要。
- オンライン照合では `/usr/sbin/softwareupdate --list` で当該Macに提供される更新を確認できる。これはインストールを指定しない照会だが、OS側のカタログキャッシュやログは更新され得る。厳密なオフライン／無書込み指定なら実行しない。管理者権限や対話操作が必要になれば未確認として残す。
- [Apple security releases](https://support.apple.com/en-us/100100) から対象系列の個別告知へ進む。Safari、WebKit、カーネルも対象。バックグラウンドセキュリティ改善の告知が当該Macに該当する場合は、[改善の版と反映状態](platform-updates.md#バックグラウンドセキュリティ改善の確認)も照合する。ダウンロード可能な最新OSだけを根拠に現行系列の修正有無を断定しない。
- OS同梱のOpenSSL互換ライブラリ、libxml等は版表示だけでupstreamのCVEに結び付けない。Appleのバックポートと当該ビルドへの適用を確認する。
- Command Line Tools、Xcode、ドライバ・システム拡張は必要に応じて `pkgutil --pkg-info`、`xcode-select -p`、`systemextensionsctl list` 等で補足する。pkg receiptは過去の導入記録の場合があるので実体も確認する。macOSのカーネルはOS更新経路で扱い、単独で置換しない。

## アプリ・ブラウザ

- `/Applications`、`~/Applications`、`/System/Applications` の収集は浅い探索。別ボリューム、深いサブフォルダ、アプリ内に同梱された全ライブラリまでは含まれない。必要な場所を `--app-root` で追加する。
- Bundle ID、表示版、ビルド番号、配置パスで照合する。Cask、App Store、ベンダー配布、OS同梱を区別する。App Store receiptの存在だけでは現在の配布状況や更新可能版を確定できない。
- ブラウザ、PDF閲覧、Office、通信・遠隔接続等は公式のセキュリティ告知を優先確認する。起動や「更新を確認」操作が自動更新を開始し得るアプリは、まず公開リリース情報で照合する。
- `mas` が既にあり、アカウント情報を露出せず照会できるときだけ `mas outdated` 等を使う。未導入・未ログインでも調査を止めず、該当範囲を未確認とする。
- ブラウザ拡張、エディタ拡張、各アプリのプラグインは別の更新対象。標準収集に含まれないので、依頼された範囲や検出した利用環境に応じて一覧のみ補足する。履歴、Cookie、ログイン情報、プロファイル一式は読み取らない。

## Homebrew

- `/opt/homebrew` と `/usr/local` は別管理。標準収集はCellarの `INSTALL_RECEIPT.json` とCaskroomの配置記録を読み、brew自体は起動しない。古いkegやCask記録が残り得るので、現在利用中の実体と分けて扱う。
- 必要なら実際のbrew絶対パスで `list --versions`、`list --pinned`、`tap` を確認する。呼出しプロセスだけに `HOMEBREW_NO_AUTO_UPDATE=1`、`HOMEBREW_NO_ANALYTICS=1` を設定する。プロファイルファイルは変更しない。
- `brew outdated --json=v2 --greedy` は候補抽出用。自動更新型Cask等も含めて確認し、アプリ実体の版と突き合わせる。古いメタデータに対する0件は最新である証拠にならない。既存brewがオプションに対応していることを確認する。
- この調査では `brew update/upgrade/install/cleanup` を実行しない。公式core/caskは [Homebrew Formulae](https://formulae.brew.sh/) の現行情報とupstreamのセキュリティ告知を参照できる。独自tapはその配布元と信頼状態を確認する。信頼の変更、pin解除、Gatekeeper回避はしない。
- 公式仕様：[Homebrew manpage](https://docs.brew.sh/Manpage)。オンライン照会はキャッシュ書込みを伴う場合がある。厳密な無書込み指定では公開Webの参照だけに留める。

## curl・libcurl

- 標準版 `/usr/bin/curl`、Homebrew版、PATH上の手動導入版、明示された追加パスを別対象として確認する。Homebrewのcurlはkeg-only配置の場合があるので、PATHだけで不存在を判断しない。Cellarの記録から旧版も確認し、実行ファイルのリンク先と対応させる。同じ実体を指す複数のリンクはパスを残して対応付け、対象件数の重複を避ける。
- 収集スクリプトはcurlを起動せず、実行ファイルのパスとリンク先を記録する。信頼できるOS・配布元の実体と確認した後、各絶対パスで `curl -q --version` に相当する版照会を行う。`-q` を最初のオプションに置いて既定の設定ファイルの読込みを避け、URLを渡さず、時間制限付きでstdout・stderr・終了コードを保存する。手動導入版の出所が不明なら、むやみに起動せず要確認にする。
- 版照会ではcurl本体、libcurl、TLSバックエンド、対応プロトコル・機能を分けて記録する。実行不能、タイムアウト、版不明を候補なしとしない。`curl-config` などの付属ツールや別アプリのlibcurlが、調査したcurlと同じ実体だとは仮定しない。
- macOS標準版は、OSの版・ビルドと [Appleのセキュリティ告知](https://support.apple.com/en-us/100100) のcurl関連修正を照合する。表示上のupstream版だけで脆弱性を確定せず、Apple側の修正・バックポートを確認する。更新経路はOS更新で、Homebrew版の導入によって標準版が修正されたとは扱わない。
- Homebrew版は実際のformulaと [公式formula情報](https://formulae.brew.sh/formula/curl)、[curlの公式セキュリティ情報](https://curl.se/docs/security.html) の個別告知を照合する。手動導入版は実際の配布元の修正版とサポート状況も確認する。libcurlの問題は影響する版・機能・利用条件を見て判定し、別アプリに組み込まれたlibcurlはそのアプリの更新対象として別管理する。
- PATH外の独自インストール先が分かった場合は `--curl-path` で追加する。ホーム全体の無制限探索は行わず、未指定の配置やアプリ同梱libcurlの未確認範囲を報告する。調査中にcurlの更新・置換・PATH変更は行わない。

コマンドの仕様：[curl man page](https://curl.se/docs/manpage.html)。最新版番号やCVE一覧はスキルへ固定せず、実行時に公式情報で確認する。

## Python本体とライブラリ

- 本体の管理元（Homebrew、uv、conda、python.org等）、venv、追加のsite-packagesを別管理する。標準収集は既知のvenv配置とメタデータだけを読み、他のPythonは起動しない。PATH上の候補やuv管理runtimeは検出後に版と更新経路を補足する。
- 対象PCに共有環境とは別の専用site-packagesがある場合、管理資料から実際のパスを確認して独立に収集する。古いメモの版や件数は使わない。共有環境のREADME、現行requirements、ロックファイル、独自wheelの記録から制約を確認する。認証付きURLは出力しない。
- condaの検出時は、該当prefixの `conda-meta/*.json` から管理パッケージを補足する。condaの版とPyPIの同名版を同一視しない。別venvを調査するためにその環境のPythonを起動する必要はない。
- condaの新版を照合する前に、パッケージ一覧のキャッシュの鮮度を確かめる（[照合前のメタデータの確認](discovery.md#2-実行時の更新情報を照合する)）。
  - キャッシュは `<pkgs_dirs>/cache/*.json` と `*.info.json`（`conda info` の package cache の下）。`*.info.json` の `url` でチャネルと subdir を対応付け、`*.json` 本体の更新時刻と `mod`（Last-Modified）・`etag` を記録する。`refresh_ns` だけが新しく、本体の更新時刻や `mod` が古い・空のままなら、取り直しが効いていない。
  - 配布元の一覧の公開時刻を `curl -sSI https://repo.anaconda.com/pkgs/main/<subdir>/repodata.json` の `Last-Modified` で確かめる（ヘッダーだけ。本体は取得しない）。キャッシュが大幅に古ければ、`conda clean --index-cache --dry-run --json` で範囲が `<pkgs_dirs>/cache` だけであることを確かめてから `conda clean --index-cache --yes` で取り直し、もう一度更新時刻を比べる。
  - `conda search` の表示は版の数値順ではない（`3.14.10` が `3.14.9` より前に並ぶ）。末尾の行を最新版と読まない。`'python>=3.14,<3.15'` のように範囲で絞り、`--json` で版を数値として比べる。全体の候補は `conda update -p PREFIX --all --dry-run --json` の LINK・UNLINK で確かめる（dry-run でもキャッシュへの書込みはある）。
- Homebrew も同じく、`brew outdated` の0件は古いメタデータでも出る。直近の `brew update` の時刻が分からなければ、[公式formula情報](https://formulae.brew.sh/)の版と照らす。
- 既存の `pip-audit` が使える場合は、公開PyPIパッケージに限定した環境別の `name==version` 一覧をインベントリから調査フォルダに作成する。URL、editable、ローカル版、私有パッケージ、配布元不明は自動送信せず要確認に分ける。元のrequirementsをそのまま送らない。
- 調査用ファイルが完全に版固定されていることを確認し、共有Pythonで `-m pip_audit --no-deps --disable-pip -r PUBLIC_PACKAGES.txt --format json` を実行する。オプションがない旧版なら自動更新せず公開アドバイザリ照合へ切り替える。`--fix` は付けない。サービスへ送るのはパッケージ名と版。JSON・stderr・終了コードを保存する。終了コード1だけでは脆弱性件数を断定せずJSONの内容を確認する。
- 収集結果の `python_path_hook`（`.pth`）で `executes_code` が真のものは、[Pythonの起動時に動くコード](dev-environment-checks.md#5-python-の起動時に動くコード)で所有者を確かめる。
- 新版候補と脆弱性判定は別々に照合する。pipの一括更新や依存関係の解決は不要。ネイティブ同梱ライブラリのCVEはPythonパッケージの監査だけでは網羅されない。
- 公式仕様：[pip-audit](https://github.com/pypa/pip-audit)。ツールがない場合は未実施範囲を明記し、依存追加で共有環境を変更しない。

## Node.js・プロジェクト依存・その他の実行環境

- nvm配下の複数Node.jsとHomebrew版を別対象にする。PATH上のnodeだけでは旧版の残存を検出できない。標準収集はnvmの各版のディレクトリ、代表的なグローバルnode_modulesとpackage.jsonを読む。バージョン管理ツールのcustom root、pnpm、Volta、asdf、mise等は検出に応じて補足する。
- プロジェクト全体の依存調査は指定されたプロジェクトで行う。待受点検で検出した開発サーバーについては、[稼働中の版と公開範囲](dev-environment-checks.md#開発サーバーの版と公開範囲)を個別に確認する。package-lock.json、pnpm-lock.yaml、yarn.lock、uv.lock、requirements、Cargo.lock、go.mod/go.sum、Gemfile.lock等を確認し、マニフェストの要求版・lockの解決版・実インストール版を区別する。lockだけなら実インストール未確認と書く。
- 既存npmで `npm audit --json --ignore-scripts` を使うときは、送信先レジストリと送信される依存情報を確認する。私有パッケージを含む全依存ツリーの送信はそのまま実行しない。lockがなければ作成しない。`npm audit fix` や `--force` は使わない。グローバルパッケージはプロジェクト監査で網羅できると仮定しない。
- npx のキャッシュとグローバルの配置は、[既知の侵害パッケージとの照合](dev-environment-checks.md#6-既知の侵害パッケージとの照合)の対象にも含める。
- 公式仕様：[npm audit](https://docs.npmjs.com/cli/v11/commands/npm-audit/)。異常終了と脆弱性検出による非0終了をJSONで区別する。
- Java、Ruby、Rust、Go、uv管理Python、Docker本体やコンテナ内OS、VM内OSも別対象。検出された管理元・利用範囲に合わせて公式情報を照合する。標準収集で内部依存まで調査したとは報告しない。停止中のコンテナやVMを起動しない。

## 根拠と照合の補助

- [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)：悪用確認を調べる。掲載がないことを安全の根拠にしない。
- [OSV](https://osv.dev/)・[GitHub Advisory Database](https://github.com/advisories)：ecosystem、package、影響範囲、修正版を確認する。名前だけの一致は確定所見にしない。
- スキルに最新の版番号・CVE一覧を埋め込まず、実行ごとに確認日時付きの報告へ保存する。
