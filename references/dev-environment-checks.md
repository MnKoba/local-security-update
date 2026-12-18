# 開発環境とサプライチェーンの点検

工程1で、[システム設定と共通セキュリティ点検](system-security-checks.md)に続けて行う。AIエージェントは利用者と同じ権限で動くので、開発ツールの認証ファイル、PATH、シェルとターミナルの設定、パッケージの取得元、起動時に動くコード、作業フォルダに置かれた設定は、そのまま持ち出し・すり替え・常駐の経路になる。2025年には、悪性パッケージがPC上のAI CLIを確認を省くモードで起動して鍵を探させる事例（Nx の侵害）や、npm で自己増殖するワーム（Shai-Hulud）が出た。

結果は `01-discovery/dev-environment.md` に、所見ID `DV-xx` を付けて保存する。確認状態・対応状態・前回との対応付けは[システム設定の所見の記録](system-security-checks.md#所見の記録と次回への引継ぎ)と同じ扱いにする。

点検する項目が多いので、次の頻度で行う。「導入済みのときだけ」の対象は、未導入なら「対象なし」と1行で記録する。

| 頻度 | 対象 |
| --- | --- |
| 毎回・全件 | 1節、2節の PATH・初期化ファイル・重複・フォルダに入ると動くコード・履歴ファイル、3節、4節の全体設定、5節、6節、7節、8節、9節の段1 |
| 毎回・前回から変わったものだけ読む | 2節のプラグイン管理とターミナルアプリ、9節の段2 |
| 導入済みのときだけ | 9節のエディタ（JetBrains・vim・Emacs）と、ツールごとの行（Yarn・pnpm・Bun・Cargo・Gradle・Maven・pytest・LaTeX・Lean・R） |

「前回から変わったもの」は、`01-discovery/dev-config-hashes.json` にパス・sha256・更新時刻を記録し、同じPCの前回の記録と比べて決める。前回の記録がない初回は、全件のハッシュを基準として記録する。9節では、初回は (a)（内容の条件）と (b)（外から来たフォルダ）で判定し、(c)（前回からの変化）は2回目から使う。初回の段2は、外から来たフォルダのものだけ中身を読み、他はハッシュの記録だけにする。`dev-environment.md` の本文には要確認・兆候あり・未確認の所見だけを書き、説明可能としたものは種類ごとの件数にまとめ、個別のパスは JSON に置く。

## 共通の制約

- 読み取りだけで行う。設定に書かれたコマンド、フック、`eval` されるスクリプトを点検のために実行しない。外部への接続試験はしない。
- **点検対象の設定が効く形でツールを動かさない**。設定はファイルとして読むのを基本とする。次の操作は、この文書で点検する設定そのものを動かすので行わない。
  - 初期化ファイルの効果を調べる目的で、ログインシェル・対話シェル（`zsh -l`、`zsh -i` 等）を起動する（[2節](#path-と同名の実行ファイル)の例外を除く）。なお、エージェントがコマンドを実行するたびに、非対話のシェルとして `~/.zshenv` 等が読まれるのは避けられない。その旨を `dev-environment.md` に記録する
  - プロジェクトのフォルダをエディタやIDEで開く
  - 点検対象のフォルダをカレントにしてコマンドを動かす。特にリポジトリの中で `git status` 等の git の操作をしない（全体設定は3節、リポジトリの設定は[9節](#リポジトリの-git-設定)の方法で読む）
  - ビルド・テスト・パッケージ管理・監査のコマンド（`yarn`、`pnpm install`、`npm audit`、`pytest`、`latexmk`、`lake` 等）を、プロジェクトのフォルダで実行する。他の文書がこの種のコマンドを指示している場合（[macOSの追加調査](macos-checks.md#nodejsプロジェクト依存その他の実行環境)の監査等）は、そのフォルダの9節の確認を先に済ませ、要確認の設定がなければ行う
- **許される照会**　次の4条件をすべて満たすコマンドは、読み取りの照会として使ってよい。この文書に出てくる `git --no-pager config --file`、`kpsewhich -var-value`、`ssh-add -l`、`crontab -l`、`atq`、`dscl . -read`、`launchctl getenv`、`defaults read`、`codesign --verify` はこれに当たる。列挙にないコマンドは4条件で判断し、判断できなければ使わない。
  1. 設定を値として読むだけで、そこに書かれたコマンド・フック・初期化コードを起動しない
  2. 点検対象のフォルダをカレントにしない
  3. 状態を書き換えず、ネットワークに出ない
  4. 管理者権限が要るもの（`sudo` 付きの読み取りを含む。sudo の認証の記憶が更新されるので状態の変化に当たる）は、利用者の許可がある場合だけ使い、許可がなければ未確認とする
- **作業フォルダの探索範囲**　1節の「プロジェクト」と9節では、実行プロジェクト、利用者が指定したフォルダ、同期フォルダ（iCloud・Dropbox・OneDrive 等）の根を起点に、既定では4階層までを探す。深さを変えたら記録する（前回と範囲が違うと差分を比べられない）。
  - 除くもの：`node_modules`、仮想環境、ビルド出力。`.git` の中は `config` と `hooks/` だけを読み、それ以外はたどらない。worktree やサブモジュールで `.git` がファイルの場合は、その `gitdir:` の指す先の `config` と `hooks/` を読む
  - 同期フォルダの未ダウンロードのファイル（iCloud の実体のないファイル等）は、中身を読むとダウンロードが始まるので、名前で見つけるだけにして読まず、未確認とする
  - 起点・深さ・除外・見つけた件数・読んだ件数を記録し、ホーム全体を網羅したとは書かない
  - 深さは、起点の直下を1階層目とするファイル・フォルダの深さで数える（`find 起点 -maxdepth 4` で見つかる範囲）
- 認証ファイルは、存在・所有者・パーミッション・平文か資格情報ストアか・キー名だけを記録し、値を読まず記録もしない。URLはホスト名だけを残し、利用者名・トークン・クエリを落とす。
- シェルの履歴（`~/.zsh_history`、`~/.zsh_sessions/` 等）の内容は読まない。置き場所と権限は[2節](#履歴ファイル)で確かめる。利用者が求めた場合だけ、トークン形式に一致する行の件数を数え、内容は記録しない。
- 設定の変更・鍵の失効・パッケージの削除は推奨にとどめ、明示的な許可がある項目だけ工程2で扱う。例外は[初期化ファイルの重複](dev-init-files.md#初期化ファイルの重複の調査と修正)で、利用者の指示により工程2で修正する。侵害が疑われる所見は[侵害疑い時の対応](system-security-checks.md#侵害疑い時の対応)を優先する。

## 1. 開発ツールの認証ファイル

AIツール以外の開発ツールが置く認証ファイルを確かめる。AIツール自身の設定の秘密情報は[AIエージェント構成の点検](agent-config-security.md#2-点検項目)で扱う。

| 対象（macOSの例） | 確認する内容 |
| --- | --- |
| git | `~/.git-credentials`（`credential.helper store` の平文保存）、`credential.helper` の種類（osxkeychain 等の資格情報ストアか） |
| GitHub CLI | `~/.config/gh/hosts.yml` に `oauth_token` が平文で書かれているか（キーチェーン保存なら書かれない） |
| npm・Yarn・pnpm | `~/.npmrc`・プロジェクトの `.npmrc` の `_authToken`・`_auth`、`.yarnrc.yml` の `npmAuthToken` |
| Python | `~/.pypirc` の password・token、pip・uv の設定にある認証付きの index URL |
| 汎用 | `~/.netrc` |
| コンテナ | `~/.docker/config.json` の `auths` に `auth` 値があるか（`credsStore` で資格情報ストアを使っていれば値はない） |
| クラウド | `~/.aws/credentials` の固定キー（SSO・一時認証との別）、`~/.config/gcloud`、`~/.azure`、`~/.kube/config` のトークン・クライアント証明書、`~/.terraform.d/credentials.tfrc.json` |
| プロジェクト | [作業フォルダの探索範囲](#共通の制約)の `.env`・`*.pem`・`*.p12` |

- パーミッションが本人だけ（600）でないもの、同期フォルダ（iCloud・Dropbox・OneDrive 等）の中にあるもの、平文で置かれているものを要確認とする。資格情報ストアへの移行を推奨する。
- 使っていないツールの鍵は、ファイルを消しても提供元では有効なままである。[提供元での失効](agent-config-security.md#7-記録と対応)の手順で失効の候補にする。

## 2. PATH・シェルの初期化・ターミナル

本人や悪性パッケージが書き込める場所が PATH の前にあると、同じ名前の偽の `git`・`ssh`・`sudo` を置くだけで呼び出し先が入れ替わる。シェルの初期化ファイル、プロンプト、ターミナルアプリの設定に書かれたコードは、ターミナルを開くたび・フォルダを移るたびに利用者の権限で動き、その中で起動するAI CLIにも環境が引き継がれる。特に `~/.zshenv` と `BASH_ENV` の参照先は非対話のシェルでも読まれるので、AI CLI がコマンドを1回実行するたびに動く。どれも重要度は高い。点検の頻度と、sha256 による差分の扱いは[冒頭の表](#開発環境とサプライチェーンの点検)に従う。

### PATH と同名の実行ファイル

- **PATH の順序と書込み権限**　現在のプロセスの PATH と、`/etc/paths`・`/etc/paths.d/*`・初期化ファイルの PATH の記述を読んで記録する。新しいログインシェルの起動は初期化ファイルを実行するので、[共通の制約](#共通の制約)の例外として利用者の許可がある場合だけ行い、侵害が疑われる場合は行わない（`zsh -lc` は `.zshrc` を読まないので、得られる値も完全ではない）。`/usr/bin`・`/bin`・`/usr/sbin`・`/sbin` より前にあるフォルダごとに、所有者、本人以外の書込み権限、存在するか（存在しないフォルダは誰かが作れる）を確かめる。`/opt/homebrew/bin`・`~/.local/bin`・バージョン管理ツールの shims のように、管理元が分かる本人所有のフォルダは説明可能として記録する。所見にするのは、他人が書き込めるフォルダ、存在しないフォルダ、相対パス（`.`、空の要素）、次項の同名の実体である。
- **同名の実行ファイル**　`/usr/bin`・`/bin`・`/usr/sbin`・`/sbin` より前のフォルダにあり、それらの中のコマンドと同じ名前の実体を全件列挙し、それぞれの管理元を確かめる。Homebrew の `curl`・`git` のように管理元が分かる新しい版は説明可能とする。特に `sudo`、`ssh`・`ssh-add`、`git`、`gh`、`curl`、`sh`・`bash`・`zsh`・`env`、`python`・`python3`・`pip`・`uv`、`node`・`npm`・`npx`、`brew`、`docker`、`gpg`、`security`、`osascript`、`open` を重点的に確かめる。
- **読み込み・起動を変える環境変数**　初期化ファイルと、GUIアプリにも効く `launchctl getenv <名前>`（一覧は取れないので名前ごとに照会する）で、次の変数が設定されていないか確かめる。変数名と参照先のパス・ホスト名だけを記録する。
  - 読み込みの差し替え：`DYLD_INSERT_LIBRARIES`・`DYLD_LIBRARY_PATH`・`DYLD_FRAMEWORK_PATH`、`NODE_OPTIONS`（`--require`・`--import`）・`NODE_PATH`、`PYTHONSTARTUP`・`PYTHONPATH`、`PERL5OPT`・`PERL5LIB`、`RUBYOPT`・`RUBYLIB`、`BASH_ENV`・`ENV`、`ZDOTDIR`
  - 実行するコマンドの差し替え：`GIT_SSH_COMMAND`・`GIT_CONFIG_GLOBAL`・`GIT_ASKPASS`・`SSH_ASKPASS`・`SUDO_ASKPASS`、`EDITOR`・`VISUAL`・`PAGER`・`GIT_PAGER`・`LESSOPEN`
  - TLS の検証と通信の中継：`HTTP_PROXY`・`HTTPS_PROXY`・`ALL_PROXY`、`NODE_TLS_REJECT_UNAUTHORIZED`・`NODE_EXTRA_CA_CERTS`、`SSL_CERT_FILE`・`REQUESTS_CA_BUNDLE`・`CURL_CA_BUNDLE`、`GIT_SSL_NO_VERIFY`。同じ観点で `~/.curlrc`・`~/.wgetrc` の検証の無効化（`-k`・`insecure`、`check_certificate = off`）と中継の設定も読む
  - AI API の送信先：`ANTHROPIC_BASE_URL`・`OPENAI_BASE_URL` 等。公式以外のホストを指していれば、会話と鍵の送信先が変わるので要確認とする

### シェルの初期化ファイル

- **読み込まれるファイルの全体**　利用者側のファイルだけでなく、システム全体のファイルと終了時のファイルも対象にする。zsh は `/etc/zshenv`・`~/.zshenv`、ログインシェルでは `/etc/zprofile`・`~/.zprofile`、対話シェルでは `/etc/zshrc`・`~/.zshrc`、ログインシェルでは続けて `/etc/zlogin`・`~/.zlogin` を読み、終了時に `~/.zlogout`・`/etc/zlogout` を読む。`ZDOTDIR` が設定されていれば、利用者側のファイルはその下から読まれる。macOS の `/etc/zshrc` はさらに `/etc/zshrc_$TERM_PROGRAM`（例：`/etc/zshrc_Apple_Terminal`）を読む。bash は `/etc/profile`・`/etc/bashrc`・`~/.bash_profile`・`~/.bash_login`・`~/.profile`・`~/.bashrc`・`~/.bash_logout`（macOS の `/etc/bashrc` はさらに `/etc/bashrc_$TERM_PROGRAM` を読む）、readline の `~/.inputrc`。fish（`~/.config/fish/config.fish`・`conf.d/`・`functions/`）、nushell 等の他のシェルが導入されていれば、その初期化ファイルも含める。これらと、そこから `source`・`.` される先をすべて読む。読み込みの順と条件は、導入版の `man zsh`（STARTUP/SHUTDOWN FILES）と `man bash`（INVOCATION）で確かめる。
- **コンパイル済みファイル**　zsh は `~/.zshrc.zwc` のようなコンパイル済みファイルが元のファイルより新しければ、そちらを実行する。元のファイルだけを読むと見逃すので、`*.zwc` の有無と更新時刻の前後を確かめ、元より新しいものを要確認とする。
- **所有者と書込み権限**　利用者側のファイルは本人の所有で、他人が書き込めないこと。`/etc` のファイルは root の所有で、本人も他人も書き込めないこと。OS が置いた内容に後から加わった行（PATH の追加、`source`、外部取得、`eval`）を要確認とする。比較の基準が取れなければ、各行の目的を説明できるかで判定する。
- **エイリアスと関数**　上記のファイルで、`sudo`・`ssh`・`git` 等を上書きするエイリアスや関数がないか。`curl … | sh` や外部取得したコードの `eval` も確かめる（`eval "$(brew shellenv)"` のような公式の初期化は、呼ばれる実体のパスを確かめて説明可能とする）。
- **ログインシェル**　`dscl . -read /Users/<利用者名> UserShell` の値と `/etc/shells` の一覧に、想定外のシェルやラッパーがないか。
- **プラグイン管理**　oh-my-zsh（`$ZSH`・`$ZSH_CUSTOM`）、zinit、antidote、zplug、prezto、sheldon、bash-it 等が外部から取得して読み込むプラグイン・テーマについて、取得元のホストとリポジトリ名、版（コミット・タグ）の固定の有無、自動更新の設定（oh-my-zsh の `zstyle ':omz:update' mode` 等）、置き場所の所有者・書込み権限を記録する。版を固定せず自動で更新するもの、出所を説明できないものを要確認とする。点検のために更新・取得を実行しない。
- **補完と関数の読み込み先**　`fpath` のフォルダ（Homebrew の `share/zsh/site-functions`、プラグイン管理の置き場所等）が本人以外から書き込めないか（zsh の `compaudit` と同じ観点）。補完の関数はタブを押すたびに読み込まれて動く。この検査を止める設定（`compinit -u`、oh-my-zsh の `ZSH_DISABLE_COMPFIX=true`）も要確認とする。
- **プロンプトと実行前後のフック**　zsh の `precmd`・`preexec`・`chpwd`（`add-zsh-hook` で登録されたものを含む）と `TRAP*` 関数、bash の `PROMPT_COMMAND` と `trap … DEBUG`、プロンプトツール（starship の `custom` モジュール、powerlevel10k 等）が実行するコマンドを確かめる。**プロンプトが現在のフォルダで git を呼ぶ設定**は、展開したアーカイブや受け取ったフォルダに入っただけで、その中の `.git/config` に書かれたコマンド（`core.fsmonitor` 等）を動かし得る。本人が所有するフォルダは3節の `safe.directory` の保護を受けないので、この経路があることを所見に残す（リポジトリの設定の読み方は[9節](#リポジトリの-git-設定)）。

### 初期化ファイルの重複の調査と修正

[初期化ファイルの重複の調査と修正](dev-init-files.md#初期化ファイルの重複の調査と修正)に従う（工程1で調査、工程2で修正）。

### フォルダに入ると動くコード

- **direnv・mise・autoenv 等**　次の設定を確かめる。
  - direnv：`.envrc`、許可済みの一覧（`~/.local/share/direnv/allow` の各ファイルが示すパス）、`~/.config/direnv/direnv.toml` の `[whitelist]` の `prefix`・`exact`（配下のフォルダを確認なしで信頼する設定）、`~/.config/direnv/direnvrc`
  - mise：信頼済みの設定（`trusted_config_paths`、環境変数 `MISE_TRUSTED_CONFIG_PATHS`・`MISE_YES`）と `mise.toml` の `[env]`（`_.source` 等）・`[hooks]`
  - oh-my-zsh の `dotenv` プラグイン（フォルダに入ると `.env` を読み込む。`ZSH_DOTENV_PROMPT=false` なら確認しない）、autoenv の `.env`、asdf 等のフォルダ単位の設定
  - conda の環境の `etc/conda/activate.d/*.sh` と、venv の `bin/activate` への後からの書き加え（環境を有効にするたびに動く）

  許可・信頼の対象にホーム全体、`~/Downloads`、一時フォルダ、同期フォルダの根が含まれていれば要確認とする（外から来たフォルダのコードが確認なしで動く）。読み込まれるファイルは中身を読むだけで実行せず、秘密情報を含み得るので変数名だけを記録する。

### 履歴ファイル

- **置き場所と権限**　`HISTFILE`（未設定なら既定の `~/.zsh_history`・`~/.bash_history`）と、macOS のターミナルがウインドウごとに保存する `~/.zsh_sessions/`・`~/.bash_sessions/` について、所有者、パーミッション（本人だけ）、同期フォルダ・共有フォルダの中にないかを確かめる。内容は読まない（[共通の制約](#共通の制約)）。推奨対応として、鍵をコマンド行に直接書かない使い方（資格情報ストア、環境変数の読み込み）と、zsh の `HIST_IGNORE_SPACE` 等を挙げる。

### ターミナルアプリ

設定は plist・設定ファイルを読み取り、アプリは起動しない。設定名は導入版の公式資料で確かめる。

| アプリ | 確認する内容 |
| --- | --- |
| Terminal.app | 「安全なキーボード入力」（`com.apple.Terminal` の `SecureKeyboardEntry`。無効なら推奨対応に挙げる）、プロファイルの起動時に実行するコマンド |
| iTerm2 | トリガー（`Run Command`・`Run Coprocess` 等、画面の文字列に反応してコマンドを動かす動作）、Python API の有効化、`~/Library/Application Support/iTerm2/Scripts/AutoLaunch` の自動起動スクリプト、プロファイルの起動コマンド・起動時に送る文字列、Dynamic Profiles（`~/Library/Application Support/iTerm2/DynamicProfiles`。ファイルを置くだけでプロファイルが増える）、シェル統合スクリプトの取得元、安全なキーボード入力 |
| Ghostty・WezTerm・kitty・Alacritty・Warp 等 | 設定ファイル（`~/.config/ghostty/config`、`~/.wezterm.lua`（Lua のコードとして実行される）、`~/.config/kitty/kitty.conf`、`~/.config/alacritty/` 等）の起動コマンドと環境変数。kitty の `allow_remote_control`・`listen_on`、WezTerm の多重化サーバー等、外部から端末を操作できる設定 |
| tmux・screen | `~/.tmux.conf`・`~/.config/tmux/tmux.conf` の `run-shell`・`if-shell`、TPM 等で取得するプラグインの取得元と版の固定、ソケットのフォルダの権限 |
| エディタの統合ターミナル | VS Code・Cursor 等の利用者設定の `terminal.integrated.env.*`・`terminal.integrated.profiles.*`・`terminal.integrated.automationProfile.*`。ワークスペース側の設定（`.vscode/settings.json`）による上書きは[9節](#エディタのワークスペース)で扱う |

- 外部から端末を操作できる設定（iTerm2 の Python API、kitty のリモート操作、多重化サーバー）が有効なら、ソケット・ポートの待受と権限を確かめて要確認とする。端末を操作できる者は、その中のAI CLIも操作できる。
- 端末に表示された文字列（エスケープシーケンス）からクリップボードを読み書きさせる設定（iTerm2 のクリップボードへのアクセスの許可、kitty の `clipboard_control`、tmux の `set-clipboard`）を確かめる。AI CLI が外部由来の文字列を表示する場面で、クリップボードの中身を読まれたり書き換えられたりする経路になる。
- AI CLI を動かすターミナルへの強い権限（フルディスクアクセス、アクセシビリティ、オートメーション、画面収録）は[AIエージェント構成の点検](agent-config-security.md#2-点検項目)で扱う。

## 3. git の全体設定

リポジトリの外（例：`/`）で、`git --no-pager config --global --list --show-origin --includes` と、同じ形の `--system` を読む。出力は画面（エージェントの文脈）に出さずに本人だけが読めるファイルへ書き、値に認証情報が含まれ得る項目（`url.*.insteadof`、`http.*.extraheader`、`credential.*`、名前に token・password・secret・key を含む項目、認証付きURL）の値を伏せた写しを作って、その写しだけを読む。元の出力は確認後に削除する。

- `--no-pager` を付ける。付けないと、出力の表示に `core.pager` の設定が使われ、下の表で点検する設定を自分で動かすことがある。
- `--includes` を付ける。`--global`・`--system`・`--file` を指定すると、既定では `include.path` の読み込み先が展開されない。`includeIf` の条件付きの読み込み先は、条件に合うリポジトリの外では展開されないので、読み込み先のファイルを別にテキストで読む。
- `--system` の参照先は git の実体ごとに違う（Apple の git と Homebrew の git 等）。PATH 上の git の実体ごとに読む。

| 項目 | 要確認とする場合（と説明可能な例） |
| --- | --- |
| `core.hooksPath` | 全リポジトリでそのフォルダのフックが動く。フォルダの中身と書込み権限を確かめる |
| `core.fsmonitor` | 値がコマンドのパスなら、git の操作のたびにそのコマンドが動く。値が `true`・`false` なら git 内蔵の監視で、外部コマンドではないので説明可能 |
| `credential.helper` | `store`（平文保存）。1節の `~/.git-credentials` と合わせる |
| `url.<base>.insteadOf`・`pushInsteadOf` | 取得先・送信先のすり替え |
| `core.sshCommand`、`gpg.program` | 別のコマンドへの差し替え |
| `safe.directory = *` | 他人が所有するリポジトリの設定も信頼される |
| `http.sslVerify = false`、`http.proxy` | TLS 検証の無効化、通信の中継 |
| `include.path`・`includeIf` | 読み込まれる先のファイルの所有者と書込み権限 |
| `filter.*.clean`・`smudge`、`!` で始まる alias | コマンドを実行する設定。目的を説明できるか（git-lfs の `filter.lfs.*` は説明可能） |
| `core.pager`・`core.editor`、`diff.external`・`diff.*.textconv` | 表示・編集・差分のたびに動くコマンドの差し替え。目的を説明できるか（delta 等の表示ツールや、管理元の分かるエディタは説明可能） |
| `safe.bareRepository` | 未設定（既定）なら、作業フォルダの中に埋め込まれた bare リポジトリの設定も読まれる。未設定はほぼ全PCに当てはまるので所見にはせず、`explicit` を推奨対応に挙げる |

ここで読むのは全体設定だけである。リポジトリごとの `.git/config` と `.git/hooks/` は[9節](#リポジトリの-git-設定)で読む。

## 4. パッケージの取得元と導入時のスクリプト

取得元の追加や上書きは、依存の取り違え（公開側に同名の悪性パッケージを置かれる）や改ざんの入口になる。設定は次の場所から読み、使える設定名は実行時に各ツールの公式資料で確かめる。

| 管理元 | 読む場所 | 要確認とする場合 |
| --- | --- | --- |
| pip | `~/.config/pip/pip.conf`、`~/Library/Application Support/pip/pip.conf`、`/etc/pip.conf`、共有Pythonの `-m pip config debug`（Python を起動するので、5節の `.pth`・`sitecustomize` の点検を済ませてから使う。基本は設定ファイルをテキストで読む）、環境変数 `PIP_INDEX_URL`・`PIP_EXTRA_INDEX_URL`（名前だけ） | `extra-index-url` で公開PyPIと私設の取得元を混ぜている、`trusted-host`（TLS 検証の省略） |
| uv | `~/.config/uv/uv.toml`、プロジェクトの `uv.toml`・`pyproject.toml` の `[[tool.uv.index]]`、`UV_INDEX_URL` 等 | 取得元の追加と優先順、`allow-insecure-host` |
| npm・pnpm・Yarn・Bun | `~/.npmrc`、npm のグローバル設定、`.npmrc`、`pnpm` の設定、`.yarnrc.yml`、`bunfig.toml` | `registry`・`@scope:registry` の上書き、`strict-ssl=false`。導入時スクリプトの扱い（npm の `ignore-scripts`、pnpm の依存のスクリプトの許可リスト、Bun の `trustedDependencies`）と、公開直後の版を避ける設定（pnpm の `minimumReleaseAge` 等）の有無を記録し、未設定なら推奨対応に挙げる |
| conda | `~/.condarc` | 非公式チャネル、`ssl_verify: false` |
| Homebrew | `brew tap`、`HOMEBREW_CASK_OPTS` | 非公式 tap は[Homebrewの追加調査](macos-checks.md#homebrew)で信頼状態を確かめる。`--no-quarantine` の常用 |

組織の私設レジストリは正当なことが多い。取得元を名前空間（scope）で分けずに公開側と混ぜている場合を要確認とする。

## 5. Python の起動時に動くコード

- `collect_inventory.py` は site-packages の `.pth` を `python_path_hook` として記録し、`import` で始まる行（Python の起動のたびに実行される）の有無を `executes_code` に示す。中身は記録しない。
- `executes_code` が真のものは、ローカルで中身を読み、その `.pth` を所有するパッケージを `*.dist-info/RECORD` から特定する。setuptools の `distutils-precedence.pth`、編集可能インストールの `__editable__*.pth`、`_virtualenv.pth` のように所有者が分かるものは説明可能とする。どの RECORD にも載っていないもの、外部取得・`exec`・難読化を含むものは要確認とする。
- 同じ site-packages と利用者サイト（`~/Library/Python/<版>/lib/python/site-packages`）の `sitecustomize.py`・`usercustomize.py`、環境変数 `PYTHONSTARTUP` の参照先も確かめる。
- **IPython・Jupyter**　次はどれも Python のコードとして、IPython やノートブックのカーネルを起動するたびに実行される。起動の経路が想定外の実行ファイル・ラッパーを指していないか、外部取得・`exec`・難読化を含まないかを確かめる。
  - `~/.ipython/profile_*/startup/` のファイル、`ipython_config.py`（`exec_lines`・`exec_files` 等）
  - カーネルの定義：`~/Library/Jupyter/kernels/*/kernel.json`、各環境の `share/jupyter/kernels/*/kernel.json` の `argv`（起動するインタープリタとその引数）
  - `~/.jupyter/jupyter_*_config.py`（設定ファイル自体が Python として実行される。トークン・待受の設定は[7節](#7-ローカルの-http-サーバーとブラウザのリモートデバッグ)で扱う）

## 6. 既知の侵害パッケージとの照合

毎回、調査時点の公式情報で、最近報告されたサプライチェーン攻撃（悪性版の公開、乗っ取られたパッケージ、悪性のエディタ・ブラウザ拡張）を確かめ、このPCに残っていないかを照合する。

- 根拠：[GitHub Advisory Database](https://github.com/advisories?query=type%3Amalware) の malware 種別、[OSV](https://osv.dev/) の `MAL-` で始まる項目（OpenSSF の悪性パッケージ）、配布元・セキュリティ企業の告知。版番号やパッケージ名の一覧をスキルに固定しない。
- 照合先：全nvm版とHomebrewのグローバル `node_modules`、npx のキャッシュ（`~/.npm/_npx`）、pnpm・Bun のグローバル、uv tool・pipx・共有Python・専用 site-packages、uv のキャッシュ、エディタ拡張（VS Code・Cursor 等）、範囲に含めたプロジェクトの lock。名前と版は外部へ送らない（[外部照会の範囲](discovery.md#2-実行時の更新情報を照合する)）。
- 照合の方法：npm と Python のパッケージは、OSV の全データの `MAL-` 項目と `scripts/osv_query.py` でオフラインに照合する（CMP-01 の出力を使う。CMP-01 より先に行う場合は同じスクリプトを実行し、取得したデータを CMP-01 でも使う）。OSV への収録は告知より遅れることがあるので、告知に挙がった名前・版も、手元の一覧（出力の `npm_scan` と在庫）と照らす。エディタ拡張・ブラウザ拡張・uv のキャッシュは OSV のこの照合の対象外なので、告知で照合する。
- 一致したら、更新・削除で済ませず[侵害疑い時の対応](system-security-checks.md#侵害疑い時の対応)に進む。そのパッケージが動いた環境で読めた認証情報（npm・GitHub・クラウドの鍵、1節の認証ファイル）は漏れた前提で失効の候補にする。告知が示す痕跡（例：アカウントに作られた見知らぬリポジトリや GitHub Actions のワークフロー、知らない版の公開）は、利用者に確かめ方を示して確認を依頼する。

## 7. ローカルの HTTP サーバーとブラウザのリモートデバッグ

loopback で待ち受けるだけのサーバーでも、認証や Host・Origin の検査がなければ、閲覧中の Web ページから DNS リバインディングや CSRF で呼び出され得る（2025年には MCP Inspector でこの種の脆弱性が報告された）。[全待受サービス](system-security-checks.md#3-優先して確認する項目)で見つけた HTTP サーバーについて、今の待受だけでなく設定値を読む。点検のためにリクエストは送らない。

- **認証のない開発・AI用サーバー**　HTTP の MCP サーバー、MCP Inspector、Ollama・LM Studio 等のローカル API、画像生成などの Web UI。認証の有無、待受アドレス、版を確かめ、提供元の告知と照合する。
- **Jupyter**　`jupyter_server_config.py`・`.json`（`~/.jupyter`）の `token`・`password` が空でないか、`ip` が全インターフェースか、`allow_origin = '*'`、`disable_check_xsrf`。実行時ファイル（`jpserver-*.json`）と `jupyter server list` の出力はトークンを含むので読まない。
- **ブラウザのリモートデバッグ**　Chrome・Edge・Brave 等のプロセスに `--remote-debugging-port`・`--remote-debugging-pipe` が付いていないか、そのポートの待受アドレス。付いていると、ログイン済みのセッションを丸ごと操作できる。Chrome DevTools MCP やブラウザ操作の拡張が、普段使いのプロファイル（`--user-data-dir`・`--browser-url` の指定先）に接続する設定かを確かめる。記録するのはフラグ名・ポート・プロファイルの種類だけとする。
- **Node.js・Electron のデバッガ**　`--inspect`・`--inspect-brk` の付いたプロセス。全インターフェースで待ち受けていれば任意コード実行に当たるので優先度を上げる。

### 開発サーバーの版と公開範囲

待受の点検で検出した開発サーバーごとに、次の結果を同じ対象IDで記録する。

1. **起動元と稼働版**　待受ポートとPIDから、作業ディレクトリや管理サービスの設定を手掛かりに起動元を特定する。コンテナの場合は、ホストの公開ポートから稼働中のコンテナを特定する。そのプロセスが使うパッケージやビルドの記録から版を確かめる。lockファイルや更新後のディスク上の版しか分からなければ、稼働版は「未確認」とする。
2. **脆弱性の適用条件**　稼働版と実行構成を提供元の告知に照合する。例えばReact2Shell（CVE-2025-55182）では、React Server Componentsを扱うサーバーの有無を確かめる。Next.jsでは、そのアプリが使う `next` の版と対象ルートの構成（App Router／Pages Router、Node.js／Edge Runtime）を照合する。自作のServer Functionがなくても影響し得る。[React公式告知](https://ja.react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components)・[Next.js公式告知](https://nextjs.org/blog/CVE-2025-66478)
3. **接続できる範囲**　待受アドレスとファイアウォールに加え、使用中のポート転送、リバースプロキシ、トンネルがあれば転送先との対応を確かめる。端末内、LAN・VPN内、インターネットのどこから到達できるかを、根拠と不明点とともに記す。全インターフェースでの待受だけではインターネットへの公開を確定できず、loopbackの待受でも転送経路や7節の DNS リバインディングで到達できる場合がある。

該当するサーバーは工程1の候補表に載せ、更新対象に含まれる場合は、工程2で修正版が稼働プロセスに反映されたことを確かめる。

#### 未修正版を公開していた場合

現在の修正状況と併せて、端末外から該当機能に到達できた期間と接続元の範囲を、取得できる起動・配備・転送設定の履歴から確かめる。開始または終了の時点を確定できない場合は、確かめられた期間と不明な期間を記す。

認証情報を読み取られ得る脆弱性では、その期間にアプリの権限で使えた認証情報の種類と対象サービスを、値を取得せずに特定する。提供元の勧告と許可範囲内の監査記録（クラウドの操作履歴、AIサービスの利用履歴、SSHの登録鍵の変更など）を基に、失効・再発行の対象と優先度を報告する。取得できなかったログや期間は未確認として残す。侵害の兆候が見つかった場合は[侵害疑い時の対応](system-security-checks.md#侵害疑い時の対応)に進む。資格情報の変更は既存の許可範囲に従う。

## 8. Docker・コンテナ・VM

Docker やVMが停止中なら起動しない。稼働中なら読み取りのコマンドだけを使う。

- Docker Desktop・OrbStack・Colima・Podman の設定：デーモンを TCP（例 `tcp://localhost:2375`）で TLS なしに公開していないか、`DOCKER_HOST` の設定（変数名と宛先のホストだけ）。
- 稼働中のコンテナ：全インターフェースに公開したポート、`--privileged`、ホームや `/` のマウント、`docker.sock` のマウント（ホストの Docker を操作できる）。
- VM の共有フォルダがホーム全体を公開していないか。コンテナ・VM の中のOSとパッケージは別対象とし、[その他の実行環境](macos-checks.md#nodejsプロジェクト依存その他の実行環境)として扱う。

## 9. 作業フォルダに置かれた設定で動くコード

フォルダをエディタで開く、リポジトリで git を使う、ビルドやテストのコマンドを打つ、といった普段の操作だけで、そのフォルダに置かれた設定のコマンドが利用者の権限で動くことがある。次のフォルダでは、これが持ち出し・常駐の経路になる。

- 外から受け取ったフォルダ（ダウンロードしたアーカイブの展開先、受け取ったプロジェクト）
- 他の端末から書き換わる同期フォルダ（iCloud 上のリポジトリ等）
- AIエージェントが書き込める作業フォルダ（AIが書いた設定が、後で利用者の操作で動く）

AIツール自身のプロジェクト設定（`.mcp.json`、`.claude/`、`.codex/`、`.vscode/mcp.json`、`AGENTS.md` 等）は[AIエージェント構成の点検](agent-config-security.md#1-導入済みのaiツールを洗い出す)で扱い、この節ではそれ以外のエディタ・git・ビルドツールを扱う。

### 範囲と判定

- 対象は[作業フォルダの探索範囲](#共通の制約)とする。設定はファイルとして読み、[点検対象の設定が効く形でツールを動かさない](#共通の制約)。
- 設定ファイルがあることだけでは要確認にしない。次の (a)〜(c) のどれかに当たるものを要確認とし、どれにも当たらないものは説明可能として件数にまとめる。
  - (a) **内容の条件**：外部からコードを取得して動かす、難読化や隠す書き方を含む、実行するコマンドを別のものへ差し替える（下の段1の設定が公式・既知の配布元以外を指す等）
  - (b) **外から来たフォルダで、目的を説明できない**：「外から来た」は、ファイルの隔離属性（`com.apple.quarantine`）やダウンロード元の記録（`kMDItemWhereFroms`）、`~/Downloads` の配下であること、利用者の申告で決める
  - (c) **前回から変わり、中身から変更の理由を説明できない**：前回の `dev-config-hashes.json` との差で見つける。差があることは、誰が変えたか（利用者・他の端末・AI）までは示さない
- 同期フォルダやAIが書き込めるフォルダであることは、多くの環境でほぼ常に当てはまるので、判定の条件にはせず、所見のリスクの説明に添える。
- **親フォルダの設定**　`.cargo/config.toml`、`.yarnrc.yml`、`.dir-locals.el`、`mise.toml`、`.envrc` 等は、親のフォルダをたどって配下の全プロジェクトに効く。同期フォルダの根、`~/Downloads`、ホーム直下に置かれていないかを確かめ、置かれていれば (a)〜(c) に当たらなくても記録する。
- 利用者が自分で名前を指定して実行するスクリプト（`Makefile` の各ターゲット、`package.json` の `scripts` の通常の項目等）は、実行する前に読めば済むので対象にしない。ただし、名前を指定しなくても動くものは対象にする：プロジェクトのルートの `package.json` の `preinstall`・`install`・`postinstall`・`prepare`（そのフォルダで `npm install` するだけで動く）、`setup.py` やビルドの設定（`pip install -e .` で動く）。依存パッケージ側の導入時スクリプトは[4節](#4-パッケージの取得元と導入時のスクリプト)で扱う。
- **段1と段2**　量を抑えるため、設定を二段に分ける。
  - 段1（実行先を差し替える設定。少数で、悪用されたときの効果が大きい）：探索範囲の全件を毎回読む。下の表で「段1」とした行、エディタの `folderOpen` のタスク、リポジトリの `.git/config` と `.git/hooks/`
  - 段2（プロジェクトの通常のコードとして動くもの）：外から来たフォルダと、前回から変わったものだけを中身まで読む。それ以外は件数だけを記録する
- そのツールが導入されていなければ、その行の設定は件数だけを記録する（動かす手段がない）。

### エディタのワークスペース

| 対象 | 確認する内容 |
| --- | --- |
| VS Code・Cursor 等の利用者設定 | **Workspace Trust**（`security.workspace.trust.enabled`）が無効になっていないか。無効だと、開いたフォルダのタスクや設定が制限なしで効く。製品によっては既定で無効のことがある（例：Cursor は既定で無効のまま出荷されていると2025年9月に報告された。[Oasis Security](https://www.oasis.security/blog/cursor-security-flaw)）ので、既定値を推測せず、導入版の設定値を読む。自動タスクの許可（`task.allowAutomaticTasks`）の値。信頼済みのフォルダの一覧は `settings.json` ではなくアプリの状態のデータベース（`globalStorage/state.vscdb` 等）に保存されるので、[アプリの SQLite の読み方](agent-config-security.md#設定の所在)に従って写しを読むか、読めなければ未確認とする。一覧にホーム全体・`~/Downloads`・一時フォルダ・同期フォルダの根が含まれていないか |
| VS Code・Cursor 等のワークスペース（段1） | `.vscode/tasks.json` の `"runOptions": {"runOn": "folderOpen"}`（フォルダを開くと動くタスク）。`.vscode/settings.json`・`*.code-workspace` で実行ファイルのパスや起動時の環境を指す設定（`python.defaultInterpreterPath`、`terminal.integrated.*`、LaTeX Workshop のツール定義等。ワークスペースで上書きできるかは設定ごとに違うので、導入版の文書で確かめてから所見にする）。`.devcontainer/devcontainer.json` の `initializeCommand`（コンテナで開く操作のとき、コンテナではなくホスト側で動く） |
| JetBrains 製の IDE | 信頼済みの場所（Trusted Locations）の範囲と、プロジェクトを開いたときに動く設定。設定の名前と保存場所は導入版の文書で確かめる |
| vim・Neovim・Emacs | vim の `exrc`（カレントフォルダの `.vimrc`・`.exrc` を読む設定）と `modeline`、Neovim の `exrc` と信頼の仕組み、Emacs の `enable-local-variables`・`enable-local-eval`（`.dir-locals.el` やファイル内の変数指定を確認なしで受け入れる設定）。プラグイン管理の取得元と版の固定は[2節のプラグイン管理](#シェルの初期化ファイル)と同じ観点で見る |

`.vscode/extensions.json` の推奨拡張は導入を促すだけで自動では入らないので、それだけでは所見にしない。

### リポジトリの git 設定

- `git clone` はリモートのリポジトリの `.git/config` やフックを持ち込まない。リポジトリの設定・フックが問題になるのは、アーカイブで受け取った、同期フォルダに置いた、AIエージェントやツールが書き込んだ場合である。
- **読み方**　`.git/config` はテキストとして読むか、リポジトリの外で `git --no-pager config --file <リポジトリ>/.git/config --list --includes` を使う（設定を値として読むだけで、フックや `core.fsmonitor` は動かない。`--includes` を付けないと読み込み先が展開されない）。リポジトリの中で `git status` 等を実行しない。
- **`.git/config`（段1）**　[3節](#3-git-の全体設定)の表と同じ項目（`core.hooksPath`、`core.fsmonitor`、`core.sshCommand`、`core.pager`、`diff.external`、`filter.*`、`!` で始まる alias、`include.path`、`credential.helper` 等）を、同じ基準でリポジトリごとに確かめる。
- **`.git/hooks/`（段1）**　名前が `.sample` で終わらないファイル。次のように管理ツールが入れたフックは、そのリポジトリの設定と対応すれば説明可能とする。対応しないもの、外部取得・難読化を含むものを要確認とする。
  - pre-commit：`.pre-commit-config.yaml` と対応するか。各フックの `rev` がタグやコミットでなくブランチ名など固定でないものは記録する
  - husky：`core.hooksPath` の指す `.husky/` と `package.json` に対応するか
  - git-lfs：`post-checkout`・`post-commit`・`post-merge`・`pre-push` に `git lfs` を呼ぶだけの内容が入る
- **埋め込まれた bare リポジトリ**　外から来たフォルダでは、`.git` という名前でなくても、`HEAD`・`config`・`objects/`・`refs/` が並ぶフォルダ（bare リポジトリの形）を探す。3節の `safe.bareRepository` が未設定なら、その中で git を使うとその `config` が読まれる。
- `.gitattributes` の `filter=`・`diff=` は、対応するコマンドが git の設定に書かれているときだけ動くので、それだけでは所見にしない。
- [2節のプロンプト](#シェルの初期化ファイル)が git を呼ぶ設定と組み合わさると、フォルダに入っただけで `core.fsmonitor` 等が動く。両方がある場合は所見にまとめて書く。

### ビルド・パッケージ管理・テストのプロジェクト設定

次のファイルは、表の「動くとき」の操作をしたときに、そのフォルダの内容がコードとして実行される。段の扱いは[範囲と判定](#範囲と判定)に従う。

| 対象 | 段 | ファイルと設定 | 動くとき |
| --- | --- | --- | --- |
| Yarn | 1 | `.yarnrc.yml` の `yarnPath` と `plugins`、Yarn v1 の `.yarnrc` の `yarn-path` | そのフォルダで `yarn` を実行するたびに、指定された JavaScript が Yarn 本体やプラグインとして動く |
| pnpm | 1 | `.pnpmfile.cjs` | `pnpm install` 等で依存を解決するたびに読み込まれる |
| Bun | 1 | `bunfig.toml` の `preload` | `bun` で実行するたびに先に読み込まれる |
| Cargo | 1 | `.cargo/config.toml` の `runner`・`rustc-wrapper`・`alias` | cargo のコマンドで、指定のコマンドが代わりに動く |
| Cargo | 2 | `build.rs`、手続きマクロ（proc macro）のクレート | ビルドのほか、エディタの rust-analyzer がフォルダを開いただけで動かすことがある |
| Gradle・Maven | 1 | `gradle/wrapper/gradle-wrapper.properties` の `distributionUrl`、`.mvn/wrapper/maven-wrapper.properties`、`gradlew`・`mvnw`・`gradle-wrapper.jar` | wrapper を実行すると、指定先から本体を取得して動かす。取得先が公式でないもの、`gradle-wrapper.jar` が git の管理外か、記録と違うものを記録する（`distributionSha256Sum` の未設定は多くのプロジェクトに当てはまるので、それだけでは所見にしない） |
| npm 等 | 2 | プロジェクトのルートの `package.json` の `preinstall`・`install`・`postinstall`・`prepare` | そのフォルダで `npm install` 等をするだけで動く |
| Python | 2 | `setup.py`、`pyproject.toml` のビルドの設定 | `pip install -e .` 等で動く |
| pytest | 2 | `conftest.py` | テストを集めるときに Python として実行される |
| LaTeX | 2 | カレントフォルダの `latexmkrc`・`.latexmkrc`、`~/.latexmkrc`、`$XDG_CONFIG_HOME/latexmk/latexmkrc`、システムの latexmkrc。TeX の `shell_escape` と `shell_escape_commands` の値（`kpsewhich -var-value=shell_escape` 等で読める。設定を照会するだけで、文書は処理しない） | latexmkrc は latexmk の起動時に Perl として実行される。latexmkrc の `$pdflatex`・`$lualatex` 等やエディタのツール定義に `-shell-escape` があるもの、`shell_escape = t` では、文書の中から任意のコマンドが動く（既定の `p` は `shell_escape_commands` の一覧のコマンドだけ）。エディタの保存時の自動ビルドで動くことがある |
| Lean | 1 | `lean-toolchain` | フォルダを開くと elan がここに書かれた toolchain を取得して動かす。公式（`leanprover/lean4:…`、`leanprover/lean4-nightly:…` 等、`leanprover` の配布）以外の `所有者/リポジトリ:タグ` を指すものは要確認とする（[Lean系の更新確認](lean-updates.md)と対応させる） |
| Lean | 2 | `lakefile.lean`（依存先の `.lake/packages/*/lakefile.lean` を含む）、`lake-manifest.json` | `lakefile.lean` は Lean のコードとして評価され、エディタでプロジェクトのファイルを開くと lake が読み込む。`lakefile.toml` は宣言的な設定で、コードではない。依存の取得元とコミットの固定は[Lean系の更新確認](lean-updates.md)と合わせて見る |
| R | 2 | カレントフォルダの `.Rprofile`・`.Renviron`・`.RData`、`~/.Rprofile`、`Rprofile.site` | R の起動のたびに `.Rprofile` が実行され、`.RData` に保存された `.First` 関数も動く |
| Python のデバッガ | 2 | カレントフォルダの `.pdbrc`、`~/.pdbrc` | pdb の起動時に、書かれたコマンドが実行される |

表にないツールでも、同じ形（フォルダに置いた設定がツールの起動時にコードとして読まれる）のものを見つけたら、実行先を差し替えるものは段1、それ以外は段2として、同じ基準で記録する。
