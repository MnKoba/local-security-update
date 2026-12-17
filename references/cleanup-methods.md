# 管理元別の整理

実際の管理元と現行CLIのヘルプを確認して使う。以下の `NAME`・`OLD_VERSION` 等は台帳で確定した値へ置き換える。参照調査・保持条件は [後片付け工程](cleanup.md) に従う。cleanupは更新完了を代行するものではなく、管理元の「不要」判定だけでもユーザーの固定参照や復元要件を判断しきれない。

## Homebrew

- `/opt/homebrew/bin/brew` と `/usr/local/bin/brew` を別管理として扱う。新版のkeg・optリンク・実行ファイル・使用プロセス・依存状態を確認する。共有venvや起動設定が旧Cellarの絶対パスを指していれば、その旧kegは残す。
- 対象を指定した `brew cleanup --dry-run NAME` を既存brewの絶対パスで実行し、実際の削除予定を台帳と照合する。許可した範囲だけなら同じ対象の `brew cleanup NAME` を実行する。呼出しプロセスだけに `HOMEBREW_NO_AUTO_UPDATE=1` と `HOMEBREW_NO_ANALYTICS=1` を設定し、調査・整理に付随する更新を避ける。
- 管理コマンドが対象外のキャッシュやログまで列挙する場合は、その部分を無言で含めない。より狭く限定できる公式の手順を調べ、限定不能ならその操作を保留する。dry-run後に対象が変わった場合も再評価する。
- `autoremove`、`brew bundle cleanup`、`uninstall --zap`、`--prune=all`、無指定の全体cleanupは通常の更新後整理には使わない。未使用依存の推定と、別プロジェクト・ユーザーの不要判定は一致しない。pin解除、古いkegの手動全消去で管理元の拒否を回避しない。
- 削除後は `list --versions`、`missing` と必要な実行ファイルを確認する。古いkegの削除によってそのローカル復元手段がなくなるため、保存した版記録と、必要な再取得・復元経路を結果に残す。

公式仕様：[Homebrew manpage](https://docs.brew.sh/Manpage)。利用中のbrewでコマンドの対象範囲を確認し、公式CLIでも無条件に全削除しない。

## nvm・Node.js

- 新しい通常のログインシェルで実際のNode.jsのパスと版を確認する。nvmのcurrent、default、alias、既知の対象プロジェクトの `.nvmrc`、固定パス、グローバルツール、使用プロセスを確認する。
- 未参照で保持不要の具体的な旧版だけを `nvm uninstall OLD_VERSION` で削除する。現行版・default・別プロジェクトの固定版を、数字が古いだけで削除しない。参照先移行が必要なものは整理段階では切り替えず保留する。
- `nvm cache clear` はnvmのダウンロードキャッシュ全体へ及ぶ操作として扱う。その全範囲が今回の明示的な許可に含まれ、使用中でなく、再取得・再構築不能な必要な唯一の配布物も含まれないことを確認できる場合だけ使う。それ以外は対象更新に対応する不要なキャッシュを特定するか保留する。
- Homebrew版node、Volta/asdf/miseの管理ディレクトリ、npmのprefixをnvmの旧版と混同しない。削除後は新しいシェルでdefaultとPATH、必要なグローバルツールを再確認する。

公式仕様：[nvm](https://github.com/nvm-sh/nvm#usage)。削除対象の旧版を実行中として拒否されたら、勝手にプロセス終了やdefault変更で解決しない。

## Python・uv・pip

Pythonコマンドは `/absolute/path/to/approved/python` を使う。共有venv・専用targetのsite-packages・requirements・lock・Jupyterカーネル設定は保護する。独自wheelは現在参照されるもの、または再取得・再構築不能な必要資産だけを保護する。パッケージの `.dist-info`、重複に見えるディレクトリ、`.venv` を手動削除して環境を整理しない。

### uvキャッシュ

- 実際のuv絶対パスで `uv cache dir` を確認する。uvキャッシュ、uv管理Python、uv tool環境は別物。後二者をキャッシュとして削除しない。
- `uv cache clean --offline NAME` のようなパッケージ指定を優先する。ただし指定パッケージの旧版だけに限定されるとは限らないため、その名前に属する全キャッシュの削除範囲が許可されるか確認する。現に必要な参照先や再取得・再構築不能な唯一のwheelが含まれるなら、このコマンドは保留する。再取得可能なwheelは唯一のローカルコピーでも削除できる。
- キャッシュ内のファイルへシンボリックリンクでインストールされた環境は、キャッシュ削除で壊れ得る。実行先や再構築設定からの参照を確認する。ハードリンクならリンクを一つ消しても実体が残り、見積容量がそのまま空き容量にはならない。
- `uv cache prune` も削除操作でありdry-runではない。uvの版によってはキャッシュ内に置かれたプロジェクト環境も削除対象になるため、単なるダウンロードの整理とみなさない。名前指定のcleanもpruneも、存在しないdry-runオプションを仮定しない。全キャッシュのclean/pruneは、全体が許可範囲であり保護対象を含まない場合に限る。使用中チェックを無効化する `--force` は使わない。
- uvキャッシュ内部は実装依存なので、管理コマンドで範囲を限定できない場合に内部ファイルを手作業で選別削除しない。別途保存された独自wheelも参照・再構築可否を確認し、不要で再現可能なら削除する。

公式仕様：[uv caching](https://docs.astral.sh/uv/concepts/cache/)、[uv link-mode](https://docs.astral.sh/uv/reference/cli/#uv-pip-install--link-mode)。実行時に現行ヘルプで対象指定・使用中チェックを確認する。

### pipキャッシュ

- 共有Pythonの `-m pip cache dir`、`cache info`、`cache list NAME --format=abspath` で場所と内容を確認する。実際に返った一覧を台帳へ残し、`cache remove NAME` の範囲を確認してから使う。
- シェル展開されないようパターンは引数として渡す。`cache purge` は全体削除であり、今回の対象以外も含む場合は使わない。HTTPキャッシュとwheelキャッシュのどちらを処理したのか、現行仕様と結果で区別する。
- 不要になったキャッシュを消すために、インストール済みパッケージを `pip uninstall` しない。requirementsから参照するローカルwheelはpipキャッシュの外でも保護する。

公式仕様：[pip cache](https://pip.pypa.io/en/stable/cli/pip_cache/)。再取得・再構築不能な独自ビルドの必要資産は、cacheという名前の中でも保持する。

## conda・他の管理元

- condaは既存の管理元・prefix・既知の全環境を確認する。必要な場合、例えば `conda clean --tarballs --dry-run --json` のように区分を絞って確認する。該当する全削除予定が許可範囲に収まるときだけ同じ区分の実処理へ進む。
- `conda clean --packages` はパッケージキャッシュへのリンクに注意する。管理元が列挙できない環境もあり得る。参照確認ができないときは保留し、`--force-pkgs-dirs` で回避しない。無条件の `--all --yes` は使わない。実行するCLIが共有Python使用の制約に抵触する場合は、別Pythonで強行せず保留する。
- npm/pnpm/Yarnの共有ストア、Dockerのimage/layer/volume、モデルキャッシュはそれぞれ別管理。別プロジェクトや稼働環境の資産を含み得るので、無指定のstore prune、cache clean、system pruneへ範囲を広げない。管理元の現行仕様で列挙と対象限定ができ、該当更新と結び付けられるものだけ扱う。

公式仕様：[conda clean](https://docs.conda.io/projects/conda/en/stable/commands/clean.html)。追加の管理元は実行時に公式の対象範囲・参照保護・dry-runの有無を確認する。

## elan・Lean toolchain・Mathlib

[Lean系の後片付け](lean-updates.md#工程3後片付け)に従う。旧 toolchain は参照照合のうえ具体名で `elan toolchain uninstall` し、`elan toolchain gc --delete` で一括削除しない。共有の Mathlib キャッシュ（既定 `~/.cache/mathlib`。環境変数で変わるので実際の場所を確認する）は他プロジェクトの版を含み得るので、`lake exe cache clean!` を使わず、`.lake/` は手作業で消さない。

## アプリ・OS・更新用の一時物

- 該当更新でダウンロードした `.dmg`・`.pkg`・アーカイブ、展開先、build/tempディレクトリは、作成元・現在の使用状況・更新の完了・再取得可能性を確認する。カスタム配布物やライセンス付きインストーラでも、現行で不要かつ再取得・再構築可能なら記録を残して削除する。再取得不能な必要資産だけを保持する。
- ディスクイメージをマウント中、そこからアプリを実行中、installerが進行中、または再起動で必要な状態では削除しない。使用中を解消するためにアプリや処理を勝手に停止しない。
- `/System`、`/Library/Updates` 等のOS管理資材、稼働カーネル、OSのセキュリティコンポーネントを手作業で削除しない。macOS自身の管理に任せる。Time Machine/APFSスナップショットの削除もこの工程には含めない。
- アプリのユーザー設定、Containers、Group Containers、Application Support全体は旧版ファイルではない。旧アプリの整理を理由にユーザーデータを消さない。必要な旧バージョンの削除は元の管理元の方法を優先する。
- 更新作業フォルダでは最終報告、必要な失敗ログ、manifest、lock、再取得・復元手順を残す。`backup/`内の旧app・SDK・venv、`downloads/`内のwheel・インストーラ、`stage/`内の展開済みアプリ、監査・ビルドキャッシュも、不要性と再取得・再生成を確認して削除する。記録フォルダに入っていることや唯一のローカルコピーであることだけで保持しない。保護する記録・ユーザーデータを含む親フォルダは一括削除しない。
- キャッシュ清掃やアプリ起動でファイルが再生成されることがある。元の対象を削除できたかと、再生成されたかを区別し、容量を0にするための反復削除をしない。
