#!/bin/bash
# Install (or update) the local working copy of this skill from its master copy.
#
# The master copy is the folder this script is in (normally the iCloud
# 共通Skills folder). The local copy is what Claude Code and Codex load,
# through symbolic links:
#   ~/.claude/skills/local-security-update -> <dest>
#   ~/.agents/skills/local-security-update -> <dest>
#
# Usage:
#   bash <master>/scripts/install_local.sh [--dest DIR] [--output-root DIR] [--check] [--dry-run]
#
#   --dest DIR         local copy (default: ~/work/skills/local-security-update)
#   --output-root DIR  write ~/.config/local-security-update/config.json with this
#                      run-record folder, if the file does not exist yet
#   --check            only report whether the local copy matches the master; change nothing
#   --dry-run          show what would be done; change nothing
#
# Exit codes: 0 done / up to date, 10 (--check) master differs from local copy,
#             1 refused (see message), 2 usage error.
#
# Safety: the copy is one-way (master -> local). The script refuses to overwrite
# a local copy that was edited since it was installed, refuses to copy while
# iCloud has not downloaded every file, and never replaces an existing link or
# folder that is not its own.
# The hashes only prove that the local copy still equals what was installed.
# They do not prove where the master came from: anything that can write to the
# master folder (another device on the same sync account, a local process) can
# change what the next install copies. Read the changes before installing
# (--check lists the files that differ).

set -u
set -o pipefail
NAME="local-security-update"
SRC="$(cd "$(dirname "$0")/.." && pwd -P)"
DEST="${HOME}/work/skills/${NAME}"
OUTPUT_ROOT=""
CHECK=0
DRY=0
CONFIG_DIR="${HOME}/.config/${NAME}"
LINKS=("${HOME}/.claude/skills/${NAME}" "${HOME}/.agents/skills/${NAME}")

while [ $# -gt 0 ]; do
  case "$1" in
    --dest) DEST="${2:?--dest needs a folder}"; shift 2 ;;
    --output-root) OUTPUT_ROOT="${2:?--output-root needs a folder}"; shift 2 ;;
    --check) CHECK=1; shift ;;
    --dry-run) DRY=1; shift ;;
    -h|--help) awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

say() { printf '%s\n' "$*"; }
fail() { printf '中止: %s\n' "$*" >&2; exit 1; }

[ -f "${SRC}/SKILL.md" ] || fail "${SRC} に SKILL.md がない"
case "${DEST}" in /*) ;; *) fail "--dest は絶対パスで指定する" ;; esac
DEST_PARENT="$(dirname "${DEST}")"
if [ -n "${OUTPUT_ROOT}" ]; then
  case "${OUTPUT_ROOT}" in /*) ;; *) fail "--output-root は絶対パスで指定する" ;; esac
  case "${OUTPUT_ROOT}" in *'"'*|*'\'*) fail "--output-root に \" や \\ を含むパスは使えない" ;; esac
  [ -d "${OUTPUT_ROOT}" ] || fail "--output-root のフォルダがない: ${OUTPUT_ROOT}"
fi
if [ -d "${DEST}" ] && [ "$(cd "${DEST}" && pwd -P)" = "${SRC}" ]; then
  fail "ローカルの写しから実行している。正本（iCloud）の scripts/install_local.sh を実行する"
fi

# Files of a skill tree, relative, sorted; caches and install records excluded.
list_files() {
  (cd "$1" && find . -type f ! -name '.DS_Store' ! -name '*.pyc' ! -path '*/__pycache__/*' \
     ! -name '.install-manifest.sha256' ! -name '.installed.json' ! -path './.git/*' | LC_ALL=C sort)
}
manifest() {
  (cd "$1" && list_files . | while IFS= read -r f; do shasum -a 256 "$f" || exit 1; done)
}

# 1. iCloud must have every file of the master on disk.
PENDING="$(cd "${SRC}" && find . -name '.*.icloud' 2>/dev/null | head -5)"
DATALESS="$(cd "${SRC}" && find . -type f ! -path '*/__pycache__/*' -exec stat -f '%Sf %N' {} + 2>/dev/null | awk '/dataless/ {print $2}' | head -5)"
if [ -n "${PENDING}${DATALESS}" ]; then
  fail "正本に iCloud から未ダウンロードのファイルがある（Finder でフォルダを「今すぐダウンロード」してから再実行）: ${PENDING} ${DATALESS}"
fi

LINKS_IN_SRC="$(cd "${SRC}" && find . -type l ! -path './.git/*' | head -5)"
[ -z "${LINKS_IN_SRC}" ] || fail "正本にシンボリックリンクがある（ハッシュで検証できないので写さない）: ${LINKS_IN_SRC}"
SRC_MANIFEST="$(manifest "${SRC}")" || fail "正本のハッシュを計算できない（読めないファイルがある）"
SRC_VERSION="$(printf '%s\n' "${SRC_MANIFEST}" | shasum -a 256 | cut -c1-16)"

# 2. The local copy, if any, must be unchanged since its installation.
if [ -e "${DEST}" ]; then
  [ -d "${DEST}" ] || fail "${DEST} がフォルダではない"
  [ -f "${DEST}/.install-manifest.sha256" ] || fail "${DEST} はこのスクリプトで入れた写しではない（.install-manifest.sha256 がない）。中身を確かめ、不要なら移動してから再実行"
  LOCAL_NOW="$(manifest "${DEST}")" || fail "写しのハッシュを計算できない（読めないファイルがある）: ${DEST}"
  if [ "${LOCAL_NOW}" != "$(cat "${DEST}/.install-manifest.sha256")" ]; then
    say "ローカルの写しが導入後に変更されている:"
    diff <(printf '%s\n' "${LOCAL_NOW}") "${DEST}/.install-manifest.sha256" | sed -n '1,20p'
    fail "変更を正本に反映するか、写しを移動してから再実行（写しは上書きしない）"
  fi
  if [ "${LOCAL_NOW}" = "${SRC_MANIFEST}" ]; then
    UP_TO_DATE=1
  else
    UP_TO_DATE=0
  fi
else
  UP_TO_DATE=0
fi

if [ "$CHECK" = 1 ]; then
  if [ -e "${DEST}" ] && [ "$UP_TO_DATE" = 1 ]; then
    say "最新: ${DEST} は正本（版 ${SRC_VERSION}）と一致"
    exit 0
  fi
  if [ -e "${DEST}" ]; then
    say "正本が新しい: ${DEST} は正本（版 ${SRC_VERSION}）と異なる。正本の scripts/install_local.sh で更新する"
    diff "${DEST}/.install-manifest.sha256" <(printf "%s\n" "${SRC_MANIFEST}") | awk '/^[<>]/ {print $1, $3}' | sort -k2 -u | sed -n "1,20p"  # < local, > master
  else
    say "未導入: ${DEST} がない"
  fi
  exit 10
fi

# 3. Copy master -> staging, verify, then swap.
if [ "$UP_TO_DATE" = 1 ]; then
  say "写しは最新（版 ${SRC_VERSION}）。コピーは不要"
else
  if [ "$DRY" = 1 ]; then
    say "[dry-run] ${SRC} → ${DEST} をコピー（版 ${SRC_VERSION}）"
  else
    mkdir -p "${DEST_PARENT}" || fail "${DEST_PARENT} を作れない"
    STAGE="$(mktemp -d "${DEST_PARENT}/.${NAME}.new.XXXXXX")" || fail "${DEST_PARENT} に作業用フォルダを作れない"
    trap 'rm -rf "${STAGE}"' EXIT
    trap 'rm -rf "${STAGE}"; echo "中断した（写しは変えていない）" >&2; exit 130' INT TERM
    rsync -a --no-links --exclude '__pycache__' --exclude '.DS_Store' --exclude '*.pyc' --exclude '.git' "${SRC}/" "${STAGE}/" || { rm -rf "${STAGE}"; fail "コピーに失敗"; }
    chmod 700 "${STAGE}"
    if [ "$(manifest "${STAGE}")" != "${SRC_MANIFEST}" ]; then
      rm -rf "${STAGE}"; fail "コピー後のハッシュが正本と一致しない（コピー中に正本が変わった可能性）。再実行"
    fi
    printf '%s\n' "${SRC_MANIFEST}" > "${STAGE}/.install-manifest.sha256"
    SRC_JSON="$(printf '%s' "${SRC}" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')"
    cat > "${STAGE}/.installed.json" <<EOF
{"source": "${SRC_JSON}", "version": "${SRC_VERSION}", "installed_at": "$(date '+%Y-%m-%dT%H:%M:%S%z')", "files": $(printf '%s\n' "${SRC_MANIFEST}" | wc -l | tr -d ' ')}
EOF
    if [ -e "${DEST}" ]; then
      OLD="$(mktemp -d "${DEST_PARENT}/.${NAME}.old.XXXXXX")" && rmdir "${OLD}" || fail "${DEST_PARENT} に退避用の名前を作れない"
      mv "${DEST}" "${OLD}" || fail "入れ替えに失敗（${DEST} を移せない）"
      if ! mv "${STAGE}" "${DEST}"; then
        mv "${OLD}" "${DEST}" || fail "入れ替えに失敗し、元の写しも戻せない（${OLD} を ${DEST} へ戻す）"
        fail "入れ替えに失敗（元の写しに戻した）"
      fi
      rm -rf "${OLD}" || say "注意: 古い写し ${OLD} を消せなかった（導入は済んでいる）"
    else
      mv "${STAGE}" "${DEST}" || fail "配置に失敗（${STAGE} を確認）"
    fi
    trap - EXIT INT TERM
    say "導入: ${DEST}（版 ${SRC_VERSION}）"
  fi
fi

# 4. Links for Claude Code and Codex.
for L in "${LINKS[@]}"; do
  if [ -L "${L}" ]; then
    T="$(readlink "${L}")"
    if [ "${T}" = "${DEST}" ]; then
      say "リンク済み: ${L}"
    else
      say "そのまま: ${L} は別の場所（${T}）を指している。必要なら利用者が付け替える"
    fi
  elif [ -e "${L}" ]; then
    say "そのまま: ${L} にリンクではないものがある。必要なら利用者が移動する"
  elif [ "$DRY" = 1 ]; then
    say "[dry-run] リンク作成: ${L} -> ${DEST}"
  else
    mkdir -p "$(dirname "${L}")" && ln -s "${DEST}" "${L}" && say "リンク作成: ${L} -> ${DEST}" || say "リンクを作れない: ${L}"
  fi
done

# 5. Per-PC settings live outside the skill, so updates never overwrite them.
CONFIG="${CONFIG_DIR}/config.json"
if [ -f "${CONFIG}" ]; then
  say "PCの設定: ${CONFIG}（既存）"
elif [ -n "${OUTPUT_ROOT}" ]; then
  if [ "$DRY" = 1 ]; then
    say "[dry-run] ${CONFIG} を作成（output_root=${OUTPUT_ROOT}）"
  else
    mkdir -p "${CONFIG_DIR}" && chmod 700 "${CONFIG_DIR}"
    printf '{"output_root": "%s"}\n' "${OUTPUT_ROOT}" > "${CONFIG}" && chmod 600 "${CONFIG}"
    say "PCの設定を作成: ${CONFIG}（output_root=${OUTPUT_ROOT}）"
  fi
else
  say "PCの設定なし: 初回の実行時に記録の保存先を確かめて ${CONFIG} に保存する（--output-root で先に作ってもよい）"
fi
exit 0
