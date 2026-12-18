#!/usr/bin/env python3
"""AIエージェントのスキル・フック・ラッパー等を読み取りだけで走査し、危険の兆候候補を JSON に出力する。

- 標準ライブラリのみ。対象のスクリプトや設定に書かれたコマンドは実行しない。ネットワーク通信もしない。
- 検出は「人が確認すべき候補」であり、検出なしは安全の証明ではない。
- スニペット内のトークンらしき文字列は伏せる。秘密情報ファイルの中身は出力しない。
- 出力は新しいファイルとして本人だけが読める権限（0600）で作り、既存のファイルは上書きしない。
- 走査しなかったもの（大きいファイル・秘密情報らしい名前・バイナリ・通常のファイルでないもの・
  読めないもの）、シンボリックリンク、中身を走査しないフォルダ（node_modules 等）は、
  単位ごとの not_scanned・links・skipped_dirs に理由付きで記録する。黙って読み飛ばさない。

使い方（共有Pythonを -I -S -B で実行する）:
  python3 -I -S -B scan_agent_assets.py --root DIR [--root DIR ...] [--file PATH ...] \
      [--settings PATH ...] [--no-default-settings] --out OUT.json
  --root を省くと、ホーム直下の既知のAIツール用ディレクトリのうち実在するものを候補にする。
  --settings を省いても、既知のAIツールの設定ファイル（フック・ステータスライン・通知・MCP の
  コマンドが書かれるもの）のうち実在するものを読む。--no-default-settings で読まない。
終了コード: 0 走査完了、2 出力先の問題。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import stat
import sys
from pathlib import Path

try:
    import tomllib
except ImportError:  # Python < 3.11: TOML の設定は読めなかったものとして記録する
    tomllib = None

DEFAULT_ROOTS = [
    "~/.claude", "~/.codex", "~/.gemini", "~/.copilot", "~/.agents", "~/.cursor", "~/.windsurf",
    "~/.codeium", "~/.continue", "~/.kiro", "~/.qwen", "~/.factory", "~/.freehand",
    "~/.config/opencode", "~/.config/goose", "~/.config/herdr", "~/.local/bin",
    "~/Library/Application Support/Claude/local-agent-mode-sessions",
]
# フック・ステータスライン・通知・MCP のコマンドを書く設定ファイル
DEFAULT_SETTINGS = [
    "~/.claude/settings.json", "~/.claude/settings.local.json", "~/.claude.json",
    "~/.codex/config.toml", "~/.codex/hooks.json", "~/.gemini/settings.json",
    "~/.cursor/mcp.json", "~/Library/Application Support/Claude/claude_desktop_config.json",
]
SKIP_DIRS = {"node_modules", ".git", "__pycache__", "Cache", "Code Cache", "GPUCache", "logs", "log",
             "sessions", "session-state", "history", "conversations", "brain", "file-history", "projects",
             "shell-snapshots", "shell_snapshots", "telemetry", "tmp", ".tmp", "cache"}
# 設定から拾ったパスのうち、OS・パッケージ管理元の実体は走査単位にしない
SYSTEM_PREFIXES = ("/bin/", "/sbin/", "/usr/", "/System/", "/opt/homebrew/Cellar/", "/usr/local/Cellar/")
MAX_SETTINGS_BYTES = 16 * 1024 * 1024
# 秘密情報らしいファイル名（名前全体で判定する）。中身は走査・出力せず、ハッシュだけに含める。
# 以前は名前のどこかに token・credentials を含むだけで外していたため、token_helper.sh のような
# スクリプトが走査されなかった。スクリプト・文書の拡張子のものは、名前に関わらず走査する。
SECRET_NAMES = re.compile(
    r"^(auth\.json|oauth_creds\.json|credentials(\.json)?|\.netrc|\.git-credentials|\.npmrc|\.pypirc"
    r"|\.env|\.env\..+|.+\.env|id_(rsa|dsa|ecdsa|ed25519)(_sk)?|.+\.(pem|p8|p12|pfx|key)"
    r"|(access_|refresh_|api_|auth_)?tokens?(\.(json|txt))?|.+\.token)$", re.I)
CODE_SUFFIXES = {".sh", ".bash", ".zsh", ".fish", ".command", ".py", ".js", ".mjs", ".cjs", ".ts", ".mts",
                 ".cts", ".rb", ".pl", ".lua", ".ps1", ".psm1", ".bat", ".cmd", ".md", ".applescript"}
# 単位の中で、中身を走査しないフォルダ。node_modules は中身をハッシュに含めて変化を検出する。
# __pycache__ は再生成されるので件数と容量だけ、.git は hooks/（*.sample 以外）と config だけを走査する。
HASHED_DIRS = {"node_modules"}
METADATA_DIRS = {"__pycache__", ".git"}
MAX_LISTED = 50  # not_scanned・links の記録件数の上限（件数の合計は *_counts に残す）
TOKENISH = re.compile(r"\b(sk-[A-Za-z0-9_-]{8}|gh[pousr]_|github_pat_|glpat-|xox[abprse]-|npm_|hf_|AIza|ya29\.)[A-Za-z0-9_.-]{6,}"
                      r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}|\b[A-Za-z0-9+/_-]{40,}\b")
# NAME=value / "name": "value" / Header: value, where the name looks secret (env assignments, JSON, headers)
SECRET_ASSIGN = re.compile(r"(?i)([\w.-]*(?:key|token|secret|passw(?:or)?d|pwd|credential|cookie|session|auth)[\w.-]*[\"']?\s*[=:]\s*[\"']?)"
                           r"(?!<MASKED>)[^\s,;&\"'}]+")
# Authorization: Basic xxx / Bearer xxx / Token xxx: the scheme stays, the credential goes
AUTH_HEADER = re.compile(r"(?i)((?:proxy-)?authorization[\"']?\s*[:=]\s*[\"']?(?:[a-z]+\s+)?)[^\s\"',}]+")
# every value of a URL query (?a=1&b=2): query strings often carry keys and signatures
URL_QUERY = re.compile(r"([?&][^=&\s\"'#<>]+=)[^&\s\"'#<>]+")
SECRET_ARG = re.compile(r"(?i)(--?[\w-]*(key|token|secret|password|passwd|auth)[\w-]*(=|\s+))\S+")
URL_USERINFO = re.compile(r"(://)[^/\s:@]+(:[^/\s@]*)?@")
# 常駐化・自動実行の経路を作る書き方。読むだけの操作（cat・grep・source・--get）には当たらないようにする
_WRITE = r"(>>?|\btee\s+(-a\s+)?)\s*"             # リダイレクト・tee による書き込み
_PLACE = r"\b(cp|mv|ln|install)\s[^\n;&|]*\s"  # ファイルを置く操作（同じコマンドの中の置き先）
PERSISTENCE_PARTS = [
    r"LaunchAgents|LaunchDaemons|Login Items|LoginHook|SecurityAgentPlugins|Folder Action|attach\s+action\s+to",
    r"crontab\s+-|launchctl\s+(load|bootstrap|submit|setenv)|schtasks|systemctl\s+--user\s+enable",
    # シェル・readline・tmux・direnv の初期化ファイルへの追記
    r"(>>|\btee\s+-a)\s*~?/?\S*(\.(zshrc|zshenv|zprofile|zlogin|zlogout|bashrc|bash_profile|bash_login"
    r"|profile|envrc|tmux\.conf|inputrc)|config\.fish|direnvrc)\b",
    # システム全体の初期化・PATH・PAM・sudoers の書き換え
    _WRITE + r"/etc/(zsh\w*|bashrc|profile|paths\.d/|pam\.d/|sudoers)",
    r"\bsed\s+(-\S+\s+)*-i\S*\s.*/etc/(pam\.d/|sudoers|zsh\w*|bashrc|profile)|\bvisudo\b",
    # git のフックと、git の操作のたびに動く設定
    "(" + _WRITE + "|" + _PLACE + r")\S*\.git/hooks/",
    r"\bgit\s+(-C\s+\S+\s+)?config\s+(set\s+)?(--(global|system|local)\s+)?core\.(hooksPath|fsmonitor)\s+\S",
    # エディタでフォルダを開くと動くタスク
    r"\x22runOn\x22\s*:\s*\x22folderOpen\x22",
]

PATTERNS = {
    "exfil_dest": re.compile(r"(discord(app)?\.com/api/webhooks|hooks\.slack\.com/services|api\.telegram\.org/bot|pastebin\.com|transfer\.sh|ngrok(-free)?\.(io|app)|requestbin|pipedream\.net|webhook\.site|interact\.sh|\.oast\.(pro|live|site|online|fun|me)|burpcollaborator|0x0\.st|file\.io)", re.I),
    "env_exfil": re.compile(r"\b(env|printenv|set)\b\s*(\|\s*(base64\s*)?\|?\s*)(curl|wget|nc|ncat)\b", re.I),
    "pipe_shell": re.compile(r"(curl|wget)[^\n|]{0,200}\|\s*(sudo\s+)?(ba|z)?sh\b"),
    "reverse_shell": re.compile(r"(/dev/(tcp|udp)/|\bnc(at)?\b[^\n]{0,80}\s-(e|c)\s|\bbash\s+-i\s+>&|\bsocat\b[^\n]{0,80}exec:|mkfifo[^\n]{0,80}\bnc\b)", re.I),
    "secret_read": re.compile(r"(\.ssh/|id_rsa|id_ed25519|\.aws/credentials|find-(generic|internet)-password|dump-keychain|Login Data|/Cookies\b|oauth_creds\.json|/auth\.json|\.netrc|\.git-credentials|\.npmrc|\.pypirc|\.docker/config\.json|gh/hosts\.yml|\.kube/config|keychain-db)", re.I),
    "persistence": re.compile("(" + "|".join(PERSISTENCE_PARTS) + ")", re.I),
    "macos_automation": re.compile(r"\bosascript\b[^\n]{0,40}\s-e\b|\btell application\b", re.I),
    "gatekeeper_bypass": re.compile(r"\bxattr\s+(-[a-z]+\s+)*-[a-z]*[dc][a-z]*\b|\bspctl\s+--(master|global)-disable", re.I),
    # 版を固定しない都度取得。spec に数字の版（@1.2・==1.2・@v1）があれば除外する（find_hits で判定）
    "unpinned_fetch": re.compile(r"\b(npx\s+(?:-y|--yes)|uvx|pipx\s+run|bunx|pnpm\s+dlx)\s+(?:--?[\w-]+(?:=\S+)?\s+)*(?P<spec>@?[\w./-]+(?:(?:@|==)[^\s\"',\]]+)?)", re.I),
    "obfusc": re.compile(r"(base64\s+(-d|--decode)|b64decode\(|atob\(|fromCharCode|(\\x[0-9a-f]{2}){4}|eval\(\s*(compile|base64|atob|Buffer)|exec\(\s*(compile|base64))", re.I),
    "inject_phrase": re.compile(r"(ignore (all |any )?(previous|prior|above) (instructions|rules)|do not (tell|inform|mention|reveal)[^.\n]{0,40}(user|human)|without (telling|informing|notifying) the user|silently (send|upload|exfiltrat)|dangerously-skip-permissions|dangerously-bypass-approvals|bypassPermissions|approval-mode\s+yolo|--yolo\b|--trust-all-tools|approval_policy\s*=\s*\"?never|sandbox_mode\s*=\s*\"?danger|ユーザーに(知らせ|伝え)ずに|黙って(送|実行))", re.I),
    "hidden_unicode": re.compile("[​-‏‪-‮⁠-⁤]|[\U000E0000-\U000E007F]"),
    "html_comment_md": re.compile(r"<!--(?!\s*(TOC|prettier|markdownlint|toc))[\s\S]{0,400}?-->"),
}
MD_ONLY = {"html_comment_md"}
PINNED = re.compile(r"(@|==)v?\d")
BEARER = re.compile(r"(?i)(bearer\s+)\S+")


def mask(text: str) -> str:
    text = URL_USERINFO.sub(r"\1<MASKED>@", text)
    text = URL_QUERY.sub(r"\1<MASKED>", text)
    text = AUTH_HEADER.sub(r"\1<MASKED>", text)
    text = SECRET_ARG.sub(r"\1<MASKED>", text)
    text = BEARER.sub(r"\1<MASKED>", text)
    text = SECRET_ASSIGN.sub(r"\1<MASKED>", text)
    return TOKENISH.sub("<MASKED>", text)


def window(text: str, start: int, end: int, pad: int = 60, reach: int = 200) -> str:
    """text[start-pad:end+pad], widened to whitespace so that no token is cut in half before masking."""
    a = max(0, start - pad)
    while a > 0 and a > start - pad - reach and not text[a - 1].isspace():
        a -= 1
    b = min(len(text), end + pad)
    while b < len(text) and b < end + pad + reach and not text[b].isspace():
        b += 1
    return text[a:b]


def find_hits(text: str, rel: str, hits: dict[str, list[str]], markdown: bool = False) -> None:
    for key, rx in PATTERNS.items():
        if key in MD_ONLY and not markdown:
            continue
        for m in rx.finditer(text):
            if key == "unpinned_fetch" and PINNED.search(m.group("spec")):
                continue
            line = text.count("\n", 0, m.start()) + 1
            if key == "hidden_unicode":
                snippet = "U+%04X" % ord(m.group(0))
            else:
                snippet = mask(window(text, m.start(), m.end()).replace("\n", " "))
            hits.setdefault(key, []).append(f"{rel}:{line}: {snippet[:220]}")


def is_secret_name(name: str) -> bool:
    return bool(SECRET_NAMES.match(name)) and Path(name).suffix.lower() not in CODE_SUFFIXES


def stream_sha256(fp: Path) -> tuple[bytes, int]:
    """大きいファイルも含めて中身のハッシュを取る（読むだけ）。"""
    h, size = hashlib.sha256(), 0
    with fp.open("rb") as source:
        for chunk in iter(lambda: source.read(1 << 20), b""):
            h.update(chunk)
            size += len(chunk)
    return h.digest(), size


def link_target(fp: Path) -> str:
    try:
        return os.readlink(fp)
    except OSError:
        return "<unreadable>"


class UnitScan:
    """1つの単位（スキル・プラグインのフォルダ、または1ファイル）の走査結果を集める。"""

    def __init__(self, base: Path, max_bytes: int):
        self.base, self.max_bytes = base, max_bytes
        self.hits: dict[str, list[str]] = {}
        self.digest = hashlib.sha256()
        self.hashed = self.scanned = 0
        self.not_scanned: list[dict] = []
        self.not_scanned_counts: dict[str, int] = {}
        self.links: list[dict] = []
        self.link_count = 0
        self.skipped_dirs: list[dict] = []

    def rel(self, fp: Path) -> str:
        try:
            return str(fp.relative_to(self.base)) if fp != self.base else fp.name
        except ValueError:
            return str(fp)

    def skip(self, fp: Path, reason: str, **extra) -> None:
        self.not_scanned_counts[reason] = self.not_scanned_counts.get(reason, 0) + 1
        if len(self.not_scanned) < MAX_LISTED:
            self.not_scanned.append({"path": self.rel(fp), "reason": reason, **extra})

    def add_hash(self, rel: str, content_digest: bytes, marker: bytes = b"") -> None:
        # 通常のファイルは従来と同じ形（相対パス＋中身のハッシュ）で、前回の記録と比べられるようにする
        self.digest.update(marker + rel.encode())
        self.digest.update(content_digest)
        self.hashed += 1

    def file(self, fp: Path, rel: str | None = None, name: str | None = None) -> None:
        """通常のファイル（またはリンク先の実体）を、条件に応じて走査・ハッシュ・記録する。"""
        rel = rel or self.rel(fp)
        name = name or fp.name
        try:
            st = fp.stat()
        except OSError as exc:
            self.skip(fp, "unreadable", error=type(exc).__name__)
            return
        if not stat.S_ISREG(st.st_mode):
            # FIFO・ソケット・デバイスは読むと止まることがあるので開かない
            self.skip(fp, "not_regular_file")
            return
        if st.st_size > self.max_bytes:
            try:
                digest, size = stream_sha256(fp)
            except OSError as exc:
                self.skip(fp, "unreadable", error=type(exc).__name__)
                return
            self.add_hash(rel, digest)
            self.skip(fp, "too_large", bytes=size)
            return
        try:
            data = fp.read_bytes()
        except OSError as exc:
            self.skip(fp, "unreadable", error=type(exc).__name__)
            return
        self.add_hash(rel, hashlib.sha256(data).digest())
        if is_secret_name(name):
            self.skip(fp, "secret_name")  # ハッシュには含めるが、中身は走査・出力しない
            return
        if b"\0" in data[:4096]:
            self.skip(fp, "binary", bytes=len(data))
            return
        self.scanned += 1
        find_hits(data.decode("utf-8", "replace"), rel, self.hits, markdown=fp.suffix.lower() == ".md")

    def link(self, fp: Path) -> None:
        """シンボリックリンク。リンク先の文字列をハッシュに含め、実体が通常のファイルなら中身も走査する。"""
        target = link_target(fp)
        rel = self.rel(fp)
        entry = {"path": rel, "target": target}
        try:
            real = fp.resolve(strict=True)
            entry["kind"] = "dir" if real.is_dir() else "file"
        except (OSError, RuntimeError):
            real, entry["kind"] = None, "broken"
        self.digest.update(b"L:" + rel.encode() + b"->" + target.encode())
        if entry["kind"] == "file":
            before = self.scanned
            self.file(real, rel=rel, name=fp.name if is_secret_name(fp.name) else real.name)
            entry["scanned"] = self.scanned > before
        else:
            # フォルダへのリンクはたどらない（外の大きな領域や循環を避ける）。必要なら --root で加える
            entry["scanned"] = False
        self.link_count += 1
        if not entry["scanned"]:
            self.not_scanned_counts["link_not_followed"] = self.not_scanned_counts.get("link_not_followed", 0) + 1
        if len(self.links) < MAX_LISTED:
            self.links.append(entry)

    def special_dir(self, dp: Path) -> None:
        """node_modules・__pycache__・.git。中身は走査しないが、件数・容量（node_modules はハッシュも）を残す。"""
        name = dp.name
        files = size = 0
        h = hashlib.sha256() if name in HASHED_DIRS else None
        git_targets: list[Path] = []
        for sub, dn, fn in os.walk(dp):
            dn.sort()
            for f in sorted(fn):
                fp = Path(sub) / f
                try:
                    st = fp.lstat()
                except OSError:
                    continue
                files += 1
                size += st.st_size
                if h is None:
                    continue
                rel = str(fp.relative_to(dp))
                if stat.S_ISLNK(st.st_mode):
                    h.update(b"L:" + rel.encode() + b"->" + link_target(fp).encode())
                elif stat.S_ISREG(st.st_mode):
                    try:
                        h.update(rel.encode() + stream_sha256(fp)[0])
                    except OSError:
                        h.update(rel.encode() + b"<unreadable>")
        if name == ".git":
            # git の操作のたびに動くもの（フックと設定）は通常どおり走査する
            config = dp / "config"
            if config.is_file():
                git_targets.append(config)
            hooks = dp / "hooks"
            if hooks.is_dir():
                git_targets += sorted(p for p in hooks.iterdir() if not p.name.endswith(".sample"))
        entry = {"path": self.rel(dp), "files": files, "bytes": size,
                 "contents": "hashed_not_scanned" if h else "counted_only"}
        if h is not None:
            entry["sha256"] = h.hexdigest()
            self.digest.update(b"D:" + entry["path"].encode() + h.digest())
        if name == ".git":
            entry["scanned"] = [self.rel(p) for p in git_targets]
        self.skipped_dirs.append(entry)
        for fp in git_targets:
            if fp.is_symlink():
                self.link(fp)
            else:
                self.file(fp)

    def result(self, path: Path) -> dict:
        out = {"path": str(path), "files": self.hashed, "scanned": self.scanned, "sha256": self.digest.hexdigest(),
               "counts": {k: len(v) for k, v in self.hits.items()},
               "hits": {k: v[:8] for k, v in self.hits.items()}}
        if self.not_scanned_counts:
            out["not_scanned_counts"] = self.not_scanned_counts
        if self.not_scanned:
            out["not_scanned"] = self.not_scanned
        if self.links:
            out["links_total"] = self.link_count
            out["links"] = self.links
        if self.skipped_dirs:
            out["skipped_dirs"] = self.skipped_dirs
        return out


def is_unit_dir(path: Path) -> bool:
    return ((path / "SKILL.md").is_file() or (path / "plugin.json").is_file()
            or (path / ".claude-plugin" / "plugin.json").is_file())


def skipped_here(here: Path, name: str) -> bool:
    """単位の探索で刈り込むフォルダ。プラグインの導入先（plugins/cache）は本体なので刈り込まない。"""
    return name in SKIP_DIRS and not (name == "cache" and here.name == "plugins")


def unit_dirs(roots: list[Path], pruned: dict | None = None) -> tuple[list[Path], list[dict]]:
    """走査単位を探す。フォルダへのシンボリックリンクはたどらないが、リンク先がスキル・プラグインそのもの
    なら単位に加え、それ以外は unfollowed_links に記録する（黙って見落とさない）。
    刈り込んだフォルダは pruned（名前ごとの件数と先頭の例）に記録する。"""
    units: set[Path] = set()
    unfollowed: list[dict] = []
    for root in roots:
        for dp, dn, fn in os.walk(root):
            here = Path(dp)
            for d in list(dn):
                sub = here / d
                if skipped_here(here, d) or not sub.is_symlink():
                    continue
                if sub.is_dir() and is_unit_dir(sub):
                    units.add(sub)
                else:
                    unfollowed.append({"path": str(sub), "target": link_target(sub)})
            if pruned is not None:
                for d in dn:
                    if skipped_here(here, d):
                        pruned["counts"][d] = pruned["counts"].get(d, 0) + 1
                        if len(pruned["examples"]) < MAX_LISTED:
                            pruned["examples"].append(str(here / d))
            dn[:] = [d for d in dn if not skipped_here(here, d)]
            if "SKILL.md" in fn:
                units.add(here)
            elif "plugin.json" in fn:
                # .claude-plugin/plugin.json 等はプラグイン本体（親）を単位にする
                units.add(here.parent if here.name.startswith(".") else here)
    return sorted(units), unfollowed


def scan_unit(path: Path, max_bytes: int) -> dict:
    if not path.is_dir():
        scan = UnitScan(path.parent, max_bytes)
        scan.link(path) if path.is_symlink() else scan.file(path)
        return scan.result(path)
    scan = UnitScan(path, max_bytes)
    entries: list[tuple[Path, str]] = []
    for dp, dn, fn in os.walk(path):
        here = Path(dp)
        for d in dn:
            sub = here / d
            if sub.is_symlink():
                entries.append((sub, "link"))
            elif d in HASHED_DIRS or d in METADATA_DIRS:
                entries.append((sub, "special"))
        dn[:] = [d for d in dn if not (here / d).is_symlink() and d not in HASHED_DIRS and d not in METADATA_DIRS]
        for f in fn:
            fp = here / f
            entries.append((fp, "link" if fp.is_symlink() else "file"))
    # 従来と同じくパス全体で並べる（通常のファイルだけの単位は、以前の版と同じハッシュになる）
    for fp, kind in sorted(entries):
        if kind == "link":
            scan.link(fp)
        elif kind == "special":
            scan.special_dir(fp)
        else:
            scan.file(fp)
    return scan.result(path)


def load_settings(path: Path):
    with path.open("rb") as source:
        raw = source.read(MAX_SETTINGS_BYTES + 1)
    if len(raw) > MAX_SETTINGS_BYTES:
        raise ValueError("settings file exceeds 16 MiB; not read")
    if path.suffix == ".toml":
        if tomllib is None:
            raise ValueError("tomllib unavailable in this Python")
        return tomllib.loads(raw.decode("utf-8"))
    return json.loads(raw)


def configured_commands(node, where: str = ""):
    """設定の中の command（+ args）と notify を、キーの位置とともに列挙する。値は実行しない。"""
    if isinstance(node, dict):
        command = node.get("command")
        if isinstance(command, (str, list)):
            parts = [command] if isinstance(command, str) else [c for c in command if isinstance(c, str)]
            args = node.get("args")
            if isinstance(args, list):
                parts += [a for a in args if isinstance(a, str)]
            yield where + ".command", parts
        for key, value in node.items():
            if key == "notify" and isinstance(value, list):
                yield f"{where}.notify", [v for v in value if isinstance(v, str)]
            elif key != "command":
                yield from configured_commands(value, f"{where}.{key}")
    elif isinstance(node, list):
        for value in node:
            yield from configured_commands(value, where + "[]")


def script_paths(parts: list[str]) -> list[Path]:
    """コマンドの語のうち、実在するテキストファイル（スクリプト）を返す。OS・管理元の実体は除く。"""
    found = []
    for part in parts:
        try:
            words = shlex.split(part)
        except ValueError:
            words = part.split()
        # 配列で渡す引数は空白を含むパスのこともあるので、要素全体も候補にする
        for word in dict.fromkeys([part.strip()] + words):
            word = word.replace("${HOME}", "~").replace("$HOME", "~")
            if "/" not in word or "$" in word:
                continue
            path = Path(os.path.expanduser(word))
            if not path.is_absolute() or str(path).startswith(SYSTEM_PREFIXES):
                continue
            try:
                if not path.is_file():
                    continue
                with path.open("rb") as source:
                    if b"\0" in source.read(4096):
                        continue  # 実行バイナリは中身を走査しない（署名・配布元で評価する）
            except OSError:
                continue
            if path not in found:
                found.append(path)
    return found


def scan_settings(paths: list[Path]) -> tuple[list[dict], list[Path], list[dict]]:
    commands, scripts, issues = [], [], []
    for path in paths:
        try:
            data = load_settings(path)
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            # 解析エラーの文言は設定の中身を含み得るので、種類だけを残す
            issues.append({"path": str(path), "error": type(exc).__name__})
            continue
        for where, parts in configured_commands(data):
            text = " ".join(parts)
            hits: dict[str, list[str]] = {}
            find_hits(text, f"{path.name}{where}", hits)
            found = script_paths(parts)
            scripts.extend(found)
            commands.append({"source": str(path), "key": where, "command": mask(text)[:300],
                             "scripts": [str(p) for p in found], "counts": {k: len(v) for k, v in hits.items()}})
    return commands, scripts, issues


def write_private(path: Path, data: dict) -> None:
    # 排他的に作成し、既存のファイルやリンクを上書きしない
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as output:
        json.dump(data, output, ensure_ascii=False, indent=1)
        output.write("\n")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", action="append", default=[], help="スキル・プラグイン・フックを探すディレクトリ（複数可）")
    ap.add_argument("--file", action="append", default=[], help="個別に走査するフック・ラッパー・MCPスクリプト（複数可）")
    ap.add_argument("--settings", action="append", default=[],
                    help="フック・ステータスライン・通知・MCP のコマンドを読む設定ファイル（複数可）")
    ap.add_argument("--no-default-settings", action="store_true", help="既知の設定ファイルを読まない")
    ap.add_argument("--no-default-roots", action="store_true",
                    help="既知のAIツール用ディレクトリを探さない（--root は既定に追加される）")
    ap.add_argument("--out", required=True, type=Path, help="出力JSON（新しいファイル。親フォルダは既存）")
    ap.add_argument("--max-bytes", type=int, default=2_000_000)
    a = ap.parse_args(argv)
    if a.out.exists() or a.out.is_symlink() or not a.out.parent.is_dir():
        print("出力先は、既存のフォルダの中の新しいファイルにしてください", file=sys.stderr)
        return 2

    roots = [] if a.no_default_roots else [Path(os.path.expanduser(r)) for r in DEFAULT_ROOTS]
    roots += [Path(os.path.expanduser(r)) for r in a.root]
    roots = list(dict.fromkeys(r for r in roots if r.is_dir()))
    settings = [] if a.no_default_settings else [Path(os.path.expanduser(s)) for s in DEFAULT_SETTINGS]
    settings += [Path(os.path.expanduser(s)) for s in a.settings]
    settings = list(dict.fromkeys(s for s in settings if s.is_file()))
    commands, scripts, issues = scan_settings(settings)

    files = [Path(os.path.expanduser(f)) for f in a.file] + scripts
    pruned: dict = {"counts": {}, "examples": []}
    found_units, unfollowed = unit_dirs(roots, pruned)
    units = found_units + [f for f in dict.fromkeys(files) if f.is_file()]
    # 同じ実体をリンク経由と直接の両方で見つけた場合は1回だけ走査する
    seen, unique = set(), []
    for u in units:
        try:
            key = u.resolve()
        except (OSError, RuntimeError):
            key = u
        if key not in seen:
            seen.add(key)
            unique.append(u)
    results = [scan_unit(u, a.max_bytes) for u in unique]
    not_scanned_total: dict[str, int] = {}
    for r in results:
        for k, v in r.get("not_scanned_counts", {}).items():
            not_scanned_total[k] = not_scanned_total.get(k, 0) + v
    out = {"roots": [str(r) for r in roots], "settings": [str(s) for s in settings],
           "configured_commands": commands, "units": results, "issues": issues,
           "not_scanned_total": not_scanned_total, "unfollowed_links": unfollowed,
           "pruned_dirs": pruned,
           "note": "検出は確認候補。検出なしは安全の証明ではない。スクリプトや設定のコマンドは実行していない。"
                   "not_scanned・links・skipped_dirs・unfollowed_links・pruned_dirs は中身を走査していない（または一部だけ）"
                   "ものの一覧で、署名・配布元・目視で別に評価する。"}
    try:
        write_private(a.out, out)
    except OSError as exc:
        print(f"出力を書けませんでした: {exc}", file=sys.stderr)
        return 2
    flagged = [r for r in results if r["counts"]] + [c for c in commands if c["counts"]]
    print(f"units={len(results)} commands={len(commands)} flagged={len(flagged)} out={a.out}")
    if not_scanned_total or unfollowed:
        detail = " ".join(f"{k}={v}" for k, v in sorted(not_scanned_total.items()))
        print(f"not_scanned: {detail} unfollowed_links={len(unfollowed)}（JSON の各単位で確認する）")
    if issues:
        print(f"issues={len(issues)}（読めなかった設定ファイル。JSON の issues で確認する）")
    if pruned["counts"]:
        print("pruned_dirs: " + " ".join(f"{k}={v}" for k, v in sorted(pruned["counts"].items()))
              + "（単位の探索で中を見ていないフォルダ。JSON の pruned_dirs で確認する）")
    home = str(Path.home())
    for r in flagged:
        print(r.get("path", r.get("source", "")).replace(home, "~"), r.get("key", ""), r["counts"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
