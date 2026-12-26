"""Stage 0 host-trusted gate and L3 hop-by-hop O_NOFOLLOW competing-credential scanner for Claude T2c."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import os
from pathlib import Path
import stat
import tomllib

from .t2c_launch import _strict_parse_settings_json
from .t2c_protocol import MAX_JSON_DEPTH


STAGE0_FILENAME = "claude-stage0.toml"
_STAGE0_ALLOWED_KEYS = frozenset({"authorized", "remote_authorized"})
_STAGE0_PLACEMENTS = frozenset({"sandbox", "remote"})
MAX_STAGE0_FILE_BYTES = 4 * 1024
MAX_CRED_CANDIDATE_BYTES = 1 * 1024 * 1024
_READ_CHUNK = 65_536
_OPEN_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_OPEN_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_STICKY_TMP = Path("/", "tmp")
_COMPETING_SETTINGS_TOP_KEYS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper")
_COMPETING_SETTINGS_ENV_PREFIXES = ("ANTHROPIC_", "CLAUDE_CODE_OAUTH_", "CLAUDE_CODE_USE_")
_COMPETING_PROVIDER_NAMES = frozenset({"anthropic", "claude-agent", "claude-code"})
_COMPETING_OPTION_KEYS = ("apiKey", "api_key", "authToken", "token", "oauthToken", "headers")


@dataclass(frozen=True, slots=True)
class Stage0Status:
    """Result of checking the single host-trusted Stage 0 authorization file."""

    authorized: bool
    reason: str


def _is_inside(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        pass
    try:
        parent_st = os.stat(parent)
    except OSError:
        return False
    target_id = (parent_st.st_dev, parent_st.st_ino)
    for ancestor in (path, *path.parents):
        try:
            anc_st = os.stat(ancestor)
        except OSError:
            continue
        if (anc_st.st_dev, anc_st.st_ino) == target_id:
            return True
    return False


def _read_bounded_fd(fd: int, max_bytes: int) -> tuple[bytes | None, str]:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, min(_READ_CHUNK, max_bytes - total + 1))
        if not chunk:
            return b"".join(chunks), "ok"
        total += len(chunk)
        if total > max_bytes:
            return None, "file_too_large"
        chunks.append(chunk)


def _check_ancestors_trusted(resolved_dir: Path, *, uid: int) -> bool:
    for ancestor in (resolved_dir, *resolved_dir.parents):
        try:
            st = ancestor.stat()
        except OSError:
            return False
        if not stat.S_ISDIR(st.st_mode):
            return False
        if ancestor == _STICKY_TMP and st.st_uid in (0, 65534) and bool(st.st_mode & stat.S_ISVTX):
            continue
        if st.st_uid not in (0, uid) or (stat.S_IMODE(st.st_mode) & 0o022):
            return False
    return True


def _open_file_under_dir_fd(
    dir_fd: int, name: str, *, uid: int, max_bytes: int, require_0600: bool,
) -> tuple[bytes | None, str]:
    try:
        fd = os.open(name, _OPEN_FILE, dir_fd=dir_fd)
    except FileNotFoundError:
        return None, "missing"
    except OSError:
        return None, "untrusted_file"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_size > max_bytes:
            return None, "untrusted_file"
        if require_0600 and (stat.S_IMODE(st.st_mode) & 0o077):
            return None, "insecure_mode"
        return _read_bounded_fd(fd, max_bytes)
    finally:
        os.close(fd)


def _open_rel_dir_nofollow(anchor_fd: int, rel_parts: Sequence[str], *, uid: int) -> tuple[int | None, str]:
    cur_fd = os.dup(anchor_fd)
    for part in rel_parts:
        try:
            next_fd = os.open(part, _OPEN_DIR, dir_fd=cur_fd)
        except FileNotFoundError:
            os.close(cur_fd)
            return None, "missing"
        except OSError:
            os.close(cur_fd)
            return None, "untrusted_parent"
        os.close(cur_fd)
        cur_fd = next_fd
        st = os.fstat(cur_fd)
        if st.st_uid != uid:
            os.close(cur_fd)
            return None, "untrusted_parent"
    return cur_fd, "ok"


def _open_regular_nofollow(
    parent_dir: Path, name: str, *, uid: int, max_bytes: int, require_0600: bool,
) -> tuple[bytes | None, str]:
    """FIFO-safe, symlink-safe bounded file reader for a direct trusted parent directory."""
    try:
        dir_fd = os.open(parent_dir, _OPEN_DIR)
    except FileNotFoundError:
        return None, "missing"
    except OSError:
        return None, "untrusted_parent"
    try:
        dir_st = os.fstat(dir_fd)
        if dir_st.st_uid != uid or (require_0600 and (stat.S_IMODE(dir_st.st_mode) & 0o022)):
            return None, "untrusted_parent"
        return _open_file_under_dir_fd(dir_fd, name, uid=uid, max_bytes=max_bytes, require_0600=require_0600)
    finally:
        os.close(dir_fd)


def _validate_stage0_parsed(parsed: Mapping[str, object], *, placement: str) -> Stage0Status:
    if (
        not parsed
        or not set(parsed).issubset(_STAGE0_ALLOWED_KEYS)
        or any(type(v) is not bool for v in parsed.values())
        or parsed.get("authorized") is not True
    ):
        return Stage0Status(False, "stage0_not_authorized")
    if placement == "remote":
        if parsed.get("remote_authorized") is not True:
            return Stage0Status(False, "stage0_remote_not_authorized")
        return Stage0Status(True, "stage0_remote_authorized")
    return Stage0Status(True, "stage0_authorized")


def check_stage0_authorization(
    config_root: Path,
    *,
    sandbox_root: Path,
    expected_uid: int | None = None,
    placement: str = "sandbox",
) -> Stage0Status:
    """Check ~/.config/oc-sandbox/claude-stage0.toml with zero extra host probes when absent."""
    uid = os.getuid() if expected_uid is None else expected_uid
    if placement not in _STAGE0_PLACEMENTS:
        return Stage0Status(False, "invalid_stage0_placement")
    if not isinstance(config_root, Path) or not config_root.is_absolute() or not isinstance(sandbox_root, Path) or not sandbox_root.is_absolute():
        return Stage0Status(False, "invalid_stage0_root")
    if config_root.is_symlink():
        return Stage0Status(False, "stage0_untrusted_parent")
    resolved_cfg = config_root.resolve(strict=False)
    resolved_sbox = sandbox_root.resolve(strict=False)
    if _is_inside(resolved_cfg, resolved_sbox):
        return Stage0Status(False, "stage0_inside_sandbox")
    raw, status = _open_regular_nofollow(
        config_root, STAGE0_FILENAME, uid=uid, max_bytes=MAX_STAGE0_FILE_BYTES, require_0600=True,
    )
    if raw is None:
        return Stage0Status(False, "stage0_absent" if status == "missing" else f"stage0_{status}")
    if not _check_ancestors_trusted(resolved_cfg, uid=uid):
        return Stage0Status(False, "stage0_untrusted_parent")
    try:
        parsed = tomllib.loads(raw.decode("utf-8", errors="strict"))
    except ValueError:
        return Stage0Status(False, "stage0_invalid_toml")
    return _validate_stage0_parsed(parsed, placement=placement)


_JSONC_LINE_TERMS = ("\n", "\r", "\u2028", "\u2029")


def _skip_jsonc_comment(text: str, idx: int, length: int) -> int | None:
    if text.startswith("//", idx):
        pos = idx + 2
        while pos < length and text[pos] not in _JSONC_LINE_TERMS:
            pos += 1
        return pos + 1 if pos < length else pos
    if text.startswith("/*", idx):
        end = text.find("*/", idx + 2)
        if end < 0:
            raise ValueError("unclosed_jsonc_comment")
        return end + 2
    return None


def _strip_jsonc_comments(text: str) -> str:
    out: list[str] = []
    idx, length = 0, len(text)
    in_str = False
    while idx < length:
        ch = text[idx]
        if in_str:
            out.append(ch)
            if ch == "\\" and idx + 1 < length:
                out.append(text[idx + 1])
                idx += 2
                continue
            if ch == '"':
                in_str = False
            idx += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            idx += 1
            continue
        skipped = _skip_jsonc_comment(text, idx, length)
        if skipped is not None:
            out.append("\n")
            idx = skipped
            continue
        out.append(ch)
        idx += 1
    return "".join(out)


def _parse_bounded_json(raw: bytes, *, allow_jsonc: bool = False) -> dict | None:
    try:
        text = raw.decode("utf-8", errors="strict")
        obj = _strict_parse_settings_json(_strip_jsonc_comments(text) if allow_jsonc else text)
    except (ValueError, RecursionError):
        return None
    if type(obj) is not dict:
        return None
    stack: list[tuple[object, int]] = [(obj, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            return None
        children = node.values() if type(node) is dict else node
        for child in children:
            if type(child) in (dict, list):
                stack.append((child, depth + 1))
    return obj


def _has_competing_auth_json(obj: dict) -> bool:
    for key, val in obj.items():
        if type(key) is str and (key in _COMPETING_PROVIDER_NAMES or key.startswith("claude/")) and val:
            return True
    return False


def _has_competing_claude_settings(obj: dict) -> bool:
    if any(obj.get(k) for k in _COMPETING_SETTINGS_TOP_KEYS):
        return True
    env = obj.get("env")
    if type(env) is dict:
        for k, v in env.items():
            if type(k) is str and k.startswith(_COMPETING_SETTINGS_ENV_PREFIXES) and v:
                return True
    return False


def _has_competing_claude_json(obj: dict) -> bool:
    return bool(obj.get("primaryApiKey") or obj.get("oauthAccount") or obj.get("claudeAiOauth"))


def _has_competing_opencode_config(obj: dict) -> bool:
    providers = obj.get("provider")
    if type(providers) is not dict:
        return False
    for name, entry in providers.items():
        if type(name) is str and (name in _COMPETING_PROVIDER_NAMES or name.startswith("claude/")) and type(entry) is dict:
            if any(entry.get(k) for k in _COMPETING_OPTION_KEYS):
                return True
            opts = entry.get("options")
            if type(opts) is dict and any(opts.get(k) for k in _COMPETING_OPTION_KEYS):
                return True
    return False


def _classify_candidate_bytes(
    raw: bytes | None, status: str, *, label: str, predicate, allow_jsonc: bool,
) -> str | None:
    if raw is None:
        return None if status == "missing" else f"untrusted_cred_candidate:{label}"
    if predicate is None:
        return f"competing_cred:{label}"
    obj = _parse_bounded_json(raw, allow_jsonc=allow_jsonc)
    if obj is None:
        return f"malformed_cred_candidate:{label}"
    if predicate(obj):
        return f"competing_cred:{label}"
    return None


def _inspect_rel_candidate(
    anchor_fd: int, rel_dirs: Sequence[str], filename: str, *, label: str, uid: int,
    predicate=None, allow_jsonc: bool = False,
) -> str | None:
    dir_fd, status = _open_rel_dir_nofollow(anchor_fd, rel_dirs, uid=uid)
    if dir_fd is None:
        return None if status == "missing" else f"untrusted_cred_candidate:{label}"
    try:
        raw, fstatus = _open_file_under_dir_fd(
            dir_fd, filename, uid=uid, max_bytes=MAX_CRED_CANDIDATE_BYTES, require_0600=False,
        )
    finally:
        os.close(dir_fd)
    return _classify_candidate_bytes(raw, fstatus, label=label, predicate=predicate, allow_jsonc=allow_jsonc)


def _has_user_symlink_component(path: Path) -> bool:
    cur = path
    while True:
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            pass
        except OSError:
            return True
        else:
            if stat.S_ISLNK(st.st_mode) and st.st_uid != 0:
                return True
        if cur == cur.parent:
            return False
        cur = cur.parent


def _inspect_explicit_dir_candidate(
    home_fd: int, home_dir: Path, parent: Path, filename: str, *, label: str, uid: int,
    predicate=None, allow_jsonc: bool = False,
) -> str | None:
    try:
        rel = parent.relative_to(home_dir)
    except ValueError:
        if _has_user_symlink_component(parent):
            return f"untrusted_cred_candidate:{label}"
        raw, status = _open_regular_nofollow(
            parent, filename, uid=uid, max_bytes=MAX_CRED_CANDIDATE_BYTES, require_0600=False,
        )
        return _classify_candidate_bytes(raw, status, label=label, predicate=predicate, allow_jsonc=allow_jsonc)
    return _inspect_rel_candidate(home_fd, rel.parts, filename, label=label, uid=uid, predicate=predicate, allow_jsonc=allow_jsonc)


def _scan_extra_claude_dir(
    home_fd: int, home_dir: Path, extra_dir: Path, idx: int, *, uid: int, findings: list[str],
) -> None:
    prefix = f"extra_claude_config_{idx}"
    for fname, suffix, pred in (
        (".credentials.json", "credentials_json", None),
        ("settings.json", "settings_json", _has_competing_claude_settings),
        ("settings.local.json", "settings_local_json", _has_competing_claude_settings),
    ):
        hit = _inspect_explicit_dir_candidate(
            home_fd, home_dir, extra_dir, fname, label=f"{prefix}_{suffix}", uid=uid, predicate=pred,
        )
        if hit is not None:
            findings.append(hit)


_DOT_CLAUDE = ".claude"
_DOT_CONFIG = ".config"
_AUTH_JSON = "auth.json"
_REL_CLAUDE_CHECKS = (
    ((_DOT_CLAUDE,), ".credentials.json", "claude_credentials_json", None, False),
    ((_DOT_CLAUDE,), "settings.json", "claude_settings_json", _has_competing_claude_settings, False),
    ((_DOT_CLAUDE,), "settings.local.json", "claude_settings_local_json", _has_competing_claude_settings, False),
    ((), ".claude.json", "claude_dot_json", _has_competing_claude_json, False),
)
_REL_OPENCODE_CHECKS = (
    ((".local", "share", "opencode"), _AUTH_JSON, "opencode_auth_json", _has_competing_auth_json, False),
    ((_DOT_CONFIG, "opencode"), "opencode.json", "opencode_config_json", _has_competing_opencode_config, False),
    ((_DOT_CONFIG, "opencode"), "opencode.jsonc", "opencode_config_jsonc", _has_competing_opencode_config, True),
)


def _scan_anchor_rel_checks(
    anchor_fd: int, checks, *, label_prefix: str, uid: int, findings: list[str],
) -> None:
    for rel_dirs, fname, label, pred, is_jsonc in checks:
        hit = _inspect_rel_candidate(
            anchor_fd, rel_dirs, fname, label=f"{label_prefix}{label}", uid=uid, predicate=pred, allow_jsonc=is_jsonc,
        )
        if hit is not None:
            findings.append(hit)


def _scan_rel_cwd_ancestors(home_fd: int, rel_cwd: str, *, uid: int, findings: list[str]) -> None:
    parts = rel_cwd.split("/")
    if any(not p or p in (".", "..") or "\x00" in p for p in parts):
        findings.append("untrusted_cred_candidate:cwd")
        return
    cur_fd = os.dup(home_fd)
    try:
        for depth, part in enumerate(parts, start=1):
            try:
                nxt_fd = os.open(part, _OPEN_DIR, dir_fd=cur_fd)
            except OSError:
                findings.append(f"untrusted_cred_candidate:cwd_{depth}")
                return
            os.close(cur_fd)
            cur_fd = nxt_fd
            if os.fstat(cur_fd).st_uid != uid:
                findings.append(f"untrusted_cred_candidate:cwd_{depth}")
                return
            _scan_anchor_rel_checks(cur_fd, (*_REL_CLAUDE_CHECKS, *_REL_OPENCODE_CHECKS), label_prefix=f"cwd_{depth}:", uid=uid, findings=findings)
    finally:
        os.close(cur_fd)


def scan_competing_credentials(
    *,
    home_dir: Path,
    opencode_config_dir: Path | None = None,
    opencode_data_dir: Path | None = None,
    extra_claude_config_dirs: Sequence[Path] = (),
    rel_cwd: str = "",
    expected_uid: int | None = None,
) -> tuple[str, ...]:
    """L3 hop-by-hop O_NOFOLLOW, FIFO-safe scanner over the fixed competing Claude credential candidate set."""
    uid = os.getuid() if expected_uid is None else expected_uid
    findings: list[str] = []
    try:
        home_fd = os.open(home_dir, _OPEN_DIR)
    except OSError:
        return ("untrusted_cred_candidate:home_dir",)
    try:
        _scan_anchor_rel_checks(home_fd, _REL_CLAUDE_CHECKS, label_prefix="", uid=uid, findings=findings)
        if opencode_data_dir is None:
            hit = _inspect_rel_candidate(home_fd, (".local", "share", "opencode"), _AUTH_JSON, label="opencode_auth_json", uid=uid, predicate=_has_competing_auth_json)
        else:
            hit = _inspect_explicit_dir_candidate(home_fd, home_dir, opencode_data_dir, _AUTH_JSON, label="opencode_auth_json", uid=uid, predicate=_has_competing_auth_json)
        if hit is not None:
            findings.append(hit)
        for fname, label, is_jsonc in (("opencode.json", "opencode_config_json", False), ("opencode.jsonc", "opencode_config_jsonc", True)):
            if opencode_config_dir is None:
                hit = _inspect_rel_candidate(home_fd, (_DOT_CONFIG, "opencode"), fname, label=label, uid=uid, predicate=_has_competing_opencode_config, allow_jsonc=is_jsonc)
            else:
                hit = _inspect_explicit_dir_candidate(home_fd, home_dir, opencode_config_dir, fname, label=label, uid=uid, predicate=_has_competing_opencode_config, allow_jsonc=is_jsonc)
            if hit is not None:
                findings.append(hit)
        for idx, extra_dir in enumerate(extra_claude_config_dirs):
            _scan_extra_claude_dir(home_fd, home_dir, extra_dir, idx, uid=uid, findings=findings)
        if rel_cwd:
            _scan_rel_cwd_ancestors(home_fd, rel_cwd, uid=uid, findings=findings)
    finally:
        os.close(home_fd)
    return tuple(sorted(findings))
