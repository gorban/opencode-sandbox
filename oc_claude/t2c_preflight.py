"""L3 hop-by-hop O_NOFOLLOW competing-credential scanner for Claude T2c."""

from collections.abc import Callable, Sequence
import json
import os
from pathlib import Path
import re
import stat
import subprocess

from .t2c_launch import T2cRefusal, _strict_parse_settings_json
from .t2c_namespace import (
    _NonExecutableSystemFileError,
    _walk_trusted_system_file,
    systemd_user_bus_env,
)
from .t2c_protocol import MAX_JSON_DEPTH


MAX_CRED_CANDIDATE_BYTES = 1 * 1024 * 1024
_READ_CHUNK = 65_536
_OPEN_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_OPEN_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_COMPETING_SETTINGS_TOP_KEYS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper")
_COMPETING_SETTINGS_ENV_PREFIXES = ("ANTHROPIC_", "CLAUDE_CODE_OAUTH_", "CLAUDE_CODE_USE_")
_COMPETING_PROVIDER_NAMES = frozenset({"anthropic", "claude-agent", "claude-code"})
_COMPETING_OPTION_KEYS = ("apiKey", "api_key", "authToken", "token", "oauthToken", "headers")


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


def _open_file_under_dir_fd(
    dir_fd: int, name: str, *, uid: int, max_bytes: int,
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


def _stat_presence_under_dir_fd(dir_fd: int, name: str, *, label: str, uid: int) -> str | None:
    """Verify a presence-only credential candidate via lstat without opening or reading its bytes."""
    try:
        st = os.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    except OSError:
        return f"untrusted_cred_candidate:{label}"
    if not stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_size > MAX_CRED_CANDIDATE_BYTES:
        return f"untrusted_cred_candidate:{label}"
    return f"competing_cred:{label}"


def _inspect_explicit_outside_home(
    parent_dir: Path, name: str, *, label: str, uid: int, predicate, allow_jsonc: bool,
) -> str | None:
    """FIFO-safe, symlink-safe candidate inspection for a direct trusted parent directory outside home_dir."""
    try:
        dir_fd = os.open(parent_dir, _OPEN_DIR)
    except FileNotFoundError:
        return None
    except OSError:
        return f"untrusted_cred_candidate:{label}"
    try:
        if os.fstat(dir_fd).st_uid != uid:
            return f"untrusted_cred_candidate:{label}"
        if predicate is None:
            return _stat_presence_under_dir_fd(dir_fd, name, label=label, uid=uid)
        raw, status = _open_file_under_dir_fd(dir_fd, name, uid=uid, max_bytes=MAX_CRED_CANDIDATE_BYTES)
    finally:
        os.close(dir_fd)
    return _classify_candidate_bytes(raw, status, label=label, predicate=predicate, allow_jsonc=allow_jsonc)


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
        if predicate is None:
            return _stat_presence_under_dir_fd(dir_fd, filename, label=label, uid=uid)
        raw, fstatus = _open_file_under_dir_fd(
            dir_fd, filename, uid=uid, max_bytes=MAX_CRED_CANDIDATE_BYTES,
        )
    finally:
        os.close(dir_fd)
    return _classify_candidate_bytes(raw, fstatus, label=label, predicate=predicate, allow_jsonc=allow_jsonc)


_NOBODY_UID = 65534


def _is_host_ostree_home_link(
    cur: Path,
    *,
    leaf: Path,
    st: os.stat_result,
    run_host_root: Path | None,
) -> bool:
    if run_host_root is None or cur == leaf or st.st_uid not in (0, _NOBODY_UID):
        return False
    if cur != run_host_root / "home":
        return False
    try:
        return os.readlink(cur) in ("var/home", "/var/home")
    except OSError:
        return False


def _has_user_symlink_component(
    path: Path,
    *,
    run_host_root: Path | None = None,
) -> bool:
    cur = path
    while True:
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            pass
        except OSError:
            return True
        else:
            if (
                stat.S_ISLNK(st.st_mode)
                and st.st_uid != 0
                and not _is_host_ostree_home_link(cur, leaf=path, st=st, run_host_root=run_host_root)
            ):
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
        return _inspect_explicit_outside_home(
            parent, filename, label=label, uid=uid, predicate=predicate, allow_jsonc=allow_jsonc,
        )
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


_MAX_VOLUME_SCAN_STDOUT = 65_536
_SHORT_TMP_ROOT = Path("/", "tmp")
_RUN_HOST_ROOT = Path("/", "run", "host")
_MOUNTINFO_PATH = Path("/", "proc", "self", "mountinfo")
_HOST_USR_BIN = Path("/", "usr", "bin")


class WorkstationClaudePreflightError(T2cRefusal):
    """Fail-closed workstation prerequisite refusal shared by local and remote Claude launches."""

    def __init__(self, code: str, detail: str, hint: str) -> None:
        super().__init__(code, direction="host", message_type="preflight", refusal_class="upstream")
        self.detail = detail
        self.hint = hint


def _sanitize_ascii(text: str) -> str:
    return "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in text)


_VOLUME_SCAN_SCRIPT = """import json, os, stat, sys
MAX_BYTES = 1024 * 1024
MAX_DEPTH = 64
READ_CHUNK = 65536
OPEN_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
OPEN_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
TOP_KEYS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper")
ENV_PREFIXES = ("ANTHROPIC_", "CLAUDE_CODE_OAUTH_", "CLAUDE_CODE_USE_")
PROV_NAMES = frozenset({"anthropic", "claude-agent", "claude-code"})
OPT_KEYS = ("apiKey", "api_key", "authToken", "token", "oauthToken", "headers")
LINE_TERMS = ("\\n", "\\r", "\\u2028", "\\u2029")
def _no_dup(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("dup")
        out[k] = v
    return out
def _reject_const(_tok):
    raise ValueError("const")
def _strip_jsonc(text):
    out, idx, n, in_str = [], 0, len(text), False
    while idx < n:
        ch = text[idx]
        if in_str:
            out.append(ch)
            if ch == "\\\\" and idx + 1 < n:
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
        if text.startswith("//", idx):
            idx += 2
            while idx < n and text[idx] not in LINE_TERMS:
                idx += 1
            if idx < n:
                idx += 1
            out.append("\\n")
            continue
        if text.startswith("/*", idx):
            end = text.find("*/", idx + 2)
            if end < 0:
                raise ValueError("unclosed")
            idx = end + 2
            out.append("\\n")
            continue
        out.append(ch)
        idx += 1
    return "".join(out)
def _parse_json(raw, allow_jsonc):
    try:
        text = raw.decode("utf-8", errors="strict")
        if any(ord(c) < 32 and c not in ("\\t", "\\n", "\\r") for c in text):
            return None
        obj = json.loads(_strip_jsonc(text) if allow_jsonc else text, object_pairs_hook=_no_dup, parse_constant=_reject_const)
    except (ValueError, RecursionError):
        return None
    if type(obj) is not dict:
        return None
    stack = [(obj, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > MAX_DEPTH:
            return None
        for child in (node.values() if type(node) is dict else node):
            if type(child) in (dict, list):
                stack.append((child, depth + 1))
    return obj
def _has_settings(obj):
    if any(obj.get(k) for k in TOP_KEYS):
        return True
    env = obj.get("env")
    return type(env) is dict and any(type(k) is str and k.startswith(ENV_PREFIXES) and v for k, v in env.items())
def _has_claude_json(obj):
    return bool(obj.get("primaryApiKey") or obj.get("oauthAccount") or obj.get("claudeAiOauth"))
def _has_auth(obj):
    return any(type(k) is str and (k in PROV_NAMES or k.startswith("claude/")) and v for k, v in obj.items())
def _has_opencode(obj):
    provs = obj.get("provider")
    if type(provs) is not dict:
        return False
    for name, entry in provs.items():
        if type(name) is str and (name in PROV_NAMES or name.startswith("claude/")) and type(entry) is dict:
            if any(entry.get(k) for k in OPT_KEYS):
                return True
            opts = entry.get("options")
            if type(opts) is dict and any(opts.get(k) for k in OPT_KEYS):
                return True
    return False
def _read_bounded(fd):
    chunks, total = [], 0
    while True:
        chunk = os.read(fd, min(READ_CHUNK, MAX_BYTES - total + 1))
        if not chunk:
            return b"".join(chunks), "ok"
        total += len(chunk)
        if total > MAX_BYTES:
            return None, "too_large"
        chunks.append(chunk)
def _inspect(anchor_fd, rel_dirs, fname, label, uid, pred, allow_jsonc):
    cur_fd = os.dup(anchor_fd)
    for part in rel_dirs:
        try:
            nxt_fd = os.open(part, OPEN_DIR, dir_fd=cur_fd)
        except FileNotFoundError:
            os.close(cur_fd)
            return None
        except OSError:
            os.close(cur_fd)
            return f"untrusted_cred_candidate:{label}"
        os.close(cur_fd)
        cur_fd = nxt_fd
        if os.fstat(cur_fd).st_uid != uid:
            os.close(cur_fd)
            return f"untrusted_cred_candidate:{label}"
    try:
        if pred is None:
            try:
                st = os.lstat(fname, dir_fd=cur_fd)
            except FileNotFoundError:
                return None
            except OSError:
                return f"untrusted_cred_candidate:{label}"
            if not stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_size > MAX_BYTES:
                return f"untrusted_cred_candidate:{label}"
            return f"competing_cred:{label}"
        try:
            fd = os.open(fname, OPEN_FILE, dir_fd=cur_fd)
        except FileNotFoundError:
            return None
        except OSError:
            return f"untrusted_cred_candidate:{label}"
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_size > MAX_BYTES:
                return f"untrusted_cred_candidate:{label}"
            raw, status = _read_bounded(fd)
        finally:
            os.close(fd)
    finally:
        os.close(cur_fd)
    if raw is None or status != "ok":
        return f"untrusted_cred_candidate:{label}"
    obj = _parse_json(raw, allow_jsonc)
    if obj is None:
        return f"malformed_cred_candidate:{label}"
    return f"competing_cred:{label}" if pred(obj) else None
target = sys.argv[1] if len(sys.argv) > 1 else "/scan"
if target == "/scan":
    if os.getuid() != 0:
        raise SystemExit(2)
    uid = 0
else:
    uid = os.getuid()
try:
    root_fd = os.open(target, OPEN_DIR)
except OSError:
    print(json.dumps(["untrusted_cred_candidate:home_dir"]))
    raise SystemExit(0)
checks = (
    ((".claude",), ".credentials.json", "claude_credentials_json", None, False),
    ((".claude",), "settings.json", "claude_settings_json", _has_settings, False),
    ((".claude",), "settings.local.json", "claude_settings_local_json", _has_settings, False),
    ((), ".claude.json", "claude_dot_json", _has_claude_json, False),
    ((".local", "share", "opencode"), "auth.json", "opencode_auth_json", _has_auth, False),
    ((".config", "opencode"), "opencode.json", "opencode_config_json", _has_opencode, False),
    ((".config", "opencode"), "opencode.jsonc", "opencode_config_jsonc", _has_opencode, True),
)
findings = []
try:
    for rel_dirs, fname, label, pred, is_jsonc in checks:
        hit = _inspect(root_fd, rel_dirs, fname, label, uid, pred, is_jsonc)
        if hit is not None:
            findings.append(hit)
finally:
    os.close(root_fd)
print(json.dumps(sorted(findings)))
"""


_HOME_VOL_SCAN_FAILED = "untrusted_cred_candidate:home_vol_scan_failed"
_RELAY_IMAGE_PYTHON = "/usr/local/bin/python3"
_VOLUME_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z", re.ASCII)
_RELAY_IMAGE_RE = re.compile(
    r"(?:(?:sha256:)?[0-9a-f]{64}|[A-Za-z0-9][A-Za-z0-9._-]*(?:/[A-Za-z0-9][A-Za-z0-9._-]*)*"
    r"(?::[A-Za-z0-9_.-]{1,128})?(?:@sha256:[0-9a-f]{64})?)\Z",
    re.ASCII,
)
_SELINUX_LEVEL_RE = re.compile(r"s0:c(\d+),c(\d+)\Z", re.ASCII)


def _is_valid_volume_name(value: str) -> bool:
    return type(value) is str and _VOLUME_NAME_RE.fullmatch(value) is not None


def _is_valid_relay_image(value: str) -> bool:
    return type(value) is str and len(value) <= 256 and _RELAY_IMAGE_RE.fullmatch(value) is not None


def _is_valid_selinux_level(value: str) -> bool:
    if type(value) is not str:
        return False
    m = _SELINUX_LEVEL_RE.fullmatch(value)
    return m is not None and int(m.group(1)) != int(m.group(2))


def _parse_volume_scan_output(res: subprocess.CompletedProcess) -> tuple[str, ...]:
    if res.returncode != 0 or len(res.stdout) > _MAX_VOLUME_SCAN_STDOUT:
        return (_HOME_VOL_SCAN_FAILED,)
    try:
        parsed = json.loads(res.stdout.decode("utf-8", errors="strict"))
    except ValueError:
        return (_HOME_VOL_SCAN_FAILED,)
    if type(parsed) is not list or any(type(item) is not str or not item for item in parsed):
        return (_HOME_VOL_SCAN_FAILED,)
    return tuple(sorted(f"home_vol:{item}" for item in parsed))


def _build_volume_scan_args(volume_name: str, *, relay_image: str, selinux_level: str | None) -> list[str]:
    args = [
        "run", "--rm", "-i",
        "--pull=never",
        "--user=0:0",
        "--http-proxy=false",
        "--image-volume=ignore", "--log-driver=none",
        "--network=none", "--read-only",
        "--cap-drop=ALL", "--security-opt=no-new-privileges",
    ]
    if selinux_level is not None:
        args.extend(["--security-opt", f"label=level:{selinux_level}"])
    args.extend([
        "--pids-limit=32", "--memory=128m",
        "-v", f"{volume_name}:/scan:ro",
        "--entrypoint", _RELAY_IMAGE_PYTHON,
        relay_image, "-IB", "-",
    ])
    return args


def _probe_podman_volume_exists(
    volume_name: str,
    *,
    run_podman: Callable[..., subprocess.CompletedProcess],
    timeout_s: int,
) -> int | None:
    try:
        return run_podman("volume", "exists", volume_name, timeout=min(timeout_s, 10), check=False).returncode
    except Exception:
        return None


def scan_podman_volume_competing_credentials(
    volume_name: str,
    *,
    relay_image: str,
    run_podman: Callable[..., subprocess.CompletedProcess],
    selinux_level: str | None = None,
    timeout_s: int = 15,
) -> tuple[str, ...]:
    """Scan a Podman home_vol (/root) read-only via a self-contained stdin script with zero repo bind mounts."""
    findings: list[str] = []
    if (
        not _is_valid_volume_name(volume_name)
        or not _is_valid_relay_image(relay_image)
        or (selinux_level is not None and not _is_valid_selinux_level(selinux_level))
    ):
        findings.append("untrusted_cred_candidate:home_vol_invalid_spec")
    else:
        rc = _probe_podman_volume_exists(volume_name, run_podman=run_podman, timeout_s=timeout_s)
        if rc == 0:
            args = _build_volume_scan_args(volume_name, relay_image=relay_image, selinux_level=selinux_level)
            try:
                res = run_podman(
                    *args,
                    timeout=timeout_s,
                    check=False,
                    input_data=_VOLUME_SCAN_SCRIPT.encode("ascii"),
                )
            except Exception:
                findings.append(_HOME_VOL_SCAN_FAILED)
            else:
                findings.extend(_parse_volume_scan_output(res))
        elif rc != 1:
            findings.append("untrusted_cred_candidate:home_vol_probe_failed")
    return tuple(findings)


def _is_real_dir_nofollow(path: Path) -> bool:
    try:
        fd = os.open(path, _OPEN_DIR)
    except OSError:
        return False
    os.close(fd)
    return True


def _read_mountinfo_fstypes(mountinfo_path: Path) -> tuple[tuple[str, str], ...]:
    try:
        raw = mountinfo_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise WorkstationClaudePreflightError(
            "claude_path_not_host_shared",
            f"Cannot read mount table ({_sanitize_ascii(str(exc))})",
            "verify host/container mount namespace visibility",
        ) from exc
    mounts: list[tuple[str, str]] = []
    for line in raw.splitlines():
        left, sep, right = line.partition(" - ")
        if not sep:
            continue
        lparts = left.split(" ")
        rparts = right.split(" ")
        if len(lparts) >= 5 and rparts:
            mp = lparts[4].replace("\\040", " ").replace("\\011", "\t")
            mounts.append((mp, rparts[0]))
    mounts.reverse()
    mounts.sort(key=lambda item: len(item[0]), reverse=True)
    return tuple(mounts)


def _mount_fstype_for(resolved: Path, mounts: Sequence[tuple[str, str]]) -> str | None:
    target = str(resolved)
    for mp, fstype in mounts:
        if mp == "/" or target == mp or target.startswith(mp.rstrip("/") + "/"):
            return fstype
    return None


def _open_path_nofollow_stat(path: Path) -> os.stat_result | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        return os.fstat(fd)
    finally:
        os.close(fd)


def _verify_host_shared_path(
    path: Path,
    *,
    resolved_sandbox: Path,
    in_container: bool,
    run_host_root: Path,
    mounts: Sequence[tuple[str, str]],
    open_path_stat_fn: Callable[[Path], os.stat_result | None] = _open_path_nofollow_stat,
) -> None:
    if not path.is_absolute() or _has_user_symlink_component(path):
        raise WorkstationClaudePreflightError(
            "claude_path_not_host_shared",
            f"Claude unit path '{_sanitize_ascii(str(path))}' failed symlink custody verification",
            "keep Claude state, scripts, and temporary roots on host-shared non-symlink directories",
        )
    try:
        resolved = path.resolve(strict=True)
    except OSError as exc:
        raise WorkstationClaudePreflightError(
            "claude_path_not_host_shared",
            f"Claude unit path '{_sanitize_ascii(str(path))}' is unavailable",
            "verify that Claude state and scripts exist on host-shared storage",
        ) from exc
    if resolved == resolved_sandbox or resolved_sandbox in resolved.parents:
        raise WorkstationClaudePreflightError(
            "claude_path_inside_sandbox",
            f"Claude unit path '{_sanitize_ascii(str(resolved))}' resolves inside the agent sandbox",
            "keep all Claude scripts, binaries, and state outside ~/opencode-sandbox",
        )
    local_st = open_path_stat_fn(resolved)
    if local_st is None:
        raise WorkstationClaudePreflightError(
            "claude_path_not_host_shared",
            f"Claude unit path '{_sanitize_ascii(str(resolved))}' could not be opened safely",
            "verify directory permissions and ownership",
        )
    if not in_container:
        return
    if _mount_fstype_for(resolved, mounts) == "overlay":
        raise WorkstationClaudePreflightError(
            "claude_path_not_host_shared",
            f"Claude unit path '{_sanitize_ascii(str(resolved))}' resides on container-private overlay storage",
            "keep Claude scripts, binaries, and state on a host-shared directory visible under /run/host",
        )
    host_twin = run_host_root / resolved.relative_to("/")
    if _has_user_symlink_component(host_twin, run_host_root=run_host_root):
        raise WorkstationClaudePreflightError(
            "claude_path_not_host_shared",
            f"Host twin for '{_sanitize_ascii(str(resolved))}' contains an untrusted symlink",
            "verify /run/host mount integrity",
        )
    host_st = open_path_stat_fn(host_twin)
    if host_st is None or (local_st.st_dev, local_st.st_ino) != (host_st.st_dev, host_st.st_ino):
        raise WorkstationClaudePreflightError(
            "claude_path_not_host_shared",
            f"Claude unit path '{_sanitize_ascii(str(resolved))}' does not match host /run/host inode provenance",
            "run from a host-shared directory visible at the same path on the host",
        )


def _check_host_exec_binary(
    bin_dir: Path,
    name: str,
    *,
    root_dir: Path = Path("/"),
    allow_nobody_uid: bool = False,
    allow_symlinks: bool = False,
) -> str:
    """Early custody check for host bwrap/python3 (every parent dir, owner, non-writable, executable).

    For host /usr/bin/python3, this runs in the caller before systemd-run invokes /usr/bin/python3.
    Because t2c_egress_bridge.py itself runs inside host /usr/bin/python3, any host-side check of
    /usr/bin/python3 inside that bridge is an early diagnostic rather than an independent pre-exec
    trust boundary against a compromised host interpreter.
    """
    target = bin_dir / name
    display_target = (root_dir / str(target).lstrip("/")) if root_dir != Path("/") else target
    try:
        return _walk_trusted_system_file(
            str(target),
            root_dir=str(root_dir),
            allow_nobody_uid=allow_nobody_uid,
            require_executable=True,
            allow_symlinks=allow_symlinks,
            refusal_code="untrusted_host_binary",
            refusal_field=name,
        )
    except FileNotFoundError as exc:
        raise WorkstationClaudePreflightError(
            "claude_host_binary_missing",
            f"Host binary '{_sanitize_ascii(str(display_target))}' is missing",
            "install bubblewrap and python3 on the workstation host",
        ) from exc
    except _NonExecutableSystemFileError as exc:
        raise WorkstationClaudePreflightError(
            "claude_host_binary_missing",
            f"Host binary '{_sanitize_ascii(str(display_target))}' is not executable",
            "install executable bubblewrap and python3 on the workstation host",
        ) from exc
    except T2cRefusal as exc:
        raise WorkstationClaudePreflightError(
            "claude_host_binary_untrusted",
            f"Host binary '{_sanitize_ascii(str(display_target))}' failed root-owned custody verification",
            "ensure host /usr/bin/bwrap, /usr/bin/python3, and all parent directories are root-owned and not group/world-writable",
        ) from exc


def verify_workstation_claude_host(
    *,
    bus_env_fn: Callable[[], dict[str, str]] = systemd_user_bus_env,
    run_cmd: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
    run_host_root: Path = _RUN_HOST_ROOT,
    host_bin_dir: Path = _HOST_USR_BIN,
    systemctl_bin: str = "/usr/bin/systemctl",
) -> bool:
    """Verify workstation systemd user bus and host bwrap/python3 custody; returns True when inside a container."""
    try:
        bus_env = bus_env_fn()
        res = run_cmd(
            [systemctl_bin, "--user", "show", "-p", "Version"],
            env=bus_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=5.0,
            check=False,
        )
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        raise WorkstationClaudePreflightError(
            "claude_systemd_bus_unavailable",
            f"Workstation systemd user bus check failed ({_sanitize_ascii(str(exc))})",
            "ensure the workstation systemd user session is running",
        ) from exc
    if res.returncode != 0 or b"Version=" not in res.stdout:
        raise WorkstationClaudePreflightError(
            "claude_systemd_bus_unavailable",
            "Workstation systemd user bus did not answer version probe",
            "ensure the workstation systemd user session is running",
        )
    in_container = _is_real_dir_nofollow(run_host_root)
    if in_container:
        _check_host_exec_binary(
            _HOST_USR_BIN, "bwrap", root_dir=run_host_root, allow_nobody_uid=True, allow_symlinks=False,
        )
        _check_host_exec_binary(
            _HOST_USR_BIN, "python3", root_dir=run_host_root, allow_nobody_uid=True, allow_symlinks=True,
        )
    else:
        _check_host_exec_binary(
            host_bin_dir, "bwrap", root_dir=Path("/"), allow_nobody_uid=False, allow_symlinks=False,
        )
        _check_host_exec_binary(
            host_bin_dir, "python3", root_dir=Path("/"), allow_nobody_uid=False, allow_symlinks=True,
        )
    return in_container


def verify_workstation_claude_preflight(
    paths_to_check: Sequence[Path],
    *,
    sandbox_root: Path,
    bus_env_fn: Callable[[], dict[str, str]] = systemd_user_bus_env,
    run_cmd: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
    run_host_root: Path = _RUN_HOST_ROOT,
    mountinfo_path: Path = _MOUNTINFO_PATH,
    host_bin_dir: Path = _HOST_USR_BIN,
    systemctl_bin: str = "/usr/bin/systemctl",
    open_path_stat_fn: Callable[[Path], os.stat_result | None] = _open_path_nofollow_stat,
) -> None:
    """Verify workstation systemd user bus, host bwrap/python3, and host-shared unit_argv paths."""
    in_container = verify_workstation_claude_host(
        bus_env_fn=bus_env_fn,
        run_cmd=run_cmd,
        run_host_root=run_host_root,
        host_bin_dir=host_bin_dir,
        systemctl_bin=systemctl_bin,
    )
    mounts = _read_mountinfo_fstypes(mountinfo_path) if in_container else ()
    resolved_sb = sandbox_root.resolve(strict=False)
    for unit_path in paths_to_check:
        _verify_host_shared_path(
            unit_path,
            resolved_sandbox=resolved_sb,
            in_container=in_container,
            run_host_root=run_host_root,
            mounts=mounts,
            open_path_stat_fn=open_path_stat_fn,
        )


def claude_unit_paths_for_plan(plan, *, script_dir: Path, fallback_bridge: Path | None = None) -> list[Path]:
    """Collect workstation paths required by admitted Claude T2c slots."""
    candidate_bridge = script_dir / "oc_claude" / "t2c_egress_bridge.py"
    if candidate_bridge.exists():
        bridge_path = candidate_bridge
    elif fallback_bridge is not None:
        bridge_path = fallback_bridge
    else:
        bridge_path = Path(__file__).resolve().with_name("t2c_egress_bridge.py")
    paths: list[Path] = [bridge_path, _SHORT_TMP_ROOT]
    for item in plan.admitted:
        if item.spec.kind != "claude":
            continue
        snap = item.handle
        install_root = getattr(snap, "install_root", None)
        config_dir = getattr(snap, "config_dir", None)
        if isinstance(install_root, Path) and isinstance(config_dir, Path):
            paths.append(install_root)
            paths.append(config_dir)
    return paths
