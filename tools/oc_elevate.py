#!/usr/bin/env python3
"""Shared elevated-command consent, explanation, and execution helper."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import termios
from typing import TextIO

PKEXEC_BIN = "/usr/bin/pkexec"
SUDO_BIN = "/usr/bin/sudo"
DEFAULT_TTY_PATH = "/dev/tty"
SEMODULE_DIRS: tuple[str, ...] = ("/usr/sbin", "/usr/bin", "/sbin", "/bin")
ELEVATED_TIMEOUT_SECONDS = 120
FAILED_EXIT_CODE = 1
DECLINED_EXIT_CODE = 10
NO_TTY_EXIT_CODE = 11
NO_AGENT_EXIT_CODE = 12
AUTH_FAILED_EXIT_CODE = 13
TIMEOUT_EXIT_CODE = 124
_PKEXEC_NOT_EXEC_ERR = b"pkexec is not executable; no password window could be shown\n"

_DEFAULT_PROG = "oc-sandbox"
_POLICY_BASENAME = "oc_chromium.cil"
_UDICA_TEMPLATE_PATHS: tuple[str, ...] = (
    "/usr/share/udica/templates/base_container.cil",
    "/usr/share/udica/templates/net_container.cil",
)
_PATH_ALPHABET: tuple[str, ...] = (
    "/", "-", "_", ".", "@", ":", "+", " ",
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9",
    "A", "B", "C", "D", "E", "F", "G", "H", "I", "J", "K", "L", "M",
    "N", "O", "P", "Q", "R", "S", "T", "U", "V", "W", "X", "Y", "Z",
    "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m",
    "n", "o", "p", "q", "r", "s", "t", "u", "v", "w", "x", "y", "z",
)
_OUTCOME_OK = "ok"
_OUTCOME_DECLINED = "declined"
_OUTCOME_NO_TTY = "no_tty"
_OUTCOME_NO_AGENT = "no_agent"
_OUTCOME_AUTH_FAILED = "auth_failed"
_OUTCOME_TIMED_OUT = "timed_out"
_OUTCOME_FAILED = "failed"
_DECISION_APPROVED = "approved"
_SUDO_AUTH_MARKERS: tuple[bytes, ...] = (
    b"incorrect password",
    b"not in the sudoers",
    b"authentication failure",
    b"sorry, try again",
    b"a password is required",
)

_WINDOW_PROMPT_TEXT = "Open the password window now? [Y/n] "
_TERMINAL_PROMPT_TEXT = "Continue to the password prompt now? [Y/n] "
_WINDOW_WAITING_TEXT = "Waiting for the password window (up to 2 minutes)..."
_TERMINAL_WAITING_TEXT = "Waiting for administrator authentication in this terminal (up to 2 minutes)..."
_NO_TTY_TEXT = "No interactive terminal is available to confirm this administrator step; skipping."
_EOF_TEXT = "Input ended before this administrator step was confirmed; skipping."
_MAX_TTY_LINE = 128
_SAFE_BARE_PROG_RE = re.compile(r"^[\w./@:+][\w./@:+-]*\Z", re.ASCII)
_STEP_ARG_RE = re.compile(r"^([1-9]\d*)/([1-9]\d*)\Z")


class ElevationError(ValueError):
    """Raised when an elevation request fails validation."""


def _has_control_chars(text: str) -> bool:
    return any(ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in text)


def _sanitize_terminal_text(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace")
    return "".join(
        ch if (ch in ("\n", "\t") or (ord(ch) >= 32 and not (127 <= ord(ch) <= 159))) else f"\\x{ord(ch):02x}"
        for ch in text
    )


def sanitize_prog(raw: str | None) -> str:
    """Return a shell-safe, control-character-free display name for the invoked launcher."""
    if not isinstance(raw, str) or not raw or raw.startswith("-") or _has_control_chars(raw):
        return _DEFAULT_PROG
    if _SAFE_BARE_PROG_RE.fullmatch(raw):
        return raw
    return shlex.quote(raw)


def _format_timeout_phrase(timeout_seconds: int) -> str:
    if timeout_seconds == 120:
        return "2 minutes"
    return f"{timeout_seconds} seconds"


def _validate_step(step_index: int | None, step_total: int | None) -> None:
    if (step_index is None) != (step_total is None):
        raise ElevationError("step_index and step_total must both be set or both be None")
    if step_index is not None and (
        isinstance(step_index, bool)
        or not isinstance(step_index, int)
        or isinstance(step_total, bool)
        or not isinstance(step_total, int)
        or step_index < 1
        or step_total < step_index
    ):
        raise ElevationError("step_index and step_total must satisfy 1 <= step_index <= step_total")


@dataclass(frozen=True)
class ElevationNotice:
    """Mandatory plain-language explanation shown before any elevated command runs."""

    headline: str
    purpose: str
    reason: str
    artifacts: tuple[str, ...]
    decline_effect: str
    timeout_seconds: int = ELEVATED_TIMEOUT_SECONDS
    step_index: int | None = None
    step_total: int | None = None

    def __post_init__(self) -> None:
        for field_name in ("headline", "purpose", "reason", "decline_effect"):
            val = getattr(self, field_name)
            if not isinstance(val, str) or not val.strip():
                raise ElevationError(f"{field_name} must be a non-empty string")
        if (
            not isinstance(self.artifacts, tuple)
            or not self.artifacts
            or any(not isinstance(item, str) or not item.strip() for item in self.artifacts)
        ):
            raise ElevationError("artifacts must be a non-empty tuple of non-empty strings")
        if (
            isinstance(self.timeout_seconds, bool)
            or not isinstance(self.timeout_seconds, int)
            or not 1 <= self.timeout_seconds <= 300
        ):
            raise ElevationError("timeout_seconds must be an integer between 1 and 300")
        _validate_step(self.step_index, self.step_total)


@dataclass(frozen=True)
class ElevationResult:
    """Structured outcome of an elevated command attempt."""

    outcome: str  # "ok" | "declined" | "no_tty" | "timed_out" | "failed"
    returncode: int
    stdout: bytes = b""
    stderr: bytes = b""


@dataclass(frozen=True)
class ConsentGrant:
    """Proof that prompt_elevation_consent displayed and confirmed a specific ElevationNotice."""

    notice: ElevationNotice
    graphical: bool = True


def _is_executable_file(path: Path) -> bool:
    return path.is_file() and os.access(path, os.X_OK)


def _path_present(path: Path) -> bool:
    return path.exists() or path.is_symlink()


def select_elevators(
    *,
    pkexec_bin: str = PKEXEC_BIN,
    sudo_bin: str = SUDO_BIN,
) -> list[list[str]]:
    """Return fixed-path elevator prefixes (pkexec first; sudo fallback only if pkexec is absent)."""
    pk_path = Path(pkexec_bin)
    if _is_executable_file(pk_path):
        elevators: list[list[str]] = [[pkexec_bin]]
        if _is_executable_file(Path(sudo_bin)):
            elevators.append([sudo_bin])
        return elevators
    if _path_present(pk_path):
        # pkexec exists but is not executable: never silently switch to sudo.
        return [[pkexec_bin]]
    return [[sudo_bin]]


def _normalize_prefixes(
    elevator: Sequence[str] | None,
    *,
    pkexec_bin: str,
    sudo_bin: str,
) -> list[list[str]]:
    if elevator is None:
        return select_elevators(pkexec_bin=pkexec_bin, sudo_bin=sudo_bin)
    if not elevator or any(not isinstance(part, str) or not part for part in elevator):
        raise ElevationError("elevator must be a non-empty sequence of non-empty strings")
    return [list(elevator)]


def uses_graphical_prompt(
    elevator: Sequence[str] | None = None,
    *,
    pkexec_bin: str = PKEXEC_BIN,
    sudo_bin: str = SUDO_BIN,
) -> bool:
    """Return True when pkexec will open a system password window, False when sudo prompts in terminal."""
    prefixes = _normalize_prefixes(elevator, pkexec_bin=pkexec_bin, sudo_bin=sudo_bin)
    return prefixes[0] == [pkexec_bin]


def format_step_headline(
    topic: str,
    *,
    is_update: bool = False,
    step: tuple[int | None, int | None] = (None, None),
) -> str:
    """Format a plain-language elevation headline with optional multi-step progress."""
    _validate_step(step[0], step[1])
    if step[1] is not None and step[1] > 1:
        if is_update:
            return f"Step {step[0]} of {step[1]} needs your password again, because the files have changed: {topic}"
        return f"Step {step[0]} of {step[1]} needs your password: {topic}"
    if is_update:
        return f"Your password is needed again, because the files have changed: {topic}"
    return f"Your password is needed: {topic}"


def format_notice(notice: ElevationNotice, *, graphical: bool = True) -> str:
    """Render the mandatory plain-language explanation shown before prompting."""
    if not isinstance(notice, ElevationNotice):
        raise ElevationError("notice must be an ElevationNotice")
    timeout_phrase = _format_timeout_phrase(notice.timeout_seconds)
    if graphical:
        prompt_desc = (
            f"  A password window of your system opens next. It can be hidden behind other windows "
            f"and closes after {timeout_phrase}."
        )
    else:
        prompt_desc = (
            f"  Your administrator password will be asked here in this terminal "
            f"(closes after {timeout_phrase})."
        )
    lines: list[str] = [notice.headline]
    lines.extend(f"  {para}" for para in notice.purpose.splitlines())
    lines.append(f"  {notice.reason}")
    lines.extend(f"    {item}" for item in notice.artifacts)
    lines.append(prompt_desc)
    lines.extend(f"  {para}" for para in notice.decline_effect.splitlines())
    return "\n".join(lines) + "\n"


def _interpret_answer(raw: str) -> bool:
    stripped = raw.strip().lower()
    return stripped in ("", "y", "yes")


def _read_tty_line(tty_path: str, prompt: str) -> tuple[str, str | None]:
    """Read one line from tty_path after flushing typeahead. Returns (status, text)."""
    try:
        fd = os.open(tty_path, os.O_RDWR | os.O_NOCTTY)
    except OSError:
        return (_OUTCOME_NO_TTY, None)
    try:
        try:
            termios.tcflush(fd, termios.TCIFLUSH)
        except termios.error:
            pass
        os.write(fd, prompt.encode("utf-8"))
        buf = bytearray()
        while len(buf) < _MAX_TTY_LINE:
            chunk = os.read(fd, 1)
            if not chunk:
                if not buf:
                    return ("eof", None)
                return ("line", buf.decode("utf-8", errors="replace"))
            buf.extend(chunk)
            if chunk == b"\n":
                break
        return ("line", buf.decode("utf-8", errors="replace"))
    finally:
        os.close(fd)


def prompt_elevation_decision(
    notice: ElevationNotice,
    *,
    graphical: bool = True,
    tty_path: str = DEFAULT_TTY_PATH,
    stream: TextIO | None = None,
    input_fn: Callable[[str], str] | None = None,
) -> str:
    """Print notice and ask [Y/n]; returns 'approved', 'declined', or 'no_tty'."""
    out = sys.stderr if stream is None else stream
    out.write(format_notice(notice, graphical=graphical))
    out.flush()
    prompt_text = _WINDOW_PROMPT_TEXT if graphical else _TERMINAL_PROMPT_TEXT
    if input_fn is not None:
        try:
            answer = input_fn(prompt_text)
        except EOFError:
            out.write(_EOF_TEXT + "\n")
            out.flush()
            return _OUTCOME_NO_TTY
        return _DECISION_APPROVED if _interpret_answer(answer) else _OUTCOME_DECLINED
    status, raw = _read_tty_line(tty_path, prompt_text)
    if status == _OUTCOME_NO_TTY:
        out.write(_NO_TTY_TEXT + "\n")
        out.flush()
        return _OUTCOME_NO_TTY
    if status == "eof" or raw is None:
        out.write(_EOF_TEXT + "\n")
        out.flush()
        return _OUTCOME_NO_TTY
    return _DECISION_APPROVED if _interpret_answer(raw) else _OUTCOME_DECLINED


def request_elevation_consent(
    notice: ElevationNotice,
    *,
    graphical: bool | None = None,
    elevator: Sequence[str] | None = None,
    pkexec_bin: str = PKEXEC_BIN,
    sudo_bin: str = SUDO_BIN,
    tty_path: str = DEFAULT_TTY_PATH,
    stream: TextIO | None = None,
    input_fn: Callable[[str], str] | None = None,
) -> tuple[str, ConsentGrant | None]:
    """Prompt for elevation consent and return (decision, ConsentGrant | None)."""
    use_gui = (
        uses_graphical_prompt(elevator, pkexec_bin=pkexec_bin, sudo_bin=sudo_bin)
        if graphical is None
        else graphical
    )
    decision = prompt_elevation_decision(
        notice, graphical=use_gui, tty_path=tty_path, stream=stream, input_fn=input_fn
    )
    if decision == _DECISION_APPROVED:
        return (_DECISION_APPROVED, ConsentGrant(notice=notice, graphical=use_gui))
    return (decision, None)


def find_semodule(*, search_dirs: Sequence[str] = SEMODULE_DIRS) -> str:
    """Locate semodule strictly inside fixed system sbin/bin directories."""
    for directory in search_dirs:
        candidate = Path(directory) / "semodule"
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    raise FileNotFoundError("semodule not found in fixed system directories")


def _invoke_once(
    cmd: Sequence[str],
    *,
    stdin_bytes: bytes | None,
    capture_output: bool,
    timeout: int,
    runner: Callable[..., subprocess.CompletedProcess[bytes]],
) -> subprocess.CompletedProcess[bytes]:
    kwargs: dict[str, object] = {
        "check": False,
        "timeout": timeout,
    }
    if stdin_bytes is not None:
        kwargs["input"] = stdin_bytes
    if capture_output:
        kwargs["stdout"] = subprocess.PIPE
        kwargs["stderr"] = subprocess.PIPE
    return runner(list(cmd), **kwargs)


def _interpret_process_result(
    prefix: list[str],
    res: subprocess.CompletedProcess[bytes],
    *,
    pkexec_bin: str,
    sudo_bin: str = SUDO_BIN,
) -> ElevationResult:
    stdout = res.stdout if isinstance(res.stdout, bytes) else b""
    stderr = res.stderr if isinstance(res.stderr, bytes) else b""
    if res.returncode == 0:
        return ElevationResult(_OUTCOME_OK, 0, stdout, stderr)
    if prefix == [pkexec_bin] and res.returncode == 126:
        return ElevationResult(_OUTCOME_DECLINED, DECLINED_EXIT_CODE, stdout, stderr)
    if prefix == [pkexec_bin] and res.returncode == 127:
        if b"authentication agent" in stderr.lower():
            return ElevationResult(_OUTCOME_NO_AGENT, NO_AGENT_EXIT_CODE, stdout, stderr)
        return ElevationResult(_OUTCOME_AUTH_FAILED, AUTH_FAILED_EXIT_CODE, stdout, stderr)
    if prefix == [sudo_bin] and res.returncode == 1 and any(m in stderr.lower() for m in _SUDO_AUTH_MARKERS):
        return ElevationResult(_OUTCOME_AUTH_FAILED, AUTH_FAILED_EXIT_CODE, stdout, stderr)
    return ElevationResult(_OUTCOME_FAILED, res.returncode, stdout, stderr)


def _non_executable_pkexec_result(prefix: list[str], pkexec_bin: str) -> ElevationResult | None:
    if prefix != [pkexec_bin]:
        return None
    pk_path = Path(pkexec_bin)
    if _path_present(pk_path) and not _is_executable_file(pk_path):
        return ElevationResult(_OUTCOME_NO_AGENT, NO_AGENT_EXIT_CODE, b"", _PKEXEC_NOT_EXEC_ERR)
    return None


def _permission_error_result(prefix: list[str], pkexec_bin: str) -> ElevationResult:
    if prefix == [pkexec_bin]:
        return ElevationResult(_OUTCOME_NO_AGENT, NO_AGENT_EXIT_CODE, b"", _PKEXEC_NOT_EXEC_ERR)
    return ElevationResult(_OUTCOME_FAILED, 126, b"", f"elevator not executable: {prefix[0]}\n".encode("utf-8"))


def _execute_prefixes(
    prefixes: list[list[str]],
    argv: Sequence[str],
    *,
    stdin_bytes: bytes | None,
    capture_output: bool,
    timeout: int,
    runner: Callable[..., subprocess.CompletedProcess[bytes]],
    pkexec_bin: str,
    sudo_bin: str,
) -> ElevationResult:
    last_idx = len(prefixes) - 1
    idx = 0
    while True:
        prefix = prefixes[idx]
        blocked = _non_executable_pkexec_result(prefix, pkexec_bin)
        if blocked is not None:
            return blocked
        try:
            res = _invoke_once(
                [*prefix, *argv],
                stdin_bytes=stdin_bytes,
                capture_output=capture_output,
                timeout=timeout,
                runner=runner,
            )
        except FileNotFoundError:
            if idx < last_idx and prefix == [pkexec_bin]:
                idx += 1
                continue
            return ElevationResult(_OUTCOME_FAILED, 127, b"", f"elevator not found: {prefix[0]}\n".encode("utf-8"))
        except PermissionError:
            return _permission_error_result(prefix, pkexec_bin)
        except subprocess.TimeoutExpired:
            return ElevationResult(_OUTCOME_TIMED_OUT, TIMEOUT_EXIT_CODE, b"", b"administrator prompt timed out\n")
        return _interpret_process_result(prefix, res, pkexec_bin=pkexec_bin, sudo_bin=sudo_bin)


def _waiting_message(graphical: bool, timeout_seconds: int) -> str:
    if timeout_seconds == 120:
        return _WINDOW_WAITING_TEXT if graphical else _TERMINAL_WAITING_TEXT
    phrase = _format_timeout_phrase(timeout_seconds)
    if graphical:
        return f"Waiting for the password window (up to {phrase})..."
    return f"Waiting for administrator authentication in this terminal (up to {phrase})..."


def run_elevated(
    argv: Sequence[str],
    notice: ElevationNotice,
    *,
    stdin_bytes: bytes | None = None,
    capture_output: bool = True,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
    stream: TextIO | None = None,
    tty_path: str = DEFAULT_TTY_PATH,
    input_fn: Callable[[str], str] | None = None,
    elevator: Sequence[str] | None = None,
    pkexec_bin: str = PKEXEC_BIN,
    sudo_bin: str = SUDO_BIN,
    consent: ConsentGrant | None = None,
) -> ElevationResult:
    """Show explanation, prompt [Y/n], print waiting status, and run argv with fixed-path elevation."""
    if not isinstance(notice, ElevationNotice):
        raise ElevationError("notice must be an ElevationNotice")
    if not argv or any(not isinstance(arg, str) or not arg for arg in argv):
        raise ElevationError("argv must be a non-empty sequence of non-empty strings")
    prefixes = _normalize_prefixes(elevator, pkexec_bin=pkexec_bin, sudo_bin=sudo_bin)
    graphical = prefixes[0] == [pkexec_bin]
    out = sys.stderr if stream is None else stream
    if consent is not None:
        if not isinstance(consent, ConsentGrant) or consent.notice != notice:
            raise ElevationError("consent grant does not match the elevation notice")
    else:
        decision = prompt_elevation_decision(
            notice, graphical=graphical, tty_path=tty_path, stream=out, input_fn=input_fn
        )
        if decision == _OUTCOME_NO_TTY:
            return ElevationResult(_OUTCOME_NO_TTY, NO_TTY_EXIT_CODE)
        if decision != _DECISION_APPROVED:
            return ElevationResult(_OUTCOME_DECLINED, DECLINED_EXIT_CODE)
    out.write(_waiting_message(graphical, notice.timeout_seconds) + "\n")
    out.flush()
    return _execute_prefixes(
        prefixes,
        argv,
        stdin_bytes=stdin_bytes,
        capture_output=capture_output,
        timeout=notice.timeout_seconds,
        runner=runner,
        pkexec_bin=pkexec_bin,
        sudo_bin=sudo_bin,
    )


def _match_fixed_template(raw: str) -> str | None:
    for template in _UDICA_TEMPLATE_PATHS:
        if raw == template:
            return template
    return None


def _match_path_char(ch: str) -> str:
    for literal in _PATH_ALPHABET:
        if ch == literal:
            return literal
    raise ElevationError(f"unsupported character in SELinux policy path: {ch!r}")


def _rebuild_safe_path(raw: str) -> str:
    return "".join(_match_path_char(ch) for ch in raw)


def _validate_one_cil_path(raw: str) -> str:
    if not raw.startswith("/") or not raw.endswith(".cil") or _has_control_chars(raw):
        raise ElevationError(f"invalid SELinux policy path: {raw!r}")
    if "/../" in raw or "/./" in raw:
        raise ElevationError(f"non-canonical SELinux policy path: {raw!r}")
    fixed = _match_fixed_template(raw)
    if fixed is not None:
        return fixed
    if not raw.endswith("/" + _POLICY_BASENAME):
        raise ElevationError(f"unexpected SELinux policy filename: {raw!r}")
    return _rebuild_safe_path(raw.removesuffix(_POLICY_BASENAME)) + _POLICY_BASENAME


def _validate_cil_paths(paths: Sequence[str]) -> tuple[str, ...]:
    if not paths:
        raise ElevationError("semodule-install requires at least one .cil file path")
    return tuple(_validate_one_cil_path(raw) for raw in paths)


def parse_step_arg(raw: str | None) -> tuple[int | None, int | None]:
    """Parse an optional 'I/N' step progress argument (e.g. '1/2' or '2/2')."""
    if raw is None:
        return (None, None)
    match = _STEP_ARG_RE.fullmatch(raw)
    if not match:
        raise ElevationError(f"invalid step specification: {raw!r}")
    step_idx, step_total = int(match.group(1)), int(match.group(2))
    if step_idx > step_total:
        raise ElevationError(f"step index exceeds total: {raw!r}")
    return (step_idx, step_total)


def _semodule_install_notice(
    cil_paths: tuple[str, ...],
    *,
    prog: str = _DEFAULT_PROG,
    is_update: bool = False,
    step: tuple[int | None, int | None] = (None, None),
) -> ElevationNotice:
    safe_prog = sanitize_prog(prog)
    headline = format_step_headline("permission for the sandbox browser", is_update=is_update, step=step)
    return ElevationNotice(
        headline=headline,
        purpose=(
            "The browser runs in its own container and needs to open a window on your desktop.\n"
            "SELinux, the access control of this computer, blocks that until a rule allows it.\n"
            "The rule is only for the browser container; the container with the agent does not get it.\n"
            "It also allows the browser container to use a plugged-in FIDO security key when you pass one.\n"
            "Once allowed, this question comes back only when the rule changes."
        ),
        reason="Changes: SELinux module oc_chromium (priority 400, type oc_chromium.process, container-local dac_override):",
        artifacts=cil_paths,
        decline_effect=(
            f"If you say no, this launch stops here and nothing is changed. "
            f"Start again with {safe_prog} to be asked again."
        ),
        step_index=step[0],
        step_total=step[1],
    )


def _semodule_list_notice(*, prog: str = _DEFAULT_PROG) -> ElevationNotice:
    safe_prog = sanitize_prog(prog)
    return ElevationNotice(
        headline="Your password is needed: check installed browser SELinux rule",
        purpose=(
            "Full teardown (-d -a) needs to check whether the oc_chromium SELinux rule is installed "
            "at priority 400 before removing it (unprivileged listing was denied on this host)."
        ),
        reason="It needs administrator rights to list SELinux modules (read-only):",
        artifacts=("SELinux policy module store (semodule -lfull)",),
        decline_effect=(
            f"Full teardown stops without claiming the SELinux rule was removed and keeps state "
            f"so you can retry with: {safe_prog} -d -a"
        ),
    )


def _semodule_remove_notice(*, prog: str = _DEFAULT_PROG) -> ElevationNotice:
    safe_prog = sanitize_prog(prog)
    return ElevationNotice(
        headline="Your password is needed: remove sandbox browser SELinux rule",
        purpose="Remove the priority-400 oc_chromium SELinux rule installed by oc-sandbox during full teardown (-d -a).",
        reason="It needs administrator rights because it removes a rule from SELinux, the access control of this computer:",
        artifacts=("SELinux module oc_chromium (priority 400)",),
        decline_effect=(
            f"Full teardown stops without claiming the SELinux rule was removed and keeps state "
            f"so you can retry with: {safe_prog} -d -a"
        ),
    )


def _parse_cli_flags(rest: Sequence[str]) -> tuple[str, bool, tuple[int | None, int | None], list[str]]:
    prog = _DEFAULT_PROG
    is_update = False
    step_raw: str | None = None
    positional: list[str] = []
    idx = 0
    while idx < len(rest):
        tok = rest[idx]
        if tok == "--prog":
            if idx + 1 >= len(rest):
                raise ElevationError("--prog requires a value")
            prog = rest[idx + 1]
            idx += 2
        elif tok == "--step":
            if idx + 1 >= len(rest):
                raise ElevationError("--step requires a value")
            step_raw = rest[idx + 1]
            idx += 2
        elif tok == "--update":
            is_update = True
            idx += 1
        elif tok.startswith("-"):
            raise ElevationError(f"unknown option: {tok!r}")
        else:
            positional.append(tok)
            idx += 1
    return prog, is_update, parse_step_arg(step_raw), positional


def _build_semodule_command(
    subcmd: str,
    rest: Sequence[str],
    semodule_bin: str,
) -> tuple[list[str], ElevationNotice]:
    prog, is_update, step, positional = _parse_cli_flags(rest)
    if subcmd == "semodule-install":
        cil_paths = _validate_cil_paths(positional)
        return [semodule_bin, "-i", *cil_paths], _semodule_install_notice(
            cil_paths, prog=prog, is_update=is_update, step=step
        )
    if subcmd == "semodule-list":
        if positional or is_update or step != (None, None):
            raise ElevationError("semodule-list takes only optional --prog")
        return [semodule_bin, "-lfull"], _semodule_list_notice(prog=prog)
    if subcmd == "semodule-remove":
        if positional or is_update or step != (None, None):
            raise ElevationError("semodule-remove takes only optional --prog")
        return [semodule_bin, "-X", "400", "-r", "oc_chromium"], _semodule_remove_notice(prog=prog)
    raise ElevationError(f"unknown subcommand: {subcmd!r}")


def _run_semodule_cli(
    subcmd: str,
    rest: Sequence[str],
    *,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
    stream: TextIO | None = None,
    tty_path: str = DEFAULT_TTY_PATH,
    input_fn: Callable[[str], str] | None = None,
    search_dirs: Sequence[str] = SEMODULE_DIRS,
    stdout_buffer: object | None = None,
) -> int:
    semodule_bin = find_semodule(search_dirs=search_dirs)
    argv, notice = _build_semodule_command(subcmd, rest, semodule_bin)
    res = run_elevated(
        argv,
        notice,
        runner=runner,
        stream=stream,
        tty_path=tty_path,
        input_fn=input_fn,
    )
    if res.outcome == _OUTCOME_OK:
        if res.stdout:
            out_buf = sys.stdout.buffer if stdout_buffer is None else stdout_buffer
            out_buf.write(res.stdout)
            out_buf.flush()
        return 0
    if res.outcome == _OUTCOME_FAILED:
        if res.stderr:
            err_stream = sys.stderr if stream is None else stream
            err_stream.write(_sanitize_terminal_text(res.stderr))
            err_stream.flush()
        return FAILED_EXIT_CODE
    return res.returncode


def main(
    argv: Sequence[str] | None = None,
    *,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
    stream: TextIO | None = None,
    tty_path: str = DEFAULT_TTY_PATH,
    input_fn: Callable[[str], str] | None = None,
    search_dirs: Sequence[str] = SEMODULE_DIRS,
    stdout_buffer: object | None = None,
) -> int:
    """CLI entrypoint for shell-invoked elevated operations."""
    args = list(sys.argv[1:] if argv is None else argv)
    err = sys.stderr if stream is None else stream
    if not args:
        err.write("usage: oc_elevate.py {semodule-install CIL...|semodule-list|semodule-remove}\n")
        return 2
    try:
        return _run_semodule_cli(
            args[0],
            args[1:],
            runner=runner,
            stream=err,
            tty_path=tty_path,
            input_fn=input_fn,
            search_dirs=search_dirs,
            stdout_buffer=stdout_buffer,
        )
    except (ElevationError, FileNotFoundError) as exc:
        err.write(f"oc-elevate: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
