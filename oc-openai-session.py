#!/usr/bin/env python3
"""Private workstation supervisor bootstrap for managed multi-provider `oc-sandbox` sessions.

Requires the `--admission` launcher protocol over private control pipes on file descriptors 3 and 4
so stdin/stdout/stderr stay attached to the operator's controlling foreground terminal.
"""

import importlib.util
import fcntl
import os
from pathlib import Path
import shlex
import stat
import sys


_ADMISSION_PACKAGES: tuple[str, ...] = (
    "oc_providers",
    "oc_orchestrator",
    "oc_google",
    "oc_openai",
    "oc_egress",
    "oc_claude",
)
_REMOTE_PACKAGES: tuple[str, ...] = (*_ADMISSION_PACKAGES, "oc_remote")
_ALLOWED_NON_PY: frozenset[tuple[str, str]] = frozenset({
    ("oc_claude", "native_namespace.c"),
    ("oc_egress", "conformance/rule4_vectors.json"),
})


class UnverifiedCacheError(ValueError):
    def __init__(self, cache_dir: Path) -> None:
        self.cache_dir = cache_dir
        super().__init__(f"unverified cache directory in package: {cache_dir}")


def _format_cache_refusal(cache_dir: Path) -> str | None:
    text = str(cache_dir)
    if (cache_dir.name != "__pycache__" or not cache_dir.is_absolute() or ".." in cache_dir.parts
            or any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in text)):
        return None
    return (
        f"oc-sandbox: refusing to start because an unverified Python bytecode cache exists: {text}\n"
        "oc-sandbox: cached .pyc files are not verified against source and could run stale or modified code.\n"
        f"oc-sandbox: remove only that cache directory and retry: rm -r -- {shlex.quote(text)}"
    )


def _trusted_node(path: Path, *, directory: bool = False) -> None:
    info = path.lstat()
    expected_type = stat.S_ISDIR if directory else stat.S_ISREG
    if (
        not expected_type(info.st_mode)
        or info.st_uid not in (0, os.geteuid())
        or info.st_mode & 0o022
        or (not directory and info.st_nlink != 1)
    ):
        raise ValueError("unsafe package path")


def _verify_package(directory: Path, *, package_name: str = "", rel_prefix: str = "") -> None:
    _trusted_node(directory, directory=True)
    for entry in sorted(directory.iterdir(), key=lambda p: p.name):
        info = entry.lstat()
        rel = f"{rel_prefix}/{entry.name}" if rel_prefix else entry.name
        if stat.S_ISDIR(info.st_mode):
            if entry.name == "__pycache__":
                raise UnverifiedCacheError(entry)
            _verify_package(entry, package_name=package_name, rel_prefix=rel)
        else:
            if entry.suffix != ".py" and (package_name, rel) not in _ALLOWED_NON_PY:
                raise ValueError("unverified non-source file in package")
            _trusted_node(entry)


def _load_package(name: str):
    package_dir = Path(__file__).parent / name
    _verify_package(package_dir, package_name=name)
    spec = importlib.util.spec_from_file_location(
        name,
        package_dir / "__init__.py",
        submodule_search_locations=[str(package_dir)],
    )
    if spec is None or spec.loader is None:
        raise ValueError(f"{name} package unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _verify_launcher_command(process: Path) -> None:
    """Require the parent process to use the direct `#!/usr/bin/bash -p` launcher form.

    Guards against accidental non-launcher invocations (not an adversarial same-user process).
    """
    source = Path(__file__).resolve().with_name("oc-sandbox")
    _trusted_node(source)
    if process.stat().st_uid != os.geteuid() or not os.path.samefile(process / "exe", "/usr/bin/bash"):
        raise ValueError("invalid launcher parent")
    with (process / "cmdline").open("rb") as command:
        args = command.read(4096).split(b"\0")
    # Accept only the direct shebang form: `/usr/bin/bash -p <oc-sandbox> ...`
    if len(args) < 3 or args[1] != b"-p" or not args[2] or args[2].startswith(b"-"):
        raise ValueError("invalid launcher command; invoke oc-sandbox directly")
    try:
        resolved = ((process / "cwd") / os.fsdecode(args[2])).resolve(strict=True)
    except (OSError, ValueError):
        raise ValueError("invalid launcher source") from None
    if resolved != source:
        raise ValueError("invalid launcher source")


def _launcher_pipe_endpoints(process: Path):
    for remote in (process / "fd").iterdir():
        try:
            info = remote.stat()
            if not stat.S_ISFIFO(info.st_mode):
                continue
            with (process / "fdinfo" / remote.name).open(encoding="ascii") as metadata:
                flags = next((line.split()[1] for line in metadata if line.startswith("flags:")), None)
            if flags is not None:
                yield info.st_dev, info.st_ino, int(flags, 8) & os.O_ACCMODE
        except FileNotFoundError:
            continue


def _admission_parent() -> int:
    parent = os.getppid()
    process = Path(f"/proc/{parent}")
    _verify_launcher_command(process)
    in_pipe, out_pipe = os.fstat(3), os.fstat(4)
    if (
        any(not stat.S_ISFIFO(info.st_mode) for info in (in_pipe, out_pipe))
        or os.path.samestat(in_pipe, out_pipe)
        or fcntl.fcntl(3, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY
        or fcntl.fcntl(4, fcntl.F_GETFL) & os.O_ACCMODE != os.O_WRONLY
    ):
        raise ValueError("invalid managed launch channel")
    required = {(in_pipe.st_dev, in_pipe.st_ino, os.O_WRONLY), (out_pipe.st_dev, out_pipe.st_ino, os.O_RDONLY)}
    if required - set(_launcher_pipe_endpoints(process)) or os.getppid() != parent:
        raise ValueError("managed launch channels are not owned by the launcher")
    os.set_inheritable(3, False)
    os.set_inheritable(4, False)
    return parent


def _disable_core_dumps() -> None:
    """No core dump of this credential-holding process, and no memory access from its own or a
    nested user namespace. A process owning that namespace (the host user, for a container) keeps it.
    Note: non-dumpable also prevents other processes from opening this process's /proc/PID/fd, which
    oc_google/registration.py:307 (ColdReplica.mount_source) and oc_google/native_service.py:326
    (open_enrollment_service) rely on; this supervisor only reaches Google's inference path
    (prepare_inference_namespace + _run_service), which does not use /proc/PID/fd."""
    import ctypes
    import resource
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(4, 0, 0, 0, 0) != 0 or libc.prctl(3, 0, 0, 0, 0) != 0:  # PR_SET/GET_DUMPABLE
        raise OSError(ctypes.get_errno(), "could not mark the process non-dumpable")


def _read_remote_intent(fd: int) -> dict[str, object]:
    import json

    chunks = bytearray()
    with os.fdopen(fd, "rb", buffering=0) as stream:
        while len(chunks) <= 65536:
            byte = stream.read(1)
            if not byte or byte == b"\n":
                break
            chunks.extend(byte)
        else:
            raise ValueError("remote launch intent too large")
    payload = json.loads(chunks.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("remote launch intent must be a JSON object")
    return payload


_SUPERVISOR_UNAVAILABLE_MSG = "oc-sandbox: trusted workstation supervisor unavailable."
_SUPERVISOR_MODES: frozenset[str] = frozenset({"--admission", "--remote-session"})
_HOST_MODES: frozenset[str] = frozenset({"local", "distrobox"})


def _parse_supervisor_argv(argv: list[str]) -> tuple[str, str] | None:
    if len(argv) != 2 or argv[0] not in _SUPERVISOR_MODES or argv[1] not in _HOST_MODES:
        return None
    return argv[0], argv[1]


def _run_remote_mode(host_mode: str) -> int:
    import signal

    try:
        _admission_parent()
        intent = _read_remote_intent(3)
        os.close(4)
        for package_name in _REMOTE_PACKAGES:
            _load_package(package_name)
        from oc_orchestrator.runtime import configure_host_mode
        configure_host_mode(host_mode)
        from oc_openai.cli import StreamTerminal
        from oc_remote.session import run_remote_cli_intent
        terminal = StreamTerminal(sys.stdin, sys.stdout, sys.stderr)
    except UnverifiedCacheError as exc:
        msg = _format_cache_refusal(exc.cache_dir)
        print(msg or _SUPERVISOR_UNAVAILABLE_MSG, file=sys.stderr)
        return 1
    except (ImportError, OSError, ValueError):
        print(_SUPERVISOR_UNAVAILABLE_MSG, file=sys.stderr)
        return 1
    signal.signal(signal.SIGINT, signal.default_int_handler)
    signal.signal(signal.SIGQUIT, signal.SIG_DFL)
    return run_remote_cli_intent(intent, terminal=terminal)


def main() -> int:
    parsed = _parse_supervisor_argv(sys.argv[1:])
    if not sys.flags.isolated or not sys.flags.dont_write_bytecode or parsed is None:
        print("oc-sandbox: isolated workstation supervisor invocation required.", file=sys.stderr)
        return 2
    mode, host_mode = parsed
    try:
        _disable_core_dumps()
    except (OSError, ValueError):
        print("oc-sandbox: could not disable core dumps.", file=sys.stderr)
        return 1
    if mode == "--remote-session":
        return _run_remote_mode(host_mode)
    try:
        parent = _admission_parent()
        for package_name in _ADMISSION_PACKAGES:
            _load_package(package_name)
        from oc_orchestrator.runtime import configure_host_mode
        configure_host_mode(host_mode)
        from oc_openai.cli import StreamTerminal
        from oc_openai.session_admission import AdmissionChannel, run_admission_session
        terminal = StreamTerminal(sys.stdin, sys.stdout, sys.stderr)
    except UnverifiedCacheError as exc:
        msg = _format_cache_refusal(exc.cache_dir)
        print(msg or _SUPERVISOR_UNAVAILABLE_MSG, file=sys.stderr)
        return 1
    except (ImportError, OSError, ValueError):
        print(_SUPERVISOR_UNAVAILABLE_MSG, file=sys.stderr)
        return 1
    return run_admission_session(AdmissionChannel(3, 4, parent), terminal)


if __name__ == "__main__":
    raise SystemExit(main())
