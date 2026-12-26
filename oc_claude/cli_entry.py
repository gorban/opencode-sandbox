#!/usr/bin/env python3
"""Bootstrap the standalone Claude workstation command from the verified checkout."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import stat
import sys


_ALLOWED_NON_PY: frozenset[tuple[str, str]] = frozenset({
    ("oc_claude", "native_namespace.c"),
    ("oc_egress", "conformance/rule4_vectors.json"),
})
_USAGE = (
    "usage: oc-sandbox claude "
    "{connect LABEL --install-root PATH|attest-billing LABEL [--ttl-days N]|status|recover-hold LABEL|disconnect LABEL}"
)


def trusted_node(path: Path, *, directory: bool = False) -> None:
    info = path.lstat()
    expected_type = stat.S_ISDIR if directory else stat.S_ISREG
    if (
        not expected_type(info.st_mode)
        or info.st_uid not in (0, os.geteuid())
        or info.st_mode & 0o022
        or (not directory and info.st_nlink != 1)
    ):
        raise ValueError("unsafe Claude package path")


def verify_package(directory: Path, *, package_name: str, rel_prefix: str = "") -> None:
    trusted_node(directory, directory=True)
    for entry in sorted(directory.iterdir()):
        info = entry.lstat()
        rel = f"{rel_prefix}/{entry.name}" if rel_prefix else entry.name
        if stat.S_ISDIR(info.st_mode):
            if entry.name == "__pycache__":
                raise ValueError("unverified cache directory in package")
            verify_package(entry, package_name=package_name, rel_prefix=rel)
        else:
            if entry.suffix != ".py" and (package_name, rel) not in _ALLOWED_NON_PY:
                raise ValueError("unverified non-source file in package")
            trusted_node(entry)


def _repo_root() -> Path:
    return Path(__file__).parent.parent


def _verified_spec(name: str):
    package_dir = _repo_root() / name
    verify_package(package_dir, package_name=name)
    spec = importlib.util.spec_from_file_location(
        name, package_dir / "__init__.py", submodule_search_locations=[str(package_dir)],
    )
    if spec is None or spec.loader is None:
        raise ValueError(f"{name} package is unavailable")
    return spec


def _load_package(name: str):
    spec = _verified_spec(name)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def load_cli():
    if not sys.flags.isolated or not sys.flags.dont_write_bytecode:
        raise ValueError("isolated Python is required")
    for name in ("oc_providers", "oc_egress", "oc_claude"):
        _load_package(name)
    from oc_claude import t2c_profiles

    return t2c_profiles


def _usage(stderr) -> int:
    print(_USAGE, file=stderr)
    return 2


def _build_default_connect_runner(
    *,
    label: str,
    manager,
    allow_closed_live_route_for_testing: bool,
):
    from oc_claude.t2c_connect import make_interactive_auth_runner

    return make_interactive_auth_runner(
        label=label,
        state_root=manager.state_root,
        sandbox_root=manager.sandbox_root,
        allow_closed_live_route_for_testing=allow_closed_live_route_for_testing,
    )


def _parse_attest_args(rest: list[str]) -> tuple[str, int | None] | None:
    if len(rest) == 1:
        return rest[0], None
    if (
        len(rest) == 3
        and rest[1] == "--ttl-days"
        and 1 <= len(rest[2]) <= 2
        and rest[2].isascii()
        and rest[2].isdigit()
        and not rest[2].startswith("0")
    ):
        days = int(rest[2])
        if 1 <= days <= 30:
            return rest[0], days
    return None


def _dispatch_connect(
    rest: list[str],
    *,
    manager,
    auth_runner,
    stdout,
    allow_closed_live_route_for_testing: bool,
) -> int:
    from oc_claude.live_route import CLAUDE_UNAVAILABLE_MESSAGE, is_live_route_open
    from oc_claude.t2c_profiles import ClaudeProfileError

    if not is_live_route_open(allow_closed_live_route_for_testing=allow_closed_live_route_for_testing):
        raise ClaudeProfileError("claude_live_route_closed", CLAUDE_UNAVAILABLE_MESSAGE)
    runner = (
        _build_default_connect_runner(
            label=rest[0],
            manager=manager,
            allow_closed_live_route_for_testing=allow_closed_live_route_for_testing,
        )
        if auth_runner is None
        else auth_runner
    )
    manager.connect(
        rest[0],
        install_root=Path(rest[2]),
        auth_runner=runner,
        stream=stdout,
        allow_closed_live_route_for_testing=allow_closed_live_route_for_testing,
    )
    return 0


def _dispatch(
    subcommand: str,
    rest: list[str],
    *,
    manager,
    auth_runner,
    stdout,
    stderr,
    allow_closed_live_route_for_testing: bool = False,
) -> int:
    if subcommand == "status" and not rest:
        return manager.status(stream=stdout)
    if subcommand == "connect" and len(rest) == 3 and rest[1] == "--install-root":
        return _dispatch_connect(
            rest,
            manager=manager,
            auth_runner=auth_runner,
            stdout=stdout,
            allow_closed_live_route_for_testing=allow_closed_live_route_for_testing,
        )
    if subcommand == "attest-billing":
        parsed = _parse_attest_args(rest)
        if parsed is None:
            return _usage(stderr)
        from oc_claude.live_route import CLAUDE_UNAVAILABLE_MESSAGE, is_live_route_open
        from oc_claude.t2c_profiles import ClaudeProfileError

        if not is_live_route_open(allow_closed_live_route_for_testing=allow_closed_live_route_for_testing):
            raise ClaudeProfileError("claude_live_route_closed", CLAUDE_UNAVAILABLE_MESSAGE)
        label, ttl_days = parsed
        manager.attest_billing(
            label,
            ttl_days=ttl_days,
            stream=stdout,
            allow_closed_live_route_for_testing=allow_closed_live_route_for_testing,
        )
        return 0
    if subcommand == "recover-hold" and len(rest) == 1:
        return manager.recover_hold(rest[0], stream=stdout)
    if subcommand == "disconnect" and len(rest) == 1:
        return manager.disconnect(rest[0], stream=stdout)
    return _usage(stderr)


def run(
    argv,
    *,
    stdout=sys.stdout,
    stderr=sys.stderr,
    manager_factory=None,
    auth_runner=None,
    allow_closed_live_route_for_testing: bool = False,
) -> int:
    try:
        t2c_profiles = load_cli()
    except (ImportError, OSError, ValueError):
        print("oc-sandbox claude: trusted workstation command unavailable.", file=stderr)
        return 1

    if len(argv) < 2 or argv[0] not in ("distrobox", "local"):
        return _usage(stderr)

    manager = t2c_profiles.ClaudeProfileManager() if manager_factory is None else manager_factory()
    try:
        return _dispatch(
            argv[1], list(argv[2:]),
            manager=manager, auth_runner=auth_runner, stdout=stdout, stderr=stderr,
            allow_closed_live_route_for_testing=allow_closed_live_route_for_testing,
        )
    except (KeyboardInterrupt, *t2c_profiles.CLI_HANDLED_ERRORS) as exc:
        if isinstance(exc, KeyboardInterrupt):
            msg, rc = "cancelled.", 130
        else:
            msg, rc = str(exc).strip() or "Claude workstation command failed.", 1
        print(f"oc-sandbox claude: {msg}", file=stderr)
        notice = t2c_profiles._SIGNIN_AFTER_CODE_NOTICE
        if notice in getattr(exc, "__notes__", ()):
            print(notice, file=stderr)
        return rc


def main() -> int:
    return run(sys.argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())
