#!/usr/bin/env python3
"""Bootstrap the standalone Google workstation command from the verified checkout."""

import importlib.util
import os
from pathlib import Path
import stat
import sys


def trusted_node(path: Path, *, directory: bool = False) -> None:
    info = path.lstat()
    expected_type = stat.S_ISDIR if directory else stat.S_ISREG
    if (
        not expected_type(info.st_mode)
        or info.st_uid not in (0, os.geteuid())
        or info.st_mode & 0o022
        or (not directory and info.st_nlink != 1)
    ):
        raise ValueError("unsafe Google package path")


def verify_package(directory: Path) -> None:
    trusted_node(directory, directory=True)
    for entry in directory.iterdir():
        info = entry.lstat()
        if stat.S_ISDIR(info.st_mode):
            if entry.name == "__pycache__":
                raise ValueError("unverified cache directory in package")
            verify_package(entry)
        else:
            if entry.suffix != ".py":
                raise ValueError("unverified non-source file in package")
            trusted_node(entry)


def _repo_root() -> Path:
    return Path(__file__).parent.parent


def _verified_spec(name: str):
    package_dir = _repo_root() / name
    verify_package(package_dir)
    spec = importlib.util.spec_from_file_location(
        name, package_dir / "__init__.py", submodule_search_locations=[str(package_dir)]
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
    for name in ("oc_providers", "oc_orchestrator", "oc_google"):
        _load_package(name)
    from oc_google import connect, native_artifacts, registration
    from oc_orchestrator import runtime
    from oc_providers import config

    return connect, native_artifacts, registration, runtime, config


def _usage(stderr) -> int:
    print("usage: oc-sandbox google {connect LABEL|status|recover-hold LABEL|disconnect LABEL}", file=stderr)
    return 2


def _dispatch(connect, subcommand: str, rest: list[str], stdout, stderr) -> int:
    if subcommand == "status" and not rest:
        return connect.status_report(stream=stdout)
    if subcommand == "connect" and len(rest) == 1:
        return connect.connect_for(rest[0])
    if subcommand == "recover-hold" and len(rest) == 1:
        return connect.recover_hold_for(rest[0], stream=stdout, err_stream=stderr)
    if subcommand == "disconnect" and len(rest) == 1:
        return connect.disconnect_for(rest[0])
    return _usage(stderr)


def run(argv, *, stdout=sys.stdout, stderr=sys.stderr) -> int:
    try:
        connect, native_artifacts, registration, runtime, config = load_cli()
    except (ImportError, OSError, ValueError):
        print("oc-sandbox google: trusted workstation command unavailable.", file=stderr)
        return 1

    if len(argv) < 2 or argv[0] not in ("distrobox", "local"):
        return _usage(stderr)

    handled = (
        connect.ConnectError,
        connect.CustodyUnconfirmed,
        registration.RegistrationUnavailable,
        native_artifacts.NativeArtifactError,
        config.ProviderConfigError,
        runtime.Failure,
        OSError,
    )
    try:
        runtime.configure_host_mode(argv[0])
        return _dispatch(connect, argv[1], list(argv[2:]), stdout, stderr)
    except handled as error:
        message = str(error).strip() or "Google workstation command failed."
        print(f"oc-sandbox google: {message}", file=stderr)
        return 1


def main() -> int:
    return run(sys.argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())
