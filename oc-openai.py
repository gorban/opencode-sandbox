#!/usr/bin/env python3
"""Bootstrap the OpenAI workstation command from the verified checkout."""

import importlib.util
import os
from pathlib import Path
import shlex
import stat
import sys


class UnverifiedCacheError(ValueError):
    def __init__(self, cache_dir: Path) -> None:
        self.cache_dir = cache_dir
        super().__init__(f"unverified cache directory in package: {cache_dir}")


def _cache_refusal_message(cache_dir: Path) -> str | None:
    rendered = str(cache_dir)
    if (cache_dir.name != "__pycache__" or not cache_dir.is_absolute() or ".." in cache_dir.parts
            or any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in rendered)):
        return None
    return (
        f"oc-sandbox openai: refusing to start because an unverified Python bytecode cache exists: {rendered}\n"
        "oc-sandbox openai: cached .pyc files are not verified against source and could run stale or modified code.\n"
        f"oc-sandbox openai: remove only that cache directory and retry: rm -r -- {shlex.quote(rendered)}"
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
        raise ValueError("unsafe OpenAI package path")


def verify_package(directory: Path) -> None:
    trusted_node(directory, directory=True)
    for entry in sorted(directory.iterdir(), key=lambda p: p.name):
        info = entry.lstat()
        if stat.S_ISDIR(info.st_mode):
            if entry.name == "__pycache__":
                raise UnverifiedCacheError(entry)
            verify_package(entry)
        else:
            if entry.suffix != ".py":
                raise ValueError("unverified non-source file in package")
            trusted_node(entry)


def _load_package(name: str):
    package_dir = Path(__file__).parent / name
    verify_package(package_dir)
    package = importlib.util.spec_from_file_location(
        name,
        package_dir / "__init__.py",
        submodule_search_locations=[str(package_dir)],
    )
    if package is None or package.loader is None:
        raise ValueError(f"{name} package is unavailable")
    module = importlib.util.module_from_spec(package)
    sys.modules[package.name] = module
    package.loader.exec_module(module)
    return module


def load_cli(host_mode="distrobox"):
    if not sys.flags.isolated or not sys.flags.dont_write_bytecode:
        raise ValueError("isolated Python is required")
    providers_dir = Path(__file__).parent / "oc_providers"
    if providers_dir.exists() or providers_dir.is_symlink():
        _load_package("oc_providers")
    _load_package("oc_orchestrator")
    from oc_orchestrator.runtime import configure_host_mode
    configure_host_mode(host_mode)
    _load_package("oc_openai")
    from oc_openai import cli

    return cli


def main() -> int:
    argv = sys.argv[1:]
    host_mode = "distrobox"
    if argv[:1] == ["--host-mode"]:
        if len(argv) < 2 or argv[1] not in ("local", "distrobox"):
            print("oc-sandbox openai: invalid workstation host mode.", file=sys.stderr)
            return 2
        host_mode, argv = argv[1], argv[2:]
    try:
        cli = load_cli(host_mode)
    except UnverifiedCacheError as exc:
        detail = _cache_refusal_message(exc.cache_dir)
        print(detail or "oc-sandbox openai: trusted workstation command unavailable.", file=sys.stderr)
        return 1
    except (ImportError, OSError, ValueError):
        print("oc-sandbox openai: trusted workstation command unavailable.", file=sys.stderr)
        return 1
    return cli.run(argv, terminal=cli.StreamTerminal(sys.stdin, sys.stdout, sys.stderr), host_mode=host_mode)


if __name__ == "__main__":
    raise SystemExit(main())
