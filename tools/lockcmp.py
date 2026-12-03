#!/usr/bin/env python3
"""Compare two mise.lock files by content, ignoring the lock format version and key order.

Compared per tool: version, backend, options; per platform: url, checksum, conda_deps; plus every
[conda-packages.*] entry (url, checksum). Fields that only newer mise versions add (for example
provenance data or url_api) are reported but do not make the files differ unless --strict is given.
Exit 0: same artifacts and checksums; 1: different; 2: usage or parse error.
"""

from __future__ import annotations

import os
import stat
import sys
import tomllib
from typing import Any

CORE_PLATFORM_FIELDS = ("url", "checksum", "conda_deps")
MAX_LOCK_BYTES = 1024 * 1024
_CONDA_PACKAGES_KEY = "conda-packages"
_MISSING = object()


class UsageError(ValueError):
    """Raised when CLI arguments are invalid."""


def read_bounded_regular(path: str | os.PathLike[str], limit: int = MAX_LOCK_BYTES) -> bytes:
    """Read a regular file without following symlinks, bounded to `limit` bytes."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"expected a regular file: {path}")
        if info.st_size > limit:
            raise ValueError(f"file exceeds {limit} bytes: {path}")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError(f"file exceeds {limit} bytes: {path}")
        return data
    finally:
        os.close(fd)


def load_lock(path: str | os.PathLike[str], limit: int = MAX_LOCK_BYTES) -> dict[str, Any]:
    """Load and parse a bounded TOML lockfile."""
    raw = read_bounded_regular(path, limit=limit)
    return tomllib.loads(raw.decode("utf-8"))


def _require_mapping(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"expected table for {label}")
    return value


def _flatten_platform(
    prefix: tuple[Any, ...],
    fields: Any,
    out: dict[tuple[Any, ...], Any],
    extra: dict[tuple[Any, ...], Any],
) -> None:
    mapping = _require_mapping(fields, f"{prefix}")
    for field, value in mapping.items():
        target = out if field in CORE_PLATFORM_FIELDS else extra
        target[(*prefix, field)] = value


def _flatten_tool_entry(
    prefix: tuple[Any, ...],
    entry: Any,
    out: dict[tuple[Any, ...], Any],
    extra: dict[tuple[Any, ...], Any],
) -> None:
    mapping = _require_mapping(entry, f"{prefix}")
    for name, value in mapping.items():
        key = (*prefix, name)
        if name.startswith("platforms."):
            _flatten_platform(key, value, out, extra)
        elif name == "options":
            for field, data in _require_mapping(value, f"{key}").items():
                out[(*key, field)] = data
        else:
            target = out if name in ("version", "backend") else extra
            target[key] = value


def _flatten_conda_packages(
    conda_packages: Any,
    out: dict[tuple[Any, ...], Any],
) -> None:
    platforms = _require_mapping(conda_packages, _CONDA_PACKAGES_KEY)
    for plat, packages in platforms.items():
        pkg_map = _require_mapping(packages, f"conda-packages.{plat}")
        for filename, spec in pkg_map.items():
            for field, val in _require_mapping(spec, f"conda-packages.{plat}.{filename}").items():
                out[("conda-package", plat, filename, field)] = val


def flatten(doc: dict[str, Any]) -> tuple[dict[tuple[Any, ...], Any], dict[tuple[Any, ...], Any]]:
    """Extract comparable artifact fields (`out`) and non-artifact fields (`extra`)."""
    root = _require_mapping(doc, "root")
    out: dict[tuple[Any, ...], Any] = {}
    extra: dict[tuple[Any, ...], Any] = {}
    for key, value in root.items():
        if key not in ("lockfile_version", "tools", _CONDA_PACKAGES_KEY):
            extra[("top-level", key)] = value
    tools = _require_mapping(root.get("tools", {}), "tools")
    for name, raw_entries in tools.items():
        entries = raw_entries if isinstance(raw_entries, list) else [raw_entries]
        for index, entry in enumerate(entries):
            _flatten_tool_entry((name, index), entry, out, extra)
    _flatten_conda_packages(root.get(_CONDA_PACKAGES_KEY, {}), out)
    return out, extra


def parse_args(argv: list[str]) -> tuple[bool, str, str]:
    """Parse CLI arguments (`[--strict] [--] FILE_A FILE_B`)."""
    strict = False
    files: list[str] = []
    end_opts = False
    for arg in argv[1:]:
        if not end_opts and arg == "--":
            end_opts = True
        elif not end_opts and arg == "--strict":
            strict = True
        elif not end_opts and arg.startswith("-"):
            raise UsageError(f"unknown option: {arg}")
        else:
            files.append(arg)
    if len(files) != 2:
        raise UsageError("expected exactly two lockfile paths")
    return strict, files[0], files[1]


def _without_lock_version(doc: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in doc.items() if k != "lockfile_version"}


def compare_locks(
    first: dict[str, Any],
    second: dict[str, Any],
    *,
    strict: bool = False,
) -> tuple[int, list[str]]:
    """Compare two parsed lockfile documents and return `(exit_code, output_lines)`."""
    lines: list[str] = []
    (a, ea), (b, eb) = flatten(first), flatten(second)
    if strict:
        a.update({("extra", *k): v for k, v in ea.items()})
        b.update({("extra", *k): v for k, v in eb.items()})
    diff = [k for k in sorted(set(a) | set(b), key=str) if a.get(k, _MISSING) != b.get(k, _MISSING)]
    for key in diff:
        lines.append(f"DIFF {key}: {a.get(key)!r} != {b.get(key)!r}")
    if strict and not diff and _without_lock_version(first) != _without_lock_version(second):
        lines.append("DIFF complete lock structures differ")
        return 1, lines
    only = sorted(set(ea) ^ set(eb), key=str)
    if only and not strict:
        lines.append(f"note: {len(only)} non-artifact field(s) present in only one file (ignored)")
    lines.append(f"{len(a)} comparable fields in first, {len(b)} in second, {len(diff)} differ")
    return (1 if diff else 0), lines


def main(argv: list[str] | None = None) -> int:
    """CLI entry point returning 0 (equal), 1 (different), or 2 (usage/parse error)."""
    args = sys.argv if argv is None else argv
    try:
        strict, path_a, path_b = parse_args(args)
    except UsageError as exc:
        print(f"{exc}\n{__doc__}", file=sys.stderr)
        return 2
    try:
        doc_a, doc_b = load_lock(path_a), load_lock(path_b)
        code, lines = compare_locks(doc_a, doc_b, strict=strict)
    except (OSError, ValueError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        print(f"cannot parse: {exc}", file=sys.stderr)
        return 2
    for line in lines:
        print(line)
    return code


if __name__ == "__main__":
    sys.exit(main())
