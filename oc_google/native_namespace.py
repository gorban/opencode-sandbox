"""Construct the measured signed-out standalone ACP host placement."""

from dataclasses import dataclass
import os
from pathlib import Path
import re
import secrets
import shutil
import stat

from .native_artifacts import StagedNativeBuild


BROWSER_MOUNT_TARGET = "/usr/bin/xdg-open"

_NATIVE = "/run/oc-native"
_WORK = "/run/oc-proof"
_GEMINI_DIR = "/gemini"
_PROXY_SOURCE = "native_proxy.py"
_PROXY_SCRIPT = "metadata-proxy.py"
_PYTHON = "/usr/bin/python3"
_REPLICA_FD = "@oc-replica-fd@"
_PUBLIC_PEM = re.compile(rb"(?:-----BEGIN CERTIFICATE-----\r?\n(?:[A-Za-z0-9+/=]+\r?\n)+-----END CERTIFICATE-----(?:\r?\n|$))+\Z")
_OPEN_REPLICA = """
import os
import stat
import sys

source, device, inode, executable, *arguments = sys.argv[1:]
fd = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
info = os.fstat(fd)
if ((info.st_dev, info.st_ino, info.st_uid) != (int(device), int(inode), os.geteuid())
        or stat.S_IMODE(info.st_mode) != 0o700 or arguments.count('@oc-replica-fd@') != 1):
    raise SystemExit(1)
arguments[arguments.index('@oc-replica-fd@')] = str(fd)
os.set_inheritable(fd, True)
os.execv(executable, [executable, *arguments])
"""


class NativeNamespaceError(RuntimeError):
    """The rootless native fixture cannot be placed as measured."""


@dataclass(frozen=True, slots=True)
class NativeNamespace:
    unit: str
    description: str
    argv: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _MetadataMounts:
    profile: Path
    connector: Path
    ca: Path
    browser: Path | None = None
    mount_source: tuple[Path, int, int] | None = None


def _private(path):
    node = path.lstat()
    return stat.S_ISDIR(node.st_mode) and node.st_uid == os.getuid() and stat.S_IMODE(node.st_mode) == 0o700


def _new_tree(path):
    path.mkdir(mode=0o700)
    if not _private(path):
        raise NativeNamespaceError("Standalone Google ACP directory is not private")


def prepare_signed_out_namespace(root: Path, build: StagedNativeBuild) -> NativeNamespace:
    """Place the exact standalone binary with an empty private home and no network.

    The caller owns the fresh runtime root, starts the generated unit, and
    confirms its retirement before removing the root. No signup or live route
    is enabled in this placement.
    """
    return _prepare_namespace(root, build)


def reserve_native_unit():
    return f"oc-google-acp-{secrets.token_hex(12)}.service"


def prepare_cold_namespace(root: Path, build: StagedNativeBuild, *, profile, mount_source, connector, ca, unit=None) -> NativeNamespace:
    """Allow only a pinned profile and the listener's private metadata socket."""
    return _prepare_namespace(root, build, transport=_MetadataMounts(profile, connector, ca, mount_source=mount_source), unit=unit)


def prepare_enrollment_namespace(root, build, *, profile, mount_source, connector, ca, browser, unit=None):
    """Limit the OAuth handoff to the owner-only private socket in the namespace."""
    return _prepare_namespace(root, build, transport=_MetadataMounts(profile, connector, ca, browser, mount_source),
                              unit=unit)


def _prepare_namespace(root, build, *, transport=None, unit=None):
    uid, gid = os.getuid(), os.getgid()
    try:
        if (not uid or not root.is_absolute() or not _private(root)
                or build.entrypoint != root / "native" / "agy_acp_server.par" or not _private(root / "native")):
            raise NativeNamespaceError("Unverified standalone Google ACP staging root")
        config, work = root / "etc", root / "work"
        _new_tree(config)
        _new_tree(work)
        _new_tree(work / "home")
        _new_tree(work / "gemini")
        _new_tree(work / "empty")
        environment = [("HOME", _WORK + "/home"), ("GEMINI_HOME", _WORK + _GEMINI_DIR)]
        for key in ("CONFIG", "CACHE", "DATA", "STATE", "RUNTIME"):
            name = key.lower()
            _new_tree(work / "home" / name)
            suffix = "DIR" if key == "RUNTIME" else "HOME"
            environment.append((f"XDG_{key}_{suffix}", f"{_WORK}/home/{name}"))
        if transport is None:
            gemini = work / "gemini" / "antigravity-acp"
            _new_tree(gemini)
            (gemini / "settings.json").write_text('{"telemetry":{"enabled":false}}', encoding="ascii")
            (gemini / "settings.json").chmod(0o600)
        (config / "passwd").write_text(
            f"root:x:0:0:root:/root:/bin/false\nfixture:x:{uid}:{gid}:fixture:{_WORK}:/bin/false\n", encoding="ascii",
        )
        (config / "group").write_text(f"root:x:0:\nfixture:x:{gid}:\n", encoding="ascii")
        (config / "machine-id").write_text(secrets.token_hex(16) + "\n", encoding="ascii")
        (config / "cpu-possible").write_text("0-255\n", encoding="ascii")
    except OSError:
        raise NativeNamespaceError("Standalone Google ACP runtime staging is unavailable") from None
    if unit is None:
        unit = reserve_native_unit()
    if type(unit) is not str or re.fullmatch(r"oc-google-acp-[a-f0-9]{24}\.service", unit) is None:
        raise NativeNamespaceError("Invalid native Google unit name")
    description = "oc-sandbox ACP " + secrets.token_hex(16)
    lifetime = "196s" if transport is not None and transport.browser is not None else "25s"
    setenv = tuple(arg for key, value in environment for arg in ("--setenv", key, value))
    mounts, command = _native_command(root, transport)
    bootstrap = ()
    if transport is not None and transport.mount_source is not None:
        source, device, inode = transport.mount_source
        bootstrap = (_PYTHON, "-IBS", "-c", _OPEN_REPLICA, str(source), str(device), str(inode))
    return NativeNamespace(unit, description, (
        "/usr/bin/systemd-run", "--user", "--quiet", "--wait", "--pipe", "--collect", f"--unit={unit}",
        f"--description={description}",
        "--property=KillMode=control-group", f"--property=RuntimeMaxSec={lifetime}", "--property=TimeoutStopSec=3s",
        "--property=NoNewPrivileges=yes", "--property=LimitCORE=0", "--expand-environment=no", "--", *bootstrap, "/usr/bin/bwrap", "--unshare-all",
        "--unshare-user", "--disable-userns", "--cap-drop", "ALL", "--new-session", "--die-with-parent",
        "--clearenv", "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "LANG", "C.UTF-8",
        "--setenv", "TMPDIR", "/tmp", *setenv,
        "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin",
        "--symlink", "usr/lib64", "/lib64", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--ro-bind", str(config), "/etc", "--ro-bind", str(root / "native"), _NATIVE,
        "--bind", str(work), _WORK,
        "--ro-bind", str(config / "cpu-possible"), "/sys/devices/system/cpu/possible",
        *mounts, "--chdir", _WORK + "/empty", "--", *command,
    ))


def _private_socket(path, name):
    return path.name == name and _private(path.parent) and stat.S_ISSOCK(path.lstat().st_mode)


def _stage_shim(root, source, name, mode):
    shim = root / "native" / name
    with Path(__file__).with_name(source).open("rb") as reader, shim.open("xb") as writer:
        shutil.copyfileobj(reader, writer)
    shim.chmod(mode)
    return shim


def public_certificate(pem):
    """Read certificate-only PEM and refuse a combined private-key bundle."""
    try:
        fd = os.open(pem, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_nlink != 1 or info.st_mode & 0o022):
                raise NativeNamespaceError("Google native TLS certificate is not trusted")
            data = source.read(65537)
            if len(data) > 65536 or len(data) != info.st_size or _PUBLIC_PEM.fullmatch(data) is None:
                raise NativeNamespaceError("Google native TLS mount requires certificate-only PEM")
            return data
    except OSError:
        raise NativeNamespaceError("Google native TLS certificate is unavailable") from None


def _validate_metadata_mounts(root, mounts):
    profile, connector, ca, browser = mounts.profile, mounts.connector, mounts.ca, mounts.browser
    paths = (profile, connector, ca) if browser is None else (profile, connector, ca, browser)
    cert_info = ca.lstat()
    if (any(not path.is_absolute() or path.resolve(strict=True) != path for path in paths)
            or not _private(profile) or not _private_socket(connector, "metadata.sock")
            or not stat.S_ISREG(cert_info.st_mode) or cert_info.st_uid != os.geteuid()
            or cert_info.st_nlink != 1 or cert_info.st_mode & 0o022 or ca.parent != root):
        raise NativeNamespaceError("Invalid private Google metadata mounts")
    if mounts.mount_source is not None:
        source, device, inode = mounts.mount_source
        pinned = source.stat()
        if (re.fullmatch(r"/proc/[1-9]\d*/fd/\d+", str(source), re.ASCII) is None
                or not os.path.samestat(profile.lstat(), pinned) or (pinned.st_dev, pinned.st_ino) != (device, inode)):
            raise NativeNamespaceError("Google native metadata mount is not the pinned profile")


def _stage_browser_mounts(root, browser) -> list[str]:
    if browser is None:
        return []
    if not _private_socket(browser, "browser.sock"):
        raise NativeNamespaceError("Invalid private Google callback mount")
    shim = _stage_shim(root, "native_browser.py", "browser-offer", 0o500)
    return ["--ro-bind", str(browser), "/run/oc-transport/browser.sock",
            "--ro-bind", str(shim), BROWSER_MOUNT_TARGET,
            "--setenv", "BROWSER", _NATIVE + "/browser-offer"]


def _native_command(root, mounts):
    if mounts is None:
        try:
            _stage_shim(root, _PROXY_SOURCE, _PROXY_SCRIPT, 0o400)
        except OSError:
            raise NativeNamespaceError("Could not stage the private native isolation check") from None
        return (), (_PYTHON, "-IBS", _NATIVE + "/metadata-proxy.py", "signed-out")
    profile, connector, ca, browser = mounts.profile, mounts.connector, mounts.ca, mounts.browser
    try:
        _validate_metadata_mounts(root, mounts)
        public_ca = root / "native-public-ca.pem"
        with public_ca.open("xb") as output:
            output.write(public_certificate(ca))
        public_ca.chmod(0o400)
        _stage_shim(root, _PROXY_SOURCE, _PROXY_SCRIPT, 0o400)
        browser_mounts = _stage_browser_mounts(root, browser)
    except OSError:
        raise NativeNamespaceError("Could not stage the private native metadata relay") from None
    cert = "/run/oc-transport/metadata-ca.pem"
    replica_mount = (("--bind", str(profile)) if mounts.mount_source is None else ("--bind-fd", _REPLICA_FD))
    return (
        *replica_mount, _WORK + _GEMINI_DIR,
        "--ro-bind", str(connector), "/run/oc-transport/metadata.sock",
        "--ro-bind", str(public_ca), cert,
        "--setenv", "SSL_CERT_FILE", cert, "--setenv", "REQUESTS_CA_BUNDLE", cert,
        "--setenv", "CURL_CA_BUNDLE", cert, *browser_mounts,
    ), (_PYTHON, "-IBS", _NATIVE + "/metadata-proxy.py", "enroll" if browser is not None else "cold")


def _ro_file_ok(path: Path) -> bool:
    info = path.lstat()
    return (
        path.is_absolute()
        and path.resolve(strict=True) == path
        and stat.S_ISREG(info.st_mode)
        and info.st_uid == os.geteuid()
        and info.st_nlink == 1
        and (info.st_mode & 0o077) == 0
    )


def _prepare_inference_work_tree(root: Path) -> tuple[Path, Path, Path]:
    config, work, transport = root / "etc", root / "work", root / "transport"
    uid, gid = os.getuid(), os.getgid()
    _new_tree(config)
    _new_tree(work)
    _new_tree(transport)
    _new_tree(work / "home")
    _new_tree(work / "empty")
    _new_tree(work / "gemini")
    _new_tree(work / "gemini" / "antigravity-acp")
    (config / "passwd").write_text(
        f"root:x:0:0:root:/root:/bin/false\nfixture:x:{uid}:{gid}:fixture:{_WORK}:/bin/false\n", encoding="ascii",
    )
    (config / "group").write_text(f"root:x:0:\nfixture:x:{gid}:\n", encoding="ascii")
    (config / "machine-id").write_text(secrets.token_hex(16) + "\n", encoding="ascii")
    (config / "cpu-possible").write_text("0-255\n", encoding="ascii")
    for ro_dir in (work / "gemini" / "antigravity-acp", work / "gemini", work / "home", work / "empty", work):
        ro_dir.chmod(0o500)
    return config, work, transport


def _validate_inference_inputs(
    root, build, acp_state_dir, settings_file, token_file, connector, lifeline, ca, *, mcp_connector=None,
) -> None:
    native_dir = build.entrypoint.parent
    ninfo = native_dir.lstat()
    native_ok = (
        build.entrypoint.name == "agy_acp_server.par"
        and native_dir.is_absolute()
        and native_dir.resolve(strict=True) == native_dir
        and stat.S_ISDIR(ninfo.st_mode)
        and ninfo.st_uid == os.geteuid()
        and stat.S_IMODE(ninfo.st_mode) in (0o500, 0o700)
    )
    mcp_ok = mcp_connector is None or _private_socket(mcp_connector, "mcp.sock")
    if (
        not os.getuid()
        or not root.is_absolute()
        or not _private(root)
        or not native_ok
        or not _private(acp_state_dir)
        or not _ro_file_ok(settings_file)
        or not _ro_file_ok(token_file)
        or not _private_socket(connector, "metadata.sock")
        or not _private_socket(lifeline, "lifeline.sock")
        or not mcp_ok
        or not _ro_file_ok(ca)
        or ca.parent != root
    ):
        raise NativeNamespaceError("Invalid private Google inference mounts")


def _stage_transport_proxy(transport: Path) -> Path:
    shim = transport / _PROXY_SCRIPT
    with Path(__file__).with_name(_PROXY_SOURCE).open("rb") as reader, shim.open("xb") as writer:
        shutil.copyfileobj(reader, writer)
    shim.chmod(0o400)
    return shim


def prepare_inference_namespace(
    root: Path,
    build: StagedNativeBuild,
    *,
    acp_state_dir: Path,
    settings_file: Path,
    token_file: Path,
    connector: Path,
    lifeline: Path,
    ca: Path,
    mcp_connector: Path | None = None,
    unit: str | None = None,
) -> NativeNamespace:
    """Build the hardened read-only inference namespace with Unix-socket lifeline and 12h cap."""
    try:
        _validate_inference_inputs(
            root, build, acp_state_dir, settings_file, token_file, connector, lifeline, ca,
            mcp_connector=mcp_connector,
        )
        config, work, transport = _prepare_inference_work_tree(root)
        public_ca = transport / "metadata-ca.pem"
        with public_ca.open("xb") as output:
            output.write(public_certificate(ca))
        public_ca.chmod(0o400)
        proxy_shim = _stage_transport_proxy(transport)
    except OSError:
        raise NativeNamespaceError("Standalone Google inference runtime staging is unavailable") from None
    if unit is None:
        unit = reserve_native_unit()
    if type(unit) is not str or re.fullmatch(r"oc-google-acp-[a-f0-9]{24}\.service", unit) is None:
        raise NativeNamespaceError("Invalid native Google unit name")
    description = "oc-sandbox ACP " + secrets.token_hex(16)
    cert = "/run/oc-transport/metadata-ca.pem"
    acp_dir = _WORK + "/gemini/antigravity-acp"
    mcp_mounts = (
        ("--ro-bind", str(mcp_connector), "/run/oc-transport/mcp.sock")
        if mcp_connector is not None
        else ()
    )
    return NativeNamespace(unit, description, (
        "/usr/bin/systemd-run", "--user", "--quiet", "--wait", "--pipe", "--collect", f"--unit={unit}",
        f"--description={description}",
        "--property=KillMode=control-group", "--property=RuntimeMaxSec=12h", "--property=TimeoutStopSec=3s",
        "--property=NoNewPrivileges=yes", "--property=LimitCORE=0", "--expand-environment=no", "--", "/usr/bin/bwrap", "--unshare-all",
        "--unshare-user", "--disable-userns", "--cap-drop", "ALL", "--new-session", "--die-with-parent",
        "--clearenv", "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "LANG", "C.UTF-8",
        "--setenv", "HOME", _WORK + "/home", "--setenv", "GEMINI_HOME", _WORK + _GEMINI_DIR,
        "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin",
        "--symlink", "usr/lib64", "/lib64", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--ro-bind", str(config), "/etc",
        "--ro-bind", str(build.entrypoint.parent), _NATIVE,
        "--ro-bind", str(work), _WORK,
        "--ro-bind", str(config / "cpu-possible"), "/sys/devices/system/cpu/possible",
        "--bind", str(acp_state_dir), acp_dir,
        "--ro-bind", str(settings_file), acp_dir + "/settings.json",
        "--ro-bind", str(token_file), acp_dir + "/acp_token.json",
        "--ro-bind", str(connector), "/run/oc-transport/metadata.sock",
        "--ro-bind", str(lifeline), "/run/oc-transport/lifeline.sock",
        *mcp_mounts,
        "--ro-bind", str(public_ca), cert,
        "--ro-bind", str(proxy_shim), "/run/oc-transport/metadata-proxy.py",
        "--setenv", "SSL_CERT_FILE", cert, "--setenv", "REQUESTS_CA_BUNDLE", cert,
        "--setenv", "CURL_CA_BUNDLE", cert,
        "--chdir", _WORK + "/empty", "--",
        _PYTHON, "-IBS", "/run/oc-transport/metadata-proxy.py", "inference",
    ))
