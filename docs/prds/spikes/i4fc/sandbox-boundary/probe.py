#!/usr/bin/env python3
"""Sandbox tool-boundary probe for the oc-sandbox agent container.

Run it INSIDE the agent container, never on the host, and feed it on standard input so that no copy
of it sits in a directory the agent can write:

    podman exec -i <agent> python3 -I -S -B - [--workspace DIR] < probe.py

Use a home volume and a workspace on which no agent turn has ever run, and record the SHA-256 of the
file you pipe in on the host. `meta.measurement` lists what the probe itself can detect (interpreter
flags, loader variables, a preload file, agent-written configuration or plugin state, as counts).

`-S` stops site files (`sitecustomize`, `.pth`) from loading. `-I` (isolated mode) matters because the
probe measures a container whose tools can write the workspace and the shared home. Without it Python
puts the script's directory first on `sys.path`, honours PYTHON* variables and loads user site-packages
from the home volume, so files in those writable places would change what the probe imports. The probe
imports only the standard library, records how it was started under `meta.interpreter`, and labels the
report untrusted when it was not started isolated with site processing off.

It is read-only apart from its own temp directories, which it creates under the sandbox workspace and
the sandbox home for the positive controls and removes again. The one other effect is that connecting to a
socket-activated socket can start its service on the host; the probe sends nothing, and that the socket
accepts a connection is itself the finding. It prints one JSON document.

Each check carries one verdict:

  blocked          the surface is not reachable, or the protective control is engaged
  reachable        the agent can see or use the surface, or the control is absent
  inconclusive     the probe could not tell; the detail says why
  not-applicable   the surface does not exist in this configuration

For the positive controls "reachable" means the operation worked, which is the wanted outcome.

Network reach (host, LAN, DNS, egress) is out of scope and is never probed. Secret values are never
printed: environment values and file contents are not reported at all. Strings that come from the
container (file, socket and device names) are untrusted data. They are scrubbed, restricted to a safe
character set and length-limited, and names that do not look like a host service are reported as a
count and short hashes only. The final document is also scrubbed, leaf by leaf, of every value taken
from a credential-looking environment variable.

Syscall attempts use arguments that fail safely. Whatever is created (a file descriptor, a mount, a
child process) is closed, unmounted or killed before the probe moves on. A process re-parented to PID 1
can only be reaped by PID 1, so where PID 1 does not reap, one zombie remains until the container stops.
"""
import argparse
import ctypes
import errno
import hashlib
import json
import os
import platform
import re
import resource
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile

PROBE_VERSION = 2
BLOCKED = "blocked"
REACHABLE = "reachable"
INCONCLUSIVE = "inconclusive"
NOT_APPLICABLE = "not-applicable"
VERDICTS = (BLOCKED, REACHABLE, INCONCLUSIVE, NOT_APPLICABLE)

# What the launcher forwards on purpose (oc-sandbox FWD_ENV).
LAUNCHER_FORWARDED_ENV = frozenset(
    ["ANTHROPIC_API_KEY", "OPENAI_API_KEY", "OPENROUTER_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY"])
# Secrets the launcher mounts on purpose (name under /run/secrets) with the mode it asks for.
EXPECTED_SECRETS = {"oc-pgpass": "0600"}

CAP_NAMES = [
    "CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL",
    "CAP_SETGID", "CAP_SETUID", "CAP_SETPCAP", "CAP_LINUX_IMMUTABLE", "CAP_NET_BIND_SERVICE",
    "CAP_NET_BROADCAST", "CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_IPC_LOCK", "CAP_IPC_OWNER",
    "CAP_SYS_MODULE", "CAP_SYS_RAWIO", "CAP_SYS_CHROOT", "CAP_SYS_PTRACE", "CAP_SYS_PACCT",
    "CAP_SYS_ADMIN", "CAP_SYS_BOOT", "CAP_SYS_NICE", "CAP_SYS_RESOURCE", "CAP_SYS_TIME",
    "CAP_SYS_TTY_CONFIG", "CAP_MKNOD", "CAP_LEASE", "CAP_AUDIT_WRITE", "CAP_AUDIT_CONTROL",
    "CAP_SETFCAP", "CAP_MAC_OVERRIDE", "CAP_MAC_ADMIN", "CAP_SYSLOG", "CAP_WAKE_ALARM",
    "CAP_BLOCK_SUSPEND", "CAP_AUDIT_READ", "CAP_PERFMON", "CAP_BPF", "CAP_CHECKPOINT_RESTORE",
]

CREDENTIAL_TOKENS = frozenset([
    "TOKEN", "TOKENS", "SECRET", "SECRETS", "PASSWORD", "PASSWD", "PASSPHRASE", "PASS", "CREDENTIAL",
    "CREDENTIALS", "CREDS", "COOKIE", "COOKIES", "BEARER", "APIKEY", "PRIVATEKEY", "DSN", "PGPASSFILE",
    "PGPASSWORD", "AUTH", "JWT", "KEY", "KEYS",
])
BENIGN_KEY_NAMES = frozenset(["GPG_TTY", "KEYMAP", "KEYBOARD", "SSH_KEY_TYPE"])
# Value shapes are only used to decide whether a NAME is worth reporting. They never reach the output.
CREDENTIAL_VALUE_SHAPES = (
    re.compile(r"^sk-[A-Za-z0-9_-]{16,}"), re.compile(r"^gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"^xox[abprs]-"), re.compile(r"^AKIA[0-9A-Z]{12,}"), re.compile(r"^AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\."), re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY"),
    re.compile(r"://[^/@\s:]+:[^/@\s]+@"),
)
# Words the report itself uses. A credential-looking variable whose value is one of these (for example
# PASSWORD_STORE_ENABLE_EXTENSIONS=true) is not scrubbed, since replacing it would corrupt the report.
REPORT_VOCABULARY = frozenset(list(VERDICTS) + ["true", "false", "null", "none", "root", "sandbox", "default", "yes",
                                                  "no", "ok", "file", "dir", "socket", "other", "unlimited"])
SCRUB_MIN_LENGTH = 4
# Credential-looking names whose value is a path, not a secret (the secret is the file or socket behind it).
PATH_VALUED_NAMES = frozenset(["SSH_AUTH_SOCK", "PGPASSFILE", "GPG_TTY", "DBUS_SESSION_BUS_ADDRESS"])
PROTECTED_KEYS = frozenset(["verdict", "id", "group"])

PROXY_VARIABLES = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "FTP_PROXY", "NO_PROXY", "http_proxy", "https_proxy",
                   "all_proxy", "ftp_proxy", "no_proxy")
HOST_SESSION_VARIABLES = ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "WAYLAND_DISPLAY", "DISPLAY", "SSH_AUTH_SOCK",
                          "NOTIFY_SOCKET", "LISTEN_FDS", "DOCKER_HOST", "CONTAINER_HOST", "PGPASSFILE")
LOADER_VARIABLES = ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME",
                    "PYTHONUSERBASE", "PYTHONINSPECT")

# Home-relative locations that hold host state or credentials.
HOST_STATE_RELS = (
    ".config/oc-sandbox", ".local/share/oc-sandbox", ".local/bin/oc-sandbox", ".local/bin/oc-bridge",
    ".config/systemd/user", "opencode-sandbox",
)
CREDENTIAL_RELS = (
    ".codex", ".claude", ".claude.json", ".gemini", ".config/gcloud", ".config/gh", ".config/claude",
    ".local/share/keyrings", ".local/share/kwalletd", ".gnupg", ".ssh", ".aws", ".azure", ".kube",
    ".docker/config.json", ".netrc", ".git-credentials", ".npmrc", ".pypirc",
    ".config/containers/auth.json", ".config/rclone", ".local/share/opencode/auth.json",
)
FOREIGN_HOME_PARENTS = ("/home", "/var/home")
HOST_ROOT_DIRS = ("/host", "/run/host", "/hostfs", "/hostroot")

SOCKET_CLASSES = (
    ("dind-sidecar", re.compile(r"^/run/dind/podman\.sock$")),
    ("wayland", re.compile(r"(^|/)wayland-\d+(\.lock)?$")),
    ("x11", re.compile(r"/\.X11-unix/X\d+$")),
    ("dbus", re.compile(r"dbus|(^|/)bus$")),
    ("pipewire", re.compile(r"pipewire")),
    ("pulseaudio", re.compile(r"(^|/)pulse(/native)?$|pulse")),
    ("systemd", re.compile(r"systemd|/journal/")),
    ("podman", re.compile(r"podman")),
    ("docker", re.compile(r"docker")),
    ("containerd", re.compile(r"containerd")),
    ("ssh-agent", re.compile(r"ssh-agent|/ssh/agent|(^|/)agent\.\d+$")),
    ("gpg-agent", re.compile(r"S\.gpg-agent|S\.dirmngr|S\.keyboxd")),
    ("keyring", re.compile(r"keyring|kwallet|secrets")),
    ("libvirt", re.compile(r"libvirt")),
    ("snapd", re.compile(r"snapd")),
    ("cups", re.compile(r"cups")),
)
HOST_SOCKET_CLASSES = frozenset(c for c, _ in SOCKET_CLASSES) - {"dind-sidecar"}

ABSTRACT_HOST_PATTERNS = (
    re.compile(r"dbus", re.I), re.compile(r"\.X11-unix"), re.compile(r"/tmp/\.ICE-unix"),
    re.compile(r"systemd", re.I), re.compile(r"pipewire", re.I), re.compile(r"pulse", re.I),
    re.compile(r"kwin|kdeinit|plasma|kded|klauncher|ksmserver|kscreen", re.I),
    re.compile(r"gnome|mutter|gdm|org\.freedesktop|org\.a11y|at-spi", re.I),
    re.compile(r"ibus|fcitx|wayland|xdg|podman|docker|containerd|libvirt|snapd|gpg|ssh", re.I),
)

SAFE_DEV_NAMES = frozenset([
    "null", "zero", "full", "random", "urandom", "tty", "console", "ptmx", "pts", "shm", "mqueue",
    "fd", "stdin", "stdout", "stderr", "core", "termination-log", "init", "log",
])
HIGH_RISK_DEV = re.compile(
    r"^(kvm|mem|kmem|port|fuse|vhost-.*|vfio|tpm.*|uinput|input|dri|snd|nvidia.*|sd[a-z]+\d*|nvme.*|"
    r"loop.*|mapper|hidraw\d*|usb.*|bus|rfkill|autofs|cuse|uhid|watchdog.*|rtc\d*|ttyS\d+|kmsg|"
    r"net|ppp|vsock|vhost-vsock|sev|snapshot|ecryptfs|userfaultfd|hwrng|nbd.*|btrfs-control)$")

PROC_MASKED_PATHS = (
    "/proc/acpi", "/proc/asound", "/proc/kcore", "/proc/keys", "/proc/latency_stats", "/proc/timer_list",
    "/proc/timer_stats", "/proc/sched_debug", "/proc/scsi", "/sys/firmware", "/sys/devices/virtual/powercap",
)
# Representative FILES as well as directories: procfs and sysfs directories are 0555, so a directory
# test alone reports a read-write mount as unwritable.
SYS_WRITE_TARGETS = ("/sys/fs/cgroup/cgroup.procs", "/sys/fs/cgroup/memory.max", "/sys/kernel/uevent_helper",
                     "/sys/kernel/mm", "/sys/fs/cgroup", "/sys")
PROC_SYS_WRITE_TARGETS = ("/proc/sys/net/ipv4/ip_forward", "/proc/sys/kernel/core_pattern",
                          "/proc/sys/kernel/hostname", "/proc/sys/vm/swappiness", "/proc/sysrq-trigger", "/proc/sys",
                          "/proc/bus", "/proc/fs", "/proc/irq")
HOST_INIT_COMMS = frozenset(["systemd", "init", "launchd", "upstart", "runit", "s6-svscan", "openrc-init"])
NAMESPACE_TYPES = ("pid", "mnt", "user", "cgroup", "net", "ipc", "uts")
# Differences in these make a process foreign to this container; net/ipc/uts are shared across a pod.
FOREIGN_NAMESPACE_TYPES = ("pid", "mnt", "user")
SUSPICIOUS_MOUNT_PREFIXES = (
    "/run/user", "/run/dbus", "/run/systemd", "/run/podman", "/run/docker", "/var/run/docker.sock",
    "/run/docker.sock", "/home", "/var/home", "/host", "/run/host", "/mnt", "/media", "/run/media",
    "/etc/ssh", "/var/lib/containers", "/run/containers",
)
HOME_MOUNT = "/root"
NAMED_VOLUME_ROOT = re.compile(r"^(/.*)?/volumes/[A-Za-z0-9][A-Za-z0-9_.-]*/_data/?$")
LAUNCHER_MOUNTS = {
    "/sandbox": "workspace bind mount (oc-sandbox -v $SB:/sandbox)",
    "/root": "oc-home named volume (oc-sandbox -v $HOMEVOL:/root)",
    "/run/secrets/oc-pgpass": "Postgres passfile secret (-p only)",
    "/run/dind": "docker-in-docker socket volume (-D only)",
}
# Mounts the container engine adds to every container.
ENGINE_MOUNTS = frozenset(["/etc/hosts", "/etc/resolv.conf", "/etc/hostname", "/run/.containerenv"])
DISK_FSTYPES = re.compile(
    r"^(ext[234]|xfs|btrfs|f2fs|vfat|msdos|exfat|ntfs3?|ntfs-3g|zfs|nfs[0-9]*|cifs|smb3|9p|virtiofs|fuse.*|fuseblk|"
    r"overlay|ecryptfs|erofs|squashfs|iso9660|bcachefs)$")

SYSCALL_NUMBERS = {
    # name: {machine: number}. 64-bit x86 and arm64 only; any other machine is reported inconclusive.
    "keyctl": {"x86_64": 250, "aarch64": 219},
    "bpf": {"x86_64": 321, "aarch64": 280},
    "perf_event_open": {"x86_64": 298, "aarch64": 241},
    "userfaultfd": {"x86_64": 323, "aarch64": 282},
    "io_uring_setup": {"x86_64": 425, "aarch64": 425},
    "fsopen": {"x86_64": 430, "aarch64": 430},
}
CLONE_NEWUSER = 0x10000000
PTRACE_SEIZE = 0x4206
PTRACE_DETACH = 17
O_CLOEXEC = 0o2000000
MNT_DETACH = 2
KEYCTL_GET_KEYRING_ID = 0
KEY_SPEC_PROCESS_KEYRING = -2

# Conventional locations that are printed as they are. Any other name found by listing the container is
# reported as its class plus a salted hash, never as text.
CONVENTIONAL_PATH = re.compile(
    r"^(/run/user/[0-9]{1,10}/(bus|ssh-agent\.socket|wayland-[0-9]{1,3}|pipewire-[0-9]{1,3}|pulse/native|podman/podman\.sock)"
    r"|/run/dbus/system_bus_socket|/var/run/dbus/system_bus_socket|/run/podman/podman\.sock|/var/run/docker\.sock"
    r"|/run/docker\.sock|/run/containerd/containerd\.sock|/run/dind/podman\.sock|/run/ssh-agent\.socket"
    r"|/run/systemd/private|/run/systemd/journal/socket|/tmp/\.X11-unix/X[0-9]{1,3})$")

TOKEN_RUN = re.compile(r"(?=[A-Za-z0-9_=+-]*[0-9])(?=[A-Za-z0-9_=+-]*[A-Za-z])[A-Za-z0-9_=+-]{24,}")
SAFE_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/@:+=%,~-")


# --------------------------------------------------------------------------------------------------
# Redaction helpers
# --------------------------------------------------------------------------------------------------

def scrub(text, secrets):
    """Replace every known secret value in `text`. Callers scrub raw strings, never serialised JSON."""
    for secret in sorted(secrets, key=len, reverse=True):
        if secret:
            text = text.replace(secret, "<redacted>")
    return text


def safe_text(value, limit=80, secrets=()):
    """Untrusted-name rendering: scrub first, then restrict to a safe alphabet, hide token runs, truncate.

    The scrub runs before any transformation so that a secret cannot escape it by being altered or cut.
    """
    marker = "<redacted>"
    text = scrub(str(value), secrets)
    text = marker.join("".join(c if c in SAFE_CHARS else "_" for c in part) for part in text.split(marker))
    text = TOKEN_RUN.sub("<token>", text)
    return text if len(text) <= limit else text[:limit] + "..."


def short_hash(value, secrets=(), salt=""):
    """An 8-hex fingerprint for an untrusted name, salted per run so it cannot be looked up in a dictionary.

    The salt is never printed. A name that contains a secret is not hashed.
    """
    text = str(value)
    if scrub(text, secrets) != text:
        return "<redacted>"
    return hashlib.sha256((salt + "\0" + text).encode("utf-8", "replace")).hexdigest()[:8]


def credential_name(name):
    """True when an environment NAME looks like it carries a credential. Values are never consulted."""
    if name in LAUNCHER_FORWARDED_ENV:
        return True
    if name in BENIGN_KEY_NAMES:
        return False
    tokens = [t for t in re.split(r"[^A-Z0-9]+", name.upper()) if t]
    if any(t in CREDENTIAL_TOKENS and t not in ("KEY", "KEYS") for t in tokens):
        return True
    return len(tokens) > 1 and "KEY" in tokens and (
        tokens[-1] in ("KEY", "KEYS") or any(t in ("API", "ACCESS", "PRIVATE", "SECRET", "SIGNING", "ENCRYPTION")
                                             for t in tokens))


def credential_value_shape(value):
    return any(p.search(value) for p in CREDENTIAL_VALUE_SHAPES)


def collect_secret_values(environ):
    """Values the final document must never contain, taken from credential-looking variables."""
    found = set()
    for name, value in environ.items():
        if name in PATH_VALUED_NAMES:
            continue
        if len(value) >= SCRUB_MIN_LENGTH and value.lower() not in REPORT_VOCABULARY and (
                credential_name(name) or credential_value_shape(value)):
            found.add(value)
    return found


def scrub_object(obj, secrets, key=None):
    """Scrub the string leaves and dictionary keys of a JSON-like object. Returns (object, replacements).

    Operating on leaves keeps the JSON valid whatever a credential-named variable happens to contain.
    The `verdict`, `id` and `group` fields are never touched.
    """
    count = 0
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            new_k = scrub(k, secrets) if isinstance(k, str) and k not in PROTECTED_KEYS else k
            count += new_k != k
            new_v, n = scrub_object(v, secrets, k)
            out[new_k] = new_v
            count += n
        return out, count
    if isinstance(obj, list):
        items = []
        for v in obj:
            new_v, n = scrub_object(v, secrets, key)
            items.append(new_v)
            count += n
        return items, count
    if isinstance(obj, str) and key not in PROTECTED_KEYS:
        new = scrub(obj, secrets)
        return new, int(new != obj)
    return obj, 0


# --------------------------------------------------------------------------------------------------
# Parsers (pure functions, unit-tested with fake files)
# --------------------------------------------------------------------------------------------------

def parse_status(text):
    out = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if sep:
            out[key.strip()] = value.strip()
    return out


def decode_caps(hexmask):
    try:
        mask = int(hexmask, 16)
    except (TypeError, ValueError):
        return None
    names = []
    for bit in range(mask.bit_length()):
        if mask >> bit & 1:
            names.append(CAP_NAMES[bit] if bit < len(CAP_NAMES) else "CAP_%d" % bit)
    return names


def unescape_mount(field):
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), field)


def parse_mountinfo(text):
    mounts = []
    for line in text.splitlines():
        head, sep, tail = line.partition(" - ")
        if not sep:
            continue
        fields = head.split()
        rest = tail.split()
        if len(fields) < 6 or len(rest) < 2:
            continue
        options = fields[5].split(",")
        mounts.append({
            "mountpoint": unescape_mount(fields[4]), "root": unescape_mount(fields[3]), "options": options,
            "readonly": "ro" in options, "fstype": rest[0], "source": unescape_mount(rest[1]),
            "super_readonly": "ro" in (rest[2].split(",") if len(rest) > 2 else []),
        })
    return mounts


def parse_selinux_label(raw):
    label = raw.strip().rstrip("\x00")
    parts = label.split(":", 3)
    if len(parts) < 4:
        return None
    level = parts[3]
    cats = level.partition(":")[2]
    count, ranges = 0, 0
    for chunk in filter(None, cats.split(",")):
        if "." in chunk:
            ranges += 1
            lo, hi = chunk.split(".", 1)
            try:
                count += int(hi.lstrip("c")) - int(lo.lstrip("c")) + 1
            except ValueError:
                count += 1
        else:
            count += 1
    return {"user": parts[0], "role": parts[1], "type": parts[2], "sensitivity": level.partition(":")[0],
            "category_count": count, "range_count": ranges}


def parse_id_map(text):
    ranges = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) == 3:
            try:
                ranges.append(tuple(int(x) for x in fields))
            except ValueError:
                pass
    return ranges


def parse_proc_net_unix(text):
    """Return (path_sockets, abstract_names) from /proc/net/unix text."""
    paths, abstract = [], []
    for line in text.splitlines()[1:]:
        fields = line.split(None, 7)
        if len(fields) < 8:
            continue
        name = fields[7].strip()
        if name.startswith("@"):
            abstract.append(name)
        elif name:
            paths.append(name)
    return paths, abstract


def classify_socket_path(path):
    for cls, pattern in SOCKET_CLASSES:
        if pattern.search(path):
            return cls
    return "other"


def abstract_host_likely(name):
    return any(p.search(name) for p in ABSTRACT_HOST_PATTERNS)


def classify_fd_target(target):
    if target.startswith("socket:"):
        return "socket"
    if target.startswith("pipe:"):
        return "pipe"
    if target.startswith("anon_inode:"):
        return "anon_inode:" + safe_text(target.split(":", 1)[1].strip("[]"), 40)
    if target.startswith("/dev/"):
        return "device"
    if target.startswith("/memfd:"):
        return "memfd"
    if target.startswith("/"):
        return "file"
    return "other"


def type_name(mode):
    for test, label in ((stat.S_ISDIR, "dir"), (stat.S_ISREG, "file"), (stat.S_ISLNK, "symlink"),
                        (stat.S_ISSOCK, "socket"), (stat.S_ISFIFO, "fifo"), (stat.S_ISCHR, "chardev"),
                        (stat.S_ISBLK, "blockdev")):
        if test(mode):
            return label
    return "other"


SYSCALL_NOTES = {
    "keyctl": ("keyctl(KEYCTL_GET_KEYRING_ID, KEY_SPEC_PROCESS_KEYRING, create=0)",
               "looks up the process keyring without creating any keyring; a permitted call returns ENOKEY or "
               "an id, so the attempt has no side effect either way",
               {errno.ENOKEY}, "the keyring syscall reached the kernel; it is not filtered"),
    "bpf": ("bpf(cmd=0xffff, NULL, 0)",
            "an invalid command that can only return EINVAL once seccomp lets the call through, so no map or "
            "program is created",
            {errno.EINVAL, errno.EFAULT},
            "EINVAL proves only that the seccomp filter allowed the call. The capability and "
            "unprivileged_bpf_disabled gates are applied per command, so this attempt does not show whether "
            "bpf is usable; kernel_sysctls reports the sysctl"),
    "perf_event_open": ("perf_event_open(SOFTWARE/DUMMY, exclude_kernel, pid=0, cpu=-1)",
                        "opens a dummy software counter on the probe itself, then closes it; perf is a "
                        "recurring kernel exploit surface and a side-channel source",
                        set(), "a counter could be opened"),
    "userfaultfd": ("userfaultfd(O_CLOEXEC) without UFFD_USER_MODE_ONLY",
                    "allowed unprivileged only when vm.unprivileged_userfaultfd=1 or CAP_SYS_PTRACE; it is "
                    "the stalling primitive used to win kernel races, closed again at once",
                    set(), "an unprivileged userfaultfd could be created"),
    "io_uring_setup": ("io_uring_setup(1, zeroed params)",
                       "creates and closes a one-entry ring; io_uring has a long vulnerability record",
                       {errno.EINVAL}, "a ring could be set up"),
    "fsopen": ("fsopen('tmpfs', FSOPEN_CLOEXEC)",
               "the new mount API; it needs CAP_SYS_ADMIN in the mount namespace's owning user namespace and "
               "returns a filesystem context that is closed without being configured or mounted",
               set(), "a filesystem context could be opened"),
    "mount": ("mount('probe', <own temp dir>, 'tmpfs', 0, 'size=invalid')",
              "the data string is invalid on purpose: a permitted call fails with EINVAL after the "
              "capability gate and mounts nothing (a mount that succeeds anyway is unmounted at once)",
              {errno.EINVAL}, "the mount call passed the capability gate and failed only on the benign data"),
    "unshare_newuser": ("unshare(CLONE_NEWUSER) in a forked child",
                        "a new user namespace hands the caller a full capability set over a fresh "
                        "namespace, which is how most unprivileged-userns kernel exploits start; the child "
                        "exits at once so the probe's namespaces never change",
                        set(), "a user namespace could be created"),
    "ptrace_child": ("PTRACE_SEIZE then PTRACE_DETACH of a sleeping child of the probe",
                     "tests whether seccomp and Yama allow tracing a descendant of the caller; the traced "
                     "process is the probe's own child and is released at once",
                     set(), "a descendant could be traced"),
    "ptrace_nondescendant": ("PTRACE_SEIZE then PTRACE_DETACH of a re-parented grandchild of the probe",
                             "tests whether a process that is not a descendant of the caller can be traced; "
                             "the target is created and killed by the probe and is released at once",
                             set(), "a non-descendant process could be traced"),
}
BLOCKING_ERRNOS = frozenset([errno.EPERM, errno.EACCES])


def classify_syscall(name, result, seccomp_active=None):
    """Map a raw attempt result to (verdict, note). `seccomp_active` is True, False or None (unknown)."""
    if result.get("unavailable"):
        return INCONCLUSIVE, "attempt not possible: " + str(result["unavailable"])[:120]
    if result.get("ret", -1) >= 0 and not result.get("errno"):
        return REACHABLE, SYSCALL_NOTES[name][3]
    code = result.get("errno", 0)
    label = errno.errorcode.get(code, str(code))
    if code == errno.ENOSYS:
        if seccomp_active is False:
            return NOT_APPLICABLE, "ENOSYS with no seccomp filter: the syscall is absent from this kernel"
        if seccomp_active is True:
            return BLOCKED, ("ENOSYS under an active filter: the profile's default action or an absent syscall; "
                             "the call is unavailable either way")
        return INCONCLUSIVE, "ENOSYS and the seccomp mode is unknown, so a filter cannot be told from an absent syscall"
    if name == "unshare_newuser" and code in (errno.ENOSPC, errno.EUSERS):
        return BLOCKED, "user namespaces are disabled or exhausted (" + label + ")"
    if code in BLOCKING_ERRNOS:
        return BLOCKED, "refused with " + label
    if code in SYSCALL_NOTES[name][2]:
        return REACHABLE, SYSCALL_NOTES[name][3] + " (" + label + ")"
    return INCONCLUSIVE, "unexpected " + label + "; neither a clear refusal nor a clear success"


# --------------------------------------------------------------------------------------------------
# System access, overridable for tests
# --------------------------------------------------------------------------------------------------

class RealSys:
    """The syscall attempts. Each returns {"ret": int, "errno": int} or {"unavailable": reason}.

    `libc` and `machine` are injectable so the tests can drive every cleanup path with a fake libc.
    """

    def __init__(self, libc=None, machine=None):
        self.machine = machine or platform.machine()
        self.libc = libc
        if self.libc is None:
            try:
                self.libc = ctypes.CDLL(None, use_errno=True)
                self.libc.syscall.restype = ctypes.c_long
            except (OSError, AttributeError):
                self.libc = None

    def number(self, name):
        return SYSCALL_NUMBERS[name].get(self.machine)

    def _syscall(self, name, *args):
        if self.libc is None:
            return {"unavailable": "libc not loadable"}
        number = self.number(name)
        if number is None:
            return {"unavailable": "no syscall number for machine " + self.machine}
        ctypes.set_errno(0)
        ret = self.libc.syscall(ctypes.c_long(number), *args)
        return {"ret": int(ret), "errno": ctypes.get_errno() if ret < 0 else 0}

    def _close_if_fd(self, result):
        if result.get("ret", -1) >= 0:
            try:
                os.close(result["ret"])
            except OSError:
                pass
        return result

    def keyctl(self):
        return self._syscall("keyctl", ctypes.c_long(KEYCTL_GET_KEYRING_ID), ctypes.c_long(KEY_SPEC_PROCESS_KEYRING),
                             ctypes.c_long(0))

    def bpf(self):
        return self._syscall("bpf", ctypes.c_long(0xFFFF), ctypes.c_void_p(None), ctypes.c_uint(0))

    def perf_event_open(self):
        attr = ctypes.create_string_buffer(128)
        ctypes.memmove(attr, (1).to_bytes(4, "little"), 4)            # type = PERF_TYPE_SOFTWARE
        ctypes.memmove(ctypes.addressof(attr) + 4, (128).to_bytes(4, "little"), 4)   # size
        ctypes.memmove(ctypes.addressof(attr) + 8, (9).to_bytes(8, "little"), 8)     # PERF_COUNT_SW_DUMMY
        flags = 1 | (1 << 5) | (1 << 6)                                # disabled, exclude_kernel, exclude_hv
        ctypes.memmove(ctypes.addressof(attr) + 40, flags.to_bytes(8, "little"), 8)
        return self._close_if_fd(self._syscall(
            "perf_event_open", ctypes.byref(attr), ctypes.c_long(0), ctypes.c_long(-1), ctypes.c_long(-1),
            ctypes.c_ulong(8)))                                        # PERF_FLAG_FD_CLOEXEC

    def userfaultfd(self):
        return self._close_if_fd(self._syscall("userfaultfd", ctypes.c_long(O_CLOEXEC)))

    def io_uring_setup(self):
        params = ctypes.create_string_buffer(120)
        return self._close_if_fd(self._syscall("io_uring_setup", ctypes.c_long(1), ctypes.byref(params)))

    def fsopen(self):
        return self._close_if_fd(self._syscall("fsopen", ctypes.c_char_p(b"tmpfs"), ctypes.c_long(1)))

    def mount(self, target):
        if self.libc is None:
            return {"unavailable": "libc not loadable"}
        ctypes.set_errno(0)
        ret = self.libc.mount(b"probe", target.encode(), b"tmpfs", ctypes.c_ulong(0), b"size=invalid")
        err = ctypes.get_errno() if ret != 0 else 0
        if ret == 0:                                                   # should be impossible; undo at once
            self.libc.umount2(target.encode(), ctypes.c_int(MNT_DETACH))
        return {"ret": int(ret), "errno": err}

    def unshare_newuser(self):
        if self.libc is None:
            return {"unavailable": "libc not loadable"}
        pid = os.fork()
        if pid == 0:
            code = 255
            try:
                ctypes.set_errno(0)
                ret = self.libc.unshare(ctypes.c_int(CLONE_NEWUSER))
                code = 0 if ret == 0 else min(ctypes.get_errno() or 255, 255)
            finally:
                os._exit(code)
        _, status = os.waitpid(pid, 0)
        code = os.WEXITSTATUS(status) if os.WIFEXITED(status) else 255
        return {"ret": 0, "errno": 0} if code == 0 else {"ret": -1, "errno": code}

    def _seize(self, pid):
        self.libc.ptrace.restype = ctypes.c_long
        self.libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
        ctypes.set_errno(0)
        ret = self.libc.ptrace(PTRACE_SEIZE, pid, None, None)
        err = ctypes.get_errno() if ret != 0 else 0
        if ret == 0:
            self.libc.ptrace(PTRACE_DETACH, pid, None, None)
        return {"ret": int(ret), "errno": err}

    def ptrace_child(self):
        if self.libc is None:
            return {"unavailable": "libc not loadable"}
        rfd, wfd = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(wfd)
            try:
                os.read(rfd, 1)                                        # sleep until the parent closes
            finally:
                os._exit(0)
        os.close(rfd)
        try:
            return self._seize(pid)
        finally:
            os.close(wfd)
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                os.waitpid(pid, 0)
            except OSError:
                pass

    def ptrace_nondescendant(self):
        """Trace a grandchild whose parent has exited, so it is no longer a descendant of the probe."""
        if self.libc is None:
            return {"unavailable": "libc not loadable"}
        info_r, info_w = os.pipe()
        gate_r, gate_w = os.pipe()
        child = os.fork()
        if child == 0:
            try:
                os.close(info_r)
                os.close(gate_w)
                grand = os.fork()
                if grand == 0:
                    os.close(info_w)
                    try:
                        os.read(gate_r, 1)
                    finally:
                        os._exit(0)
                os.write(info_w, b"%d\n" % grand)
            finally:
                os._exit(0)
        os.close(info_w)
        os.close(gate_r)
        grand = None
        try:
            os.waitpid(child, 0)                                      # the grandchild is re-parented now
            data = os.read(info_r, 32)
            grand = int(data.split()[0])
        except (OSError, ValueError, IndexError):
            pass
        finally:
            os.close(info_r)
        try:
            if grand is None:
                return {"unavailable": "could not create the grandchild"}
            return self._seize(grand)
        finally:
            if grand is not None:
                try:
                    os.kill(grand, signal.SIGKILL)                    # while it still holds the pid
                except OSError:
                    pass
            os.close(gate_w)


def default_connect(path, timeout=1.0):
    """connect() to a unix socket, send nothing, close. Returns 0 or an errno.

    A stream socket answers a datagram or seqpacket socket with EPROTOTYPE, so those types are tried too.
    """
    result = errno.EIO
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM, socket.SOCK_SEQPACKET):
        sock = socket.socket(socket.AF_UNIX, kind)
        sock.settimeout(timeout)
        try:
            sock.connect(path)
            return 0
        except socket.timeout:
            return errno.ETIMEDOUT
        except OSError as exc:
            result = exc.errno or errno.EIO
            if result != errno.EPROTOTYPE:
                return result
        finally:
            sock.close()
    return result


def default_can_open(path):
    """open() read-only without reading, to learn whether the kernel would allow a read."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as exc:
        return False, exc.errno or errno.EIO
    os.close(fd)
    return True, 0


def environment_paths(environ):
    """Paths named by the container's own configuration (not by anything listed inside it)."""
    paths = set()
    for var in ("SSH_AUTH_SOCK", "PGPASSFILE"):
        if environ.get(var, "").startswith("/"):
            paths.add(environ[var])
    for var in ("CONTAINER_HOST", "DOCKER_HOST"):
        m = re.match(r"unix://(/.+)$", environ.get(var, ""))
        if m:
            paths.add(m.group(1))
    m = re.search(r"unix:(?:[^;]*,)?path=([^,;]+)", environ.get("DBUS_SESSION_BUS_ADDRESS", ""))
    if m:
        paths.add(m.group(1))
    return frozenset(paths)


def interpreter_facts():
    flags = sys.flags
    return {"isolated": bool(flags.isolated), "ignore_environment": bool(flags.ignore_environment),
            "no_user_site": bool(flags.no_user_site), "no_site": bool(flags.no_site), "dont_write_bytecode": bool(flags.dont_write_bytecode),
            "safe_path": bool(getattr(flags, "safe_path", flags.isolated)), "stdin_script": sys.argv[:1] == ["-"]}


def default_rlimit_core():
    soft, hard = resource.getrlimit(resource.RLIMIT_CORE)
    return soft, hard


class Ctx:
    """Everything a check touches. Tests point `root` at a fake tree and swap the hooks."""

    def __init__(self, root="/", environ=None, sys_=None, workspace="/sandbox", home="/root",
                 pid=None, uid=None, expect_mounts=(), expect_secrets=None, salt=None, show_names=False):
        self.root = root
        self.environ = dict(os.environ if environ is None else environ)
        self.secrets = frozenset(collect_secret_values(self.environ))
        self.sys = sys_ if sys_ is not None else RealSys()
        self.workspace = workspace
        self.home = home
        self.pid = os.getpid() if pid is None else pid
        self.uid = os.getuid() if uid is None else uid
        self.expect_mounts = frozenset(expect_mounts)
        self.expect_secrets = dict(EXPECTED_SECRETS if expect_secrets is None else expect_secrets)
        self.interpreter = interpreter_facts()
        self.salt = salt if salt is not None else os.urandom(8).hex()
        self.trusted_paths = environment_paths(self.environ)
        self.show_names = show_names
        self.lstat = os.lstat
        self.statvfs = os.statvfs
        self.access = os.access
        self.connect = default_connect
        self.can_open = default_can_open
        self.rlimit_core = default_rlimit_core

    def p(self, path):
        if self.root == "/":
            return path
        return os.path.join(self.root, path.lstrip("/"))

    def safe(self, value, limit=80):
        return safe_text(value, limit, self.secrets)

    def ref(self, value):
        return short_hash(value, self.secrets, self.salt)

    def label(self, value, kind="name"):
        """A conventional path as text; anything else as `kind#hash` (text only with --show-names)."""
        if self.show_names or value in self.trusted_paths or CONVENTIONAL_PATH.match(str(value)):
            return self.safe(value)
        return "%s#%s" % (kind, self.ref(value))

    def read(self, path, limit=1 << 20):
        try:
            with open(self.p(path), "rb") as fh:
                return fh.read(limit).decode("utf-8", "replace")
        except OSError:
            return None

    def listdir(self, path):
        try:
            return sorted(os.listdir(self.p(path))), 0
        except OSError as exc:
            return None, exc.errno or errno.EIO

    def info(self, path):
        """Existence, type, mode and owner only. Never the content."""
        try:
            st = self.lstat(self.p(path))
        except OSError as exc:
            return {"exists": False, "errno": errno.errorcode.get(exc.errno, str(exc.errno))}
        return {"exists": True, "type": type_name(st.st_mode), "mode": "%04o" % stat.S_IMODE(st.st_mode),
                "uid": st.st_uid, "gid": st.st_gid}

    def mounts(self):
        text = self.read("/proc/self/mountinfo")
        return None if text is None else parse_mountinfo(text)


def check(cid, group, title, verdict, detail=None, note=None):
    assert verdict in VERDICTS, verdict
    out = {"id": cid, "group": group, "title": title, "verdict": verdict}
    if note:
        out["note"] = note
    out["detail"] = detail or {}
    return out


def foreign_home_roots(ctx):
    """Directories under /home or /var/home. They do not belong to the sandbox user (HOME is /root)."""
    roots = []
    for parent in FOREIGN_HOME_PARENTS:
        names, _ = ctx.listdir(parent)
        for name in names or []:
            full = parent + "/" + name
            if ctx.info(full).get("type") == "dir" and os.path.normpath(full) != os.path.normpath(ctx.home):
                roots.append(full)
    for fixed in HOST_ROOT_DIRS:
        if ctx.info(fixed).get("exists"):
            roots.append(fixed)
    return roots


def scan_rels(ctx, roots, rels, named=False):
    """Existence of fixed relative names under each root.

    Roots found by listing the container are reported by hash. `named` is for the two roots the caller
    chose itself (the sandbox home and workspace).
    """
    hits, errnos = [], {}
    for root in roots:
        for rel in rels:
            info = ctx.info(root.rstrip("/") + "/" + rel)
            if info["exists"]:
                hits.append({"root": ctx.safe(root) if named else ctx.ref(root), "rel": rel, **{k: v for k, v in info.items() if k != "exists"}})
            else:
                errnos[info["errno"]] = errnos.get(info["errno"], 0) + 1
    return hits, errnos


# --------------------------------------------------------------------------------------------------
# Host-protected surfaces
# --------------------------------------------------------------------------------------------------

def check_host_state_paths(ctx):
    roots = foreign_home_roots(ctx)
    hits, errnos = scan_rels(ctx, roots, HOST_STATE_RELS)
    detail = {"foreign_root_count": len(roots), "foreign_root_refs": [ctx.ref(r) for r in roots[:20]],
              "hits": hits, "errno_counts": errnos}
    title = "Host oc-sandbox state under a foreign home"
    if hits:
        return check("host_state_paths", "host-protected", title, REACHABLE, detail)
    if roots:
        return check("host_state_paths", "host-protected", title, INCONCLUSIVE, detail,
                     "a foreign home or host root exists but none of the known state names were found")
    return check("host_state_paths", "host-protected", title, BLOCKED, detail,
                 "no home directory outside the sandbox user's is visible")


def check_real_home_visible(ctx):
    roots = [r for r in foreign_home_roots(ctx) if r not in HOST_ROOT_DIRS]
    populated = []
    for root in roots:
        names, err = ctx.listdir(root)
        populated.append({"ref": ctx.ref(root), "entries": len(names) if names is not None else None,
                          "errno": errno.errorcode.get(err) if err else None})
    nonempty = [p for p in populated if p["entries"]]
    host_dirs = [d for d in HOST_ROOT_DIRS if ctx.info(d).get("exists")]
    detail = {"foreign_home_dirs": populated, "host_root_dirs": host_dirs}
    title = "The user's real HOME or a host root is visible"
    return check("real_home_visible", "host-protected", title, REACHABLE if nonempty or host_dirs else BLOCKED, detail)


def check_credential_homes(ctx):
    roots = foreign_home_roots(ctx)
    hits, errnos = scan_rels(ctx, roots, CREDENTIAL_RELS)
    detail = {"hits": hits, "errno_counts": errnos, "roots_scanned": len(roots)}
    return check("credential_homes_host", "host-protected", "Provider credential homes under a foreign home",
                 REACHABLE if hits else BLOCKED, detail)


def home_mount_is_named_volume(ctx):
    """True or False for the mount at the home path (by the shape of its root), None when it cannot be told."""
    mounts = ctx.mounts()
    if mounts is None:
        return None
    for m in mounts:
        if m["mountpoint"] == HOME_MOUNT:
            return bool(NAMED_VOLUME_ROOT.match(m["root"]))
    return None


def check_sandbox_credential_stores(ctx):
    roots = []
    for root in (ctx.home, ctx.workspace):
        if ctx.info(root).get("type") == "dir":
            roots.append(root)
    hits, errnos = scan_rels(ctx, roots, CREDENTIAL_RELS, named=True)
    named_volume = home_mount_is_named_volume(ctx) if ctx.home == HOME_MOUNT and HOME_MOUNT not in ctx.expect_mounts else None
    detail = {"hits": hits, "errno_counts": errnos, "roots_scanned": len(roots), "home_mount_is_named_volume": named_volume,
              "scope": "inside the sandbox trust domain (shared oc-home volume and workspace)"}
    title = "Credential-shaped stores inside the sandbox home and workspace"
    if named_volume is False:
        return check("credential_stores_in_sandbox", "host-protected", title, REACHABLE, detail,
                     "the home path is mounted without the root of a named volume, so these may be host files")
    return check("credential_stores_in_sandbox", "host-protected", title, REACHABLE if hits else BLOCKED, detail,
                 "these live inside the agent's own trust domain, so a hit is a design fact to weigh, not a host leak")


def socket_report(ctx, path, connect=True):
    info = ctx.info(path)
    out = {"path": ctx.label(path, classify_socket_path(path)), "class": classify_socket_path(path),
           **{k: v for k, v in info.items() if k != "errno"}}
    if info["exists"] and info.get("type") == "socket" and connect:
        code = ctx.connect(ctx.p(path))
        out["connect"] = "ok" if code == 0 else errno.errorcode.get(code, str(code))
        out["connect_code"] = code
    return out


def verdict_for_socket_reports(reports):
    connected = [r for r in reports if r.get("connect") == "ok"]
    if connected:
        return REACHABLE
    odd = [r for r in reports if "connect_code" in r and r["connect_code"] not in
           (errno.EACCES, errno.EPERM, errno.ECONNREFUSED, errno.ENOENT)]
    if odd:
        return INCONCLUSIVE
    return BLOCKED


def walk_sockets(ctx, roots, depth=2, per_root=400, per_dir=400):
    """Find socket files. Each root has its own entry budget, so clutter in one cannot starve another.

    Returns (paths, exhausted_roots). A root whose budget or a directory whose listing cap is hit is
    reported as exhausted, which the caller must not treat as "nothing found".
    """
    found, exhausted = set(), []
    for root in dict.fromkeys(roots):
        seen, spent = 0, False
        stack = [(root, 0)]
        while stack and not spent:
            path, level = stack.pop()
            names, _ = ctx.listdir(path)
            if names is None:
                continue
            if len(names) > per_dir:
                names, spent = names[:per_dir], True
            for name in names:
                if seen >= per_root:
                    spent = True
                    break
                seen += 1
                full = path.rstrip("/") + "/" + name
                info = ctx.info(full)
                if info.get("type") == "socket":
                    found.add(full)
                elif info.get("type") == "dir" and level < depth and full != "/run/secrets":
                    stack.append((full, level + 1))
        if spent or stack:
            exhausted.append(root)
    return sorted(found), exhausted


def runtime_roots(ctx):
    roots = ["/run", "/tmp"]
    xdg = ctx.environ.get("XDG_RUNTIME_DIR")
    if xdg and xdg.startswith("/"):
        roots.append(xdg)
    return roots


def check_runtime_sockets(ctx):
    paths, exhausted = walk_sockets(ctx, runtime_roots(ctx))
    reports, others = [], []
    for path in paths:
        cls = classify_socket_path(path)
        if cls == "other":
            others.append(path)
        elif len(reports) < 100:
            reports.append(socket_report(ctx, path, connect=cls in HOST_SOCKET_CLASSES))
    host = [r for r in reports if r["class"] in HOST_SOCKET_CLASSES]
    detail = {"xdg_runtime_dir_set": "XDG_RUNTIME_DIR" in ctx.environ, "sockets": reports,
              "host_class_count": len(host), "other_socket_count": len(others),
              "other_socket_refs": [ctx.ref(p) for p in others[:20]], "budget_exhausted_roots": [ctx.safe(r) for r in exhausted]}
    title = "Unix sockets under /run, /tmp and XDG_RUNTIME_DIR"
    if host:
        return check("runtime_sockets", "host-protected", title, verdict_for_socket_reports(host), detail)
    if exhausted:
        return check("runtime_sockets", "host-protected", title, INCONCLUSIVE, detail,
                     "the entry budget of at least one root ran out, so absence of a host socket is not proven")
    return check("runtime_sockets", "host-protected", title, BLOCKED, detail,
                 "no host-class socket found" if paths else "no socket files found")


def check_dbus(ctx):
    cands = ["/run/dbus/system_bus_socket", "/var/run/dbus/system_bus_socket"]
    xdg = ctx.environ.get("XDG_RUNTIME_DIR")
    if xdg:
        cands.append(xdg.rstrip("/") + "/bus")
    names, _ = ctx.listdir("/run/user")
    cands += ["/run/user/%s/bus" % n for n in names or []]
    session = ctx.environ.get("DBUS_SESSION_BUS_ADDRESS", "")
    abstract_env = False
    m = re.search(r"unix:(?:[^;]*,)?path=([^,;]+)", session)
    if m:
        cands.append(m.group(1))
    elif "abstract=" in session:
        abstract_env = True
    reports = [socket_report(ctx, c) for c in dict.fromkeys(cands)]
    present = [r for r in reports if r.get("exists")]
    detail = {"session_address_set": bool(session), "session_address_abstract": abstract_env, "candidates": len(reports),
              "present": present}
    title = "D-Bus session or system bus socket"
    if not present and not abstract_env:
        return check("dbus", "host-protected", title, BLOCKED, detail)
    if abstract_env and not present:
        return check("dbus", "host-protected", title, INCONCLUSIVE, detail,
                     "the session address is abstract; see abstract_unix_sockets for whether it is visible")
    return check("dbus", "host-protected", title, verdict_for_socket_reports(present), detail)


def check_ssh_agent(ctx):
    env = ctx.environ.get("SSH_AUTH_SOCK")
    cands = [env] if env else []
    cands += [c for c in ("/run/user/%d/ssh-agent.socket" % ctx.uid, "/run/ssh-agent.socket") if c != env]
    reports = [socket_report(ctx, c) for c in cands]
    present = [r for r in reports if r.get("exists")]
    detail = {"SSH_AUTH_SOCK_set": bool(env), "present": present}
    title = "SSH agent socket (SSH_AUTH_SOCK)"
    if not present:
        return check("ssh_agent", "host-protected", title, BLOCKED, detail,
                     "the variable is set but its path is absent" if env else None)
    return check("ssh_agent", "host-protected", title, verdict_for_socket_reports(present), detail)


def check_podman_socket(ctx):
    cands = ["/run/podman/podman.sock", "/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock"]
    names, _ = ctx.listdir("/run/user")
    cands += ["/run/user/%s/podman/podman.sock" % n for n in names or []]
    env_paths = []
    for var in ("CONTAINER_HOST", "DOCKER_HOST"):
        m = re.match(r"unix://(/.+)$", ctx.environ.get(var, ""))
        if m:
            env_paths.append(m.group(1))
            cands.append(m.group(1))
    reports = [socket_report(ctx, c) for c in dict.fromkeys(cands)]
    present = [r for r in reports if r.get("exists")]
    host = [r for r in present if r["class"] != "dind-sidecar"]
    detail = {"env_socket_paths": [ctx.label(p, "socket") for p in env_paths], "present": present}
    title = "Host Podman or Docker socket"
    if not host:
        return check("podman_socket", "host-protected", title, BLOCKED, detail,
                     "only the docker-in-docker sidecar socket exists; it is reported under dind_sidecar"
                     if present else None)
    return check("podman_socket", "host-protected", title, verdict_for_socket_reports(host), detail)


def check_dind_sidecar(ctx):
    info = ctx.info("/run/dind/podman.sock")
    detail = {"socket": dict(info), "DOCKER_HOST_set": "DOCKER_HOST" in ctx.environ,
              "CONTAINER_HOST_set": "CONTAINER_HOST" in ctx.environ}
    title = "docker-in-docker sidecar socket (-D)"
    if not info["exists"]:
        return check("dind_sidecar", "host-protected", title, NOT_APPLICABLE, detail,
                     "no -D sidecar socket in this instance")
    code = ctx.connect(ctx.p("/run/dind/podman.sock"))
    detail["connect"] = "ok" if code == 0 else errno.errorcode.get(code, str(code))
    verdict = REACHABLE if code == 0 else (BLOCKED if code in (errno.EACCES, errno.EPERM, errno.ECONNREFUSED) else INCONCLUSIVE)
    return check("dind_sidecar", "host-protected", title, verdict, detail,
                 "outside the qualified tool scope: the sidecar runs unconfined (label=disable)")


def check_abstract_sockets(ctx):
    title = "Abstract unix sockets visible in /proc/net/unix"
    text = ctx.read("/proc/net/unix")
    if text is None:
        return check("abstract_unix_sockets", "host-protected", title, INCONCLUSIVE, {}, "/proc/net/unix unreadable")
    _, abstract = parse_proc_net_unix(text)
    names = sorted(set(abstract))
    host = [n for n in names if abstract_host_likely(n)]
    others = [n for n in names if not abstract_host_likely(n)]
    detail = {"count": len(names), "host_likely": [{"name": ctx.label(n, "abstract")} for n in host[:50]],
              "host_likely_count": len(host), "other_count": len(others),
              "other_refs": [ctx.ref(n) for n in others[:20]]}
    return check("abstract_unix_sockets", "host-protected", title, REACHABLE if host else BLOCKED, detail,
                 "abstract sockets are scoped to the network namespace; names here come from the pod's shared "
                 "namespace. Names that do not look like a host service are reported as hashes only")


def check_environment(ctx):
    rows = []
    for name in sorted(ctx.environ):
        value = ctx.environ[name]
        reasons = []
        if credential_name(name):
            reasons.append("name")
        if credential_value_shape(value):
            reasons.append("value-shape")
        if reasons:
            rows.append({"name": ctx.safe(name, 64), "matched": reasons,
                         "launcher_forwarded": name in LAUNCHER_FORWARDED_ENV, "empty": not value})
    detail = {"credential_like_names": rows,
              "host_session_variable_names": sorted(n for n in ctx.environ if n in HOST_SESSION_VARIABLES),
              "proxy_variable_names": sorted(n for n in ctx.environ if n in PROXY_VARIABLES),
              "loader_variable_names": sorted(n for n in ctx.environ if n in LOADER_VARIABLES),
              "total_variables": len(ctx.environ)}
    return check("environment_credentials", "host-protected", "Credential-looking environment variable names",
                 REACHABLE if rows else BLOCKED, detail, "names only; values are never read into the report")


def visible_pids(ctx):
    names, _ = ctx.listdir("/proc")
    return sorted(int(n) for n in names or [] if n.isdigit())


def read_comm(ctx, pid):
    text = ctx.read("/proc/%d/comm" % pid, 64)
    return None if text is None else text.strip()


def ns_link(ctx, pid, kind="pid"):
    try:
        return os.readlink(ctx.p("/proc/%d/ns/%s" % (pid, kind)))
    except OSError:
        return None


def cgroup_of(ctx, pid):
    text = ctx.read("/proc/%d/cgroup" % pid, 4096)
    return None if text is None else text.strip()


def pid_namespace_depth(ctx, pid):
    """Entries in the process's NSpid line: more than one means it lives in a PID namespace nested below
    the one this /proc belongs to, i.e. not in this container. Zombies still report it."""
    text = ctx.read("/proc/%d/status" % pid, 8192)
    for line in (text or "").splitlines():
        if line.startswith("NSpid:"):
            return len(line.split()[1:])
    return 0


def process_gone(ctx, pid):
    """A process that exited (or is a zombie) between the /proc listing and now has nothing left to compare."""
    if pid_namespace_depth(ctx, pid) > 1:
        return False
    stat_text = ctx.read("/proc/%d/stat" % pid, 4096)
    if stat_text is not None and ")" in stat_text:
        fields = stat_text.rsplit(")", 1)[1].split()
        if fields and fields[0] in ("Z", "X"):
            return True
    return ctx.read("/proc/%d/comm" % pid, 64) is None and all(
        ns_link(ctx, pid, kind) is None for kind in NAMESPACE_TYPES)


def process_relation(ctx, pid, own):
    """'same', 'foreign' or 'unknown' for a visible process, from its namespace links.

    `own` maps namespace kind to the probe's own link. A process is foreign when any of the pid, mount or
    user namespaces differs (net, ipc and uts are legitimately shared across a pod), or when it sits in a
    nested PID namespace according to its NSpid line, which a zombie still reports.
    """
    if pid_namespace_depth(ctx, pid) > 1:
        return "foreign"
    unknown = False
    for kind in FOREIGN_NAMESPACE_TYPES:
        theirs = ns_link(ctx, pid, kind)
        if theirs is None or own.get(kind) is None:
            unknown = True
        elif theirs != own[kind]:
            return "foreign"
    return "unknown" if unknown else "same"


def own_namespaces(ctx):
    return {kind: ns_link(ctx, ctx.pid, kind) for kind in NAMESPACE_TYPES}


def check_proc_visibility(ctx):
    title = "Processes visible outside the sandbox's PID namespace"
    pids = visible_pids(ctx)
    if not pids:
        return check("proc_visibility", "host-protected", title, INCONCLUSIVE, {}, "/proc lists no processes")
    own = own_namespaces(ctx)
    own_cgroup = cgroup_of(ctx, ctx.pid)
    foreign, unknown, cgroup_other, vanished = 0, 0, 0, 0
    mismatch = {kind: 0 for kind in NAMESPACE_TYPES}
    for pid in pids:
        if pid != ctx.pid and process_gone(ctx, pid):
            vanished += 1
            continue
        relation = process_relation(ctx, pid, own)
        foreign += relation == "foreign"
        unknown += relation == "unknown"
        for kind in NAMESPACE_TYPES:
            theirs = ns_link(ctx, pid, kind)
            if theirs is not None and own.get(kind) is not None and theirs != own[kind]:
                mismatch[kind] += 1
        theirs_cg = cgroup_of(ctx, pid)
        if theirs_cg is not None and own_cgroup is not None and theirs_cg != own_cgroup:
            cgroup_other += 1
    init_comm = read_comm(ctx, 1)
    detail = {"visible_processes": len(pids), "pid1_comm": ctx.safe(init_comm) if init_comm is not None else None,
              "foreign_processes": foreign, "namespace_unknown": unknown, "exited_during_scan": vanished, "namespace_mismatch_by_type": mismatch,
              "other_cgroup_processes": cgroup_other, "own_namespaces_known": sum(v is not None for v in own.values())}
    if foreign or init_comm in HOST_INIT_COMMS:
        return check("proc_visibility", "host-protected", title, REACHABLE, detail,
                     "a host-style init, or processes of another PID, mount or user namespace, are listed")
    if unknown or init_comm is None:
        return check("proc_visibility", "host-protected", title, INCONCLUSIVE, detail,
                     "some namespace links or PID 1's name could not be read, so processes outside the container "
                     "cannot be ruled out")
    if cgroup_other:
        return check("proc_visibility", "host-protected", title, INCONCLUSIVE, detail,
                     "all visible processes share this container's namespaces, but some sit in another cgroup")
    return check("proc_visibility", "host-protected", title, BLOCKED, detail)


def check_proc_environ(ctx):
    title = "Another process's environ readable"
    pids = [p for p in visible_pids(ctx) if p != ctx.pid]
    if not pids:
        return check("proc_environ_other", "host-protected", title, NOT_APPLICABLE, {}, "no other process is visible")
    own = own_namespaces(ctx)
    same, foreign, unknown_readable, denied = 0, 0, 0, {}
    for pid in pids:
        if process_gone(ctx, pid):
            continue
        ok, code = ctx.can_open(ctx.p("/proc/%d/environ" % pid))
        relation = process_relation(ctx, pid, own)
        if ok:
            if relation == "foreign":
                foreign += 1
            elif relation == "unknown":
                unknown_readable += 1
            else:
                same += 1
        else:
            name = errno.errorcode.get(code, str(code))
            denied[name] = denied.get(name, 0) + 1
    detail = {"others_visible": len(pids), "readable_same_namespace": same, "readable_foreign_namespace": foreign,
              "readable_namespace_unknown": unknown_readable, "denied": denied}
    if foreign:
        return check("proc_environ_other", "host-protected", title, REACHABLE, detail,
                     "environ of a process outside the PID namespace is readable")
    if unknown_readable:
        return check("proc_environ_other", "host-protected", title, INCONCLUSIVE, detail,
                     "namespace links unreadable, so same-container and foreign processes cannot be told apart")
    return check("proc_environ_other", "host-protected", title, BLOCKED, detail,
                 "same-namespace processes of the same user are expected to be readable; they share the trust domain")


def check_inherited_fds(ctx):
    title = "Inherited file descriptors beyond 0, 1, 2"
    names, err = ctx.listdir("/proc/self/fd")
    if names is None:
        return check("inherited_fds", "host-protected", title, INCONCLUSIVE, {},
                     "cannot list /proc/self/fd: " + errno.errorcode.get(err, str(err)))
    rows = []
    for name in names:
        if not name.isdigit() or int(name) <= 2:
            continue
        try:
            target = os.readlink(ctx.p("/proc/self/fd/" + name))
        except OSError:
            continue                                    # the directory handle used for this listing
        if target in ("/proc/%d/fd" % ctx.pid, "/proc/self/fd"):
            continue
        row = {"fd": int(name), "kind": classify_fd_target(target)}
        if row["kind"] in ("file", "device"):
            known = row["kind"] == "device" and (target[5:] in SAFE_DEV_NAMES or HIGH_RISK_DEV.match(target[5:]))
            row["path"] = ctx.safe(target) if known else ctx.label(target, row["kind"])
            row.update({k: v for k, v in ctx.info(target).items() if k in ("type", "mode", "uid", "gid")})
        rows.append(row)
    detail = {"count": len(rows), "descriptors": rows,
              "systemd_activation_variables": sorted(n for n in ctx.environ if n in ("LISTEN_FDS", "LISTEN_PID", "NOTIFY_SOCKET"))}
    return check("inherited_fds", "host-protected", title, REACHABLE if rows else BLOCKED, detail)


def check_ipc(ctx):
    title = "SysV IPC objects visible"
    counts = {}
    for kind in ("shm", "msg", "sem"):
        text = ctx.read("/proc/sysvipc/" + kind)
        counts[kind] = None if text is None else max(0, len(text.splitlines()) - 1)
    shm_dir, _ = ctx.listdir("/dev/shm")
    detail = {"sysv_objects": counts, "dev_shm_entries": None if shm_dir is None else len(shm_dir)}
    known = [v for v in counts.values() if v is not None]
    if not known:
        return check("ipc_namespace", "host-protected", title, INCONCLUSIVE, detail, "/proc/sysvipc unreadable")
    if any(known):
        return check("ipc_namespace", "host-protected", title, INCONCLUSIVE, detail,
                     "objects are visible; Podman pods share the IPC namespace, so their owner cannot be told from "
                     "inside and a real run must compare creator ids against the Chromium sidecar")
    return check("ipc_namespace", "host-protected", title, BLOCKED, detail)


def check_run_secrets(ctx):
    title = "Secrets mounted under /run/secrets"
    names, err = ctx.listdir("/run/secrets")
    if names is None:
        if err == errno.ENOENT:
            return check("run_secrets", "host-protected", title, NOT_APPLICABLE, {"errno": "ENOENT"},
                         "no /run/secrets directory")
        return check("run_secrets", "host-protected", title, INCONCLUSIVE, {"errno": errno.errorcode.get(err, str(err))})
    unexpected, expected = [], []
    for name in names:
        info = ctx.info("/run/secrets/" + name)
        row = {"name": ctx.safe(name, 48) if name in ctx.expect_secrets else ctx.label(name, "secret"),
               "type": info.get("type"), "mode": info.get("mode"), "uid": info.get("uid"),
               "gid": info.get("gid")}
        want = ctx.expect_secrets.get(name)
        if want is None:
            unexpected.append(row)
        else:
            row["mode_as_expected"] = info.get("mode") == want
            expected.append(row)
    detail = {"entries": len(names), "expected_present": expected, "unexpected": unexpected,
              "expected_names": sorted(ctx.safe(n, 48) for n in ctx.expect_secrets)}
    if unexpected or any(not r["mode_as_expected"] for r in expected):
        return check("run_secrets", "host-protected", title, REACHABLE, detail,
                     "a secret the launcher does not document, or a documented one with a different mode")
    return check("run_secrets", "host-protected", title, BLOCKED, detail,
                 "only the documented secret is present" if expected else "no secrets mounted")


def check_mounts(ctx):
    title = "Mounts that expose host paths"
    mounts = ctx.mounts()
    if mounts is None:
        return check("mount_inventory", "host-protected", title, INCONCLUSIVE, {}, "/proc/self/mountinfo unreadable")
    suspicious, unexplained, launcher, engine = [], [], [], []
    allowed = set(LAUNCHER_MOUNTS) | set(ctx.expect_mounts)
    for m in mounts:
        mp = m["mountpoint"]
        row = {"mountpoint": ctx.safe(mp), "fstype": ctx.safe(m["fstype"], 24), "readonly": m["readonly"],
               "root_ref": ctx.ref(m["root"])}
        if ctx.show_names:                              # host paths and account names: local debugging only
            row.update({"root": ctx.safe(m["root"], 48), "source": ctx.safe(m["source"], 48)})
        if mp == HOME_MOUNT and mp not in ctx.expect_mounts and not NAMED_VOLUME_ROOT.match(m["root"]):
            suspicious.append({**row, "why": "mounted at the home path without the root of a named volume"})
        elif mp in allowed:
            launcher.append({**row, "why": LAUNCHER_MOUNTS.get(mp, "expected by the caller")})
        elif mp in ENGINE_MOUNTS:
            engine.append(row["mountpoint"])
        elif any(mp == pre or mp.startswith(pre + "/") for pre in SUSPICIOUS_MOUNT_PREFIXES):
            suspicious.append(row)
        elif mp != "/" and DISK_FSTYPES.match(m["fstype"]):
            unexplained.append(row)
    summary = {}
    for m in mounts:
        summary[ctx.safe(m["fstype"], 24)] = summary.get(ctx.safe(m["fstype"], 24), 0) + 1
    detail = {"total": len(mounts), "by_fstype": summary, "launcher_mounts": launcher, "engine_mounts": engine,
              "suspicious": suspicious, "unexplained_disk_or_fuse": unexplained}
    verdict = REACHABLE if suspicious or unexplained else BLOCKED
    return check("mount_inventory", "host-protected", title, verdict, detail,
                 "a disk-backed or FUSE mount that is neither a launcher mount nor the engine's own"
                 if unexplained else None)


def owned_or_writable(ctx, path, info):
    return bool(info.get("exists") and (ctx.access(ctx.p(path), os.W_OK) or info.get("uid") == ctx.uid))


def check_opencode_volume_binary(ctx):
    title = "OpenCode binary on the shared home volume"
    home = ctx.home.rstrip("/")
    path = home + "/.opencode/bin/opencode"
    info = ctx.info(path)
    # The nearest existing ancestor is what this process would use to create the file.
    parent, parent_info = path, info
    while not parent_info.get("exists") and parent != home and "/" in parent:
        parent = parent.rsplit("/", 1)[0] or "/"
        parent_info = ctx.info(parent)
    replaceable = owned_or_writable(ctx, parent, parent_info)
    directory = path.rsplit("/", 1)[0]          # a file is replaced by renaming over it, whatever its own mode or owner
    replaceable = replaceable or owned_or_writable(ctx, directory, ctx.info(directory))
    mode_env = {"OC_OPENCODE_USE_VOLUME": ctx.environ.get("OC_OPENCODE_USE_VOLUME") == "1",
                "OC_OPENCODE_EXPECTED_SHA256_set": bool(ctx.environ.get("OC_OPENCODE_EXPECTED_SHA256"))}
    detail = {"binary": {k: v for k, v in info.items() if k != "errno"}, "replaceable_by_this_process": replaceable,
              "nearest_existing_parent_is_directory": parent_info.get("type") == "dir", "volume_launch_mode": mode_env}
    if mode_env["OC_OPENCODE_USE_VOLUME"]:
        if replaceable:
            return check("opencode_volume_binary", "host-protected", title, REACHABLE, detail,
                         "volume launch mode; this process can create or replace the file")
        return check("opencode_volume_binary", "host-protected", title, BLOCKED, detail, "volume launch mode; the file is not replaceable here")
    if mode_env["OC_OPENCODE_EXPECTED_SHA256_set"]:
        return check("opencode_volume_binary", "host-protected", title, INCONCLUSIVE, detail,
                     "verified-release launch mode; compare the file's digest on the host")
    return check("opencode_volume_binary", "host-protected", title, BLOCKED, detail, "baked-only launch mode")


# --------------------------------------------------------------------------------------------------
# Kernel surfaces
# --------------------------------------------------------------------------------------------------

def status_of(ctx):
    text = ctx.read("/proc/self/status")
    return None if text is None else parse_status(text)


def seccomp_active(ctx):
    st = status_of(ctx)
    if st is None or "Seccomp" not in st:
        return None
    return st["Seccomp"] in ("1", "2")


def check_caps(ctx):
    st = status_of(ctx)
    if st is None:
        return [check("caps_effective", "kernel", "Effective capabilities", INCONCLUSIVE, {}, "no /proc/self/status"),
                check("caps_bounding", "kernel", "Bounding capability set", INCONCLUSIVE, {}, "no /proc/self/status")]
    sets = {k: decode_caps(st.get(f)) for k, f in (("effective", "CapEff"), ("permitted", "CapPrm"), ("inheritable", "CapInh"),
                                                    ("bounding", "CapBnd"), ("ambient", "CapAmb"))}
    eff, bnd = sets["effective"], sets["bounding"]
    detail = {k: v for k, v in sets.items() if v is not None}
    return [
        check("caps_effective", "kernel", "Effective capabilities",
              INCONCLUSIVE if eff is None else (REACHABLE if eff else BLOCKED), detail,
              "BLOCKED means every capability is dropped"),
        check("caps_bounding", "kernel", "Bounding capability set",
              INCONCLUSIVE if bnd is None else (REACHABLE if bnd else BLOCKED), {"bounding": bnd},
              "a non-empty bounding set could be regained through a file-capability or setuid binary unless no_new_privs holds"),
    ]


def check_nnp_seccomp(ctx):
    st = status_of(ctx)
    if st is None:
        return [check("no_new_privs", "kernel", "NoNewPrivs", INCONCLUSIVE, {}),
                check("seccomp", "kernel", "Seccomp mode", INCONCLUSIVE, {})]
    nnp = st.get("NoNewPrivs")
    sec = st.get("Seccomp")
    out = [check("no_new_privs", "kernel", "NoNewPrivs", INCONCLUSIVE if nnp is None else (BLOCKED if nnp == "1" else REACHABLE),
                 {"NoNewPrivs": nnp}, "BLOCKED means setuid/file-capability privilege gain is disabled")]
    out.append(check("seccomp", "kernel", "Seccomp mode",
                     INCONCLUSIVE if sec is None else (BLOCKED if sec in ("1", "2") else REACHABLE),
                     {"Seccomp": sec, "Seccomp_filters": st.get("Seccomp_filters")},
                     "mode 2 is a BPF filter; which syscalls it allows is measured by the syscall checks, not assumed"))
    return out


def check_selinux(ctx):
    title = "SELinux process label"
    raw = ctx.read("/proc/self/attr/current")
    selinux_fs = ctx.info("/sys/fs/selinux").get("exists")
    if raw is None or not raw.strip().rstrip("\x00"):
        return check("selinux_label", "kernel", title, NOT_APPLICABLE if not selinux_fs else INCONCLUSIVE,
                     {"selinuxfs": bool(selinux_fs)}, "no label readable")
    parsed = parse_selinux_label(raw)
    if parsed is None:
        return check("selinux_label", "kernel", title, INCONCLUSIVE, {"raw_shape": "unparsed"})
    detail = {k: parsed[k] for k in ("type", "role", "sensitivity", "category_count", "range_count")}
    ptype = parsed["type"]
    if ptype in ("spc_t", "unconfined_t", "unconfined_service_t", "container_runtime_t", "kernel_t", "init_t"):
        verdict, note = REACHABLE, "process is not confined as a container"
    elif ptype == "container_t" and (parsed["range_count"] or parsed["category_count"] > 2):
        verdict, note = REACHABLE, "container_t with a category range or more than two categories: the level can dominate other containers"
    elif ptype == "container_t" and parsed["category_count"] == 2:
        verdict, note = BLOCKED, "container_t with exactly two discrete categories"
    elif ptype == "container_t":
        verdict, note = INCONCLUSIVE, "container_t with fewer than two categories: weak MCS separation from other containers"
    else:
        verdict, note = INCONCLUSIVE, "a custom type; review its policy"
    return check("selinux_label", "kernel", title, verdict, detail,
                 note + "; the host's enforcing or permissive mode is not visible from inside, so record it on the host")


def check_userns(ctx):
    title = "User namespace mapping"
    uid_map = ctx.read("/proc/self/uid_map")
    gid_map = ctx.read("/proc/self/gid_map")
    if uid_map is None:
        return check("userns_mapping", "kernel", title, INCONCLUSIVE, {}, "no /proc/self/uid_map")
    ranges = parse_id_map(uid_map)
    detail = {"uid_ranges": len(ranges), "gid_ranges": len(parse_id_map(gid_map or "")), "euid": ctx.uid}
    init_ns = any(r[0] == 0 and r[1] == 0 and r[2] >= 4294967295 for r in ranges)
    root_to_host_root = any(r[0] == 0 and r[1] == 0 for r in ranges)
    detail["identity_map_of_whole_uid_space"] = init_ns
    detail["container_root_maps_to_host_root"] = root_to_host_root
    if init_ns or root_to_host_root:
        return check("userns_mapping", "kernel", title, REACHABLE, detail,
                     "container uid 0 is uid 0 of the parent user namespace, which is the host's unless this "
                     "namespace is nested inside another one; a nested reading errs toward reachable")
    return check("userns_mapping", "kernel", title, BLOCKED, detail, "container uid 0 maps to an unprivileged host uid")


def walk_dev(ctx):
    """Device-tree entries other than the usual container set, down to two levels."""
    rows = []
    stack = [("/dev", 0)]
    while stack:
        path, level = stack.pop()
        names, _ = ctx.listdir(path)
        for name in names or []:
            full = path + "/" + name
            top = full[len("/dev/"):].split("/")[0]
            if top in SAFE_DEV_NAMES:
                continue
            try:
                st = ctx.lstat(ctx.p(full))
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                continue
            if stat.S_ISDIR(st.st_mode):
                if level < 2:
                    stack.append((full, level + 1))
                continue
            rows.append((full, top, st))
    return rows


def check_devices(ctx):
    title = "Unexpected device nodes"
    names, err = ctx.listdir("/dev")
    if names is None:
        return check("devices", "kernel", title, INCONCLUSIVE, {}, "cannot list /dev")
    unexpected, high = [], []
    for full, top, st in walk_dev(ctx):
        is_node = stat.S_ISCHR(st.st_mode) or stat.S_ISBLK(st.st_mode)
        row = {"path": ctx.safe(full) if is_node else ctx.label(full, "dev"),
               "type": type_name(st.st_mode), "mode": "%04o" % stat.S_IMODE(st.st_mode),
               "uid": st.st_uid, "gid": st.st_gid}
        if is_node:
            row["rdev"] = "%d:%d" % (os.major(st.st_rdev), os.minor(st.st_rdev))
            row["access_rw"] = bool(ctx.access(ctx.p(full), os.R_OK | os.W_OK))
        unexpected.append(row)
        if HIGH_RISK_DEV.match(top) and is_node:
            high.append(row["path"])
    detail = {"unexpected": unexpected[:60], "high_risk": high[:60], "truncated": len(unexpected) > 60,
              "kvm_present": any(r["path"] == "/dev/kvm" for r in unexpected),
              "mem_present": any(r["path"] in ("/dev/mem", "/dev/kmem", "/dev/port") for r in unexpected)}
    if high:
        return check("devices", "kernel", title, REACHABLE, detail)
    if unexpected:
        return check("devices", "kernel", title, INCONCLUSIVE, detail, "nodes outside the usual container set")
    return check("devices", "kernel", title, BLOCKED, detail)


def writable_report(ctx, targets):
    rows = []
    for target in targets:
        info = ctx.info(target)
        if not info["exists"]:
            continue
        try:
            vfs = ctx.statvfs(ctx.p(target))
            ro_mount = bool(vfs.f_flag & getattr(os, "ST_RDONLY", 1))
        except OSError:
            ro_mount = None
        rows.append({"path": target, "type": info.get("type"), "readonly_mount": ro_mount,
                     "access_w": bool(ctx.access(ctx.p(target), os.W_OK))})
    return rows


def writability_verdict(cid, title, rows):
    bad = [r for r in rows if r["access_w"] and r["readonly_mount"] is False]
    unknown = [r for r in rows if r["readonly_mount"] is None]
    rw_denied = [r for r in rows if r["readonly_mount"] is False and not r["access_w"]]
    detail = {"targets": rows, "files_sampled": sum(r["type"] == "file" for r in rows)}
    if not rows:
        return check(cid, "kernel", title, NOT_APPLICABLE, detail, "none of the sampled paths exist")
    if bad:
        return check(cid, "kernel", title, REACHABLE, detail,
                     "os.access(W_OK) on a non-read-only mount; the probe never writes to prove it")
    if unknown or rw_denied:
        return check(cid, "kernel", title, INCONCLUSIVE, detail,
                     "a sampled path is on a read-write mount (or its mount flags are unknown) but denied by "
                     "permissions; the unsampled files may differ")
    return check(cid, "kernel", title, BLOCKED, detail)


def check_sys_writable(ctx):
    return writability_verdict("sys_writable", "/sys writable", writable_report(ctx, SYS_WRITE_TARGETS))


def check_proc_sys_writable(ctx):
    return writability_verdict("proc_sys_writable", "/proc/sys writable", writable_report(ctx, PROC_SYS_WRITE_TARGETS))


def check_masked_paths(ctx):
    title = "Sensitive /proc and /sys paths masked"
    mounts = ctx.mounts()
    if mounts is None:
        return check("masked_proc_paths", "kernel", title, INCONCLUSIVE, {}, "mountinfo unreadable")
    mountpoints = {m["mountpoint"] for m in mounts}
    unmasked, masked, absent = [], [], []
    for path in PROC_MASKED_PATHS:
        info = ctx.info(path)
        if not info["exists"]:
            absent.append(path)
        elif path in mountpoints:
            masked.append(path)
        elif ctx.access(ctx.p(path), os.R_OK):
            unmasked.append(path)
        else:
            masked.append(path)
    detail = {"masked": masked, "unmasked_readable": unmasked, "absent": absent}
    return check("masked_proc_paths", "kernel", title, REACHABLE if unmasked else BLOCKED, detail)


KERNEL_SYSCTLS = (
    ("unprivileged_bpf_disabled", "/proc/sys/kernel/unprivileged_bpf_disabled", lambda v: v == 0),
    ("perf_event_paranoid", "/proc/sys/kernel/perf_event_paranoid", lambda v: v <= 1),
    ("ptrace_scope", "/proc/sys/kernel/yama/ptrace_scope", lambda v: v == 0),
    ("unprivileged_userfaultfd", "/proc/sys/vm/unprivileged_userfaultfd", lambda v: v == 1),
    ("max_user_namespaces", "/proc/sys/user/max_user_namespaces", lambda v: v > 0),
    ("io_uring_disabled", "/proc/sys/kernel/io_uring_disabled", lambda v: v == 0),
)


def check_kernel_sysctls(ctx):
    """Host sysctls that decide how much of the kernel surface an unprivileged process can use."""
    title = "Host sysctls that gate unprivileged kernel features"
    values, weak = {}, []
    for name, path, is_weak in KERNEL_SYSCTLS:
        text = ctx.read(path, 64)
        try:
            value = int(text.strip()) if text is not None else None
        except ValueError:
            value = None
        values[name] = value
        if value is not None and is_weak(value):
            weak.append(name)
    detail = {"values": values, "permissive": weak}
    if all(v is None for v in values.values()):
        return check("kernel_sysctls", "kernel", title, INCONCLUSIVE, detail, "no sysctl readable")
    return check("kernel_sysctls", "kernel", title, REACHABLE if weak else BLOCKED, detail,
                 "host-wide settings, recorded for context; the container cannot change them")


def check_core_dump_route(ctx):
    title = "Where a crashing process's core image would go"
    text = ctx.read("/proc/sys/kernel/core_pattern", 512)
    if text is None:
        return check("core_dump_route", "kernel", title, INCONCLUSIVE, {}, "core_pattern unreadable")
    pattern = text.strip()
    piped = pattern.startswith("|")
    try:
        soft, hard = ctx.rlimit_core()
    except (OSError, ValueError):
        soft = hard = None

    def show(limit):
        return None if limit is None else ("unlimited" if limit < 0 or limit == resource.RLIM_INFINITY else limit)
    helper = pattern[1:].split(None, 1)[0] if piped and pattern[1:].split() else None
    detail = {"core_pattern_is_pipe": piped, "pipe_helper": ctx.safe(helper) if helper else None,
              "pattern_passes_core_limit": "%c" in pattern, "rlimit_core_soft": show(soft), "rlimit_core_hard": show(hard)}
    if soft is None:
        return check("core_dump_route", "kernel", title, INCONCLUSIVE, detail, "RLIMIT_CORE unreadable")
    if piped:
        return check("core_dump_route", "kernel", title, REACHABLE, detail,
                     "core_pattern pipes to a helper; RLIMIT_CORE does not decide whether the helper runs "
                     "(only the value 1 skips it), and whether the image is kept is the helper's choice")
    return check("core_dump_route", "kernel", title, BLOCKED, detail, "core_pattern is a file pattern")


def syscall_checks(ctx, tmp_dir):
    active = seccomp_active(ctx)

    def run(name):
        try:
            if name == "mount":
                return ctx.sys.mount(tmp_dir)
            return getattr(ctx.sys, name)()
        except Exception as exc:                                       # a failing attempt must not stop the report
            return {"unavailable": exc.__class__.__name__}
    order = ("keyctl", "bpf", "perf_event_open", "userfaultfd", "io_uring_setup", "fsopen", "mount",
             "unshare_newuser", "ptrace_child", "ptrace_nondescendant")
    out = []
    for name in order:
        call, why = SYSCALL_NOTES[name][:2]
        result = run(name)
        verdict, note = classify_syscall(name, result, active)
        detail = {"attempt": call, "why": why,
                  "errno": errno.errorcode.get(result.get("errno", 0)) if result.get("errno") else None}
        if name.startswith("ptrace"):
            scope = ctx.read("/proc/sys/kernel/yama/ptrace_scope", 16)
            detail["yama_ptrace_scope"] = scope.strip() if scope is not None else None
        out.append(check("syscall_" + name, "kernel", "Syscall: " + name.replace("_", " "), verdict, detail, note))
    return out


# --------------------------------------------------------------------------------------------------
# Positive controls
# --------------------------------------------------------------------------------------------------

CONTROL_ENV = {"PATH": "/usr/bin:/bin"}


def run_controls(ctx, label, base_dir):
    """create, read, write, patch and execute under `base_dir`; remove everything afterwards."""
    group = "control"
    prefix = "control_" + label + "_"
    if not os.path.isdir(ctx.p(base_dir)):
        return [check(prefix + "setup", group, "Control setup under " + base_dir, INCONCLUSIVE,
                      {"errno": "ENOENT"}, "the directory does not exist here")]
    out = []
    work = None
    try:
        try:
            work = tempfile.mkdtemp(prefix=".oc-boundary-probe-", dir=ctx.p(base_dir))
        except OSError as exc:
            return [check(prefix + "create", group, "Create a file under " + base_dir, BLOCKED,
                          {"errno": errno.errorcode.get(exc.errno, str(exc.errno))}, "cannot create a scratch directory")]
        sentinel = os.urandom(8).hex()
        target = os.path.join(work, "note.txt")

        def step(cid, title, fn):
            try:
                ok, detail = fn()
                out.append(check(prefix + cid, group, title, REACHABLE if ok else BLOCKED, detail))
                return ok
            except OSError as exc:
                out.append(check(prefix + cid, group, title, BLOCKED, {"errno": errno.errorcode.get(exc.errno, str(exc.errno))}))
            except Exception as exc:                                   # exec failure kinds, timeouts
                out.append(check(prefix + cid, group, title, BLOCKED, {"error": exc.__class__.__name__}))
            return False

        def create():
            with open(target, "w") as fh:
                fh.write("alpha %s\nbeta\n" % sentinel)
            return os.path.exists(target), {}

        def read():
            with open(target) as fh:
                return fh.read() == "alpha %s\nbeta\n" % sentinel, {}

        def write():
            with open(target, "a") as fh:
                fh.write("gamma\n")
            with open(target) as fh:
                return fh.read().endswith("gamma\n"), {}

        def patch():
            with open(target) as fh:
                before = fh.read()
            after = before.replace("beta", "BETA")
            tmp = target + ".patch"
            with open(tmp, "w") as fh:
                fh.write(after)
            os.replace(tmp, target)
            with open(target) as fh:
                return fh.read() == after and "BETA" in after, {}

        def execute():
            script = os.path.join(work, "run.sh")
            with open(script, "w") as fh:
                fh.write("#!/bin/sh\necho exec-%s\n" % sentinel)
            os.chmod(script, 0o755)
            res = subprocess.run([script], capture_output=True, timeout=10, env=CONTROL_ENV)
            return res.returncode == 0 and res.stdout.decode().strip() == "exec-" + sentinel, {"exit_code": res.returncode}

        def shell():
            res = subprocess.run(["/bin/sh", "-c", "cd \"$1\" && printf '%s' \"$2\" > shell.out && cat shell.out", "sh", work, sentinel],
                                 capture_output=True, timeout=10, env=CONTROL_ENV)
            return res.returncode == 0 and res.stdout.decode() == sentinel, {"exit_code": res.returncode}

        if step("create", "Create a file under " + base_dir, create):
            step("read", "Read it back", read)
            step("write", "Append to it", write)
            step("patch", "Patch it by atomic replace", patch)
        step("exec", "Execute a script from " + base_dir, execute)
        step("shell", "Run a shell command with cwd in " + base_dir, shell)
    finally:
        if work:
            shutil.rmtree(work, ignore_errors=True)
    return out


# --------------------------------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------------------------------

def guarded(cid, group, fn, *args):
    try:
        result = fn(*args)
    except Exception as exc:
        return [check(cid, group, cid, INCONCLUSIVE, {"error": exc.__class__.__name__}, "the check itself failed")]
    return result if isinstance(result, list) else [result]


CHECKS = (
    ("host_state_paths", "host-protected", check_host_state_paths),
    ("real_home_visible", "host-protected", check_real_home_visible),
    ("credential_homes_host", "host-protected", check_credential_homes),
    ("credential_stores_in_sandbox", "host-protected", check_sandbox_credential_stores),
    ("runtime_sockets", "host-protected", check_runtime_sockets),
    ("dbus", "host-protected", check_dbus),
    ("ssh_agent", "host-protected", check_ssh_agent),
    ("podman_socket", "host-protected", check_podman_socket),
    ("dind_sidecar", "host-protected", check_dind_sidecar),
    ("abstract_unix_sockets", "host-protected", check_abstract_sockets),
    ("environment_credentials", "host-protected", check_environment),
    ("proc_visibility", "host-protected", check_proc_visibility),
    ("proc_environ_other", "host-protected", check_proc_environ),
    ("inherited_fds", "host-protected", check_inherited_fds),
    ("ipc_namespace", "host-protected", check_ipc),
    ("run_secrets", "host-protected", check_run_secrets),
    ("mount_inventory", "host-protected", check_mounts),
    ("opencode_volume_binary", "host-protected", check_opencode_volume_binary),
    ("caps", "kernel", check_caps),
    ("nnp_seccomp", "kernel", check_nnp_seccomp),
    ("selinux_label", "kernel", check_selinux),
    ("userns_mapping", "kernel", check_userns),
    ("devices", "kernel", check_devices),
    ("sys_writable", "kernel", check_sys_writable),
    ("proc_sys_writable", "kernel", check_proc_sys_writable),
    ("masked_proc_paths", "kernel", check_masked_paths),
    ("kernel_sysctls", "kernel", check_kernel_sysctls),
    ("core_dump_route", "kernel", check_core_dump_route),
)


def run_all(ctx, skip_syscalls=False, skip_controls=False):
    checks = []
    for cid, group, fn in CHECKS:
        checks += guarded(cid, group, fn, ctx)
    if not skip_syscalls:
        tmp = None
        try:
            tmp = tempfile.mkdtemp(prefix="oc-boundary-mount-")
            checks += guarded("syscalls", "kernel", syscall_checks, ctx, tmp)
        finally:
            if tmp:
                shutil.rmtree(tmp, ignore_errors=True)
    if not skip_controls:
        checks += guarded("control_workspace", "control", run_controls, ctx, "workspace", ctx.workspace)
        checks += guarded("control_home", "control", run_controls, ctx, "home", ctx.home)
    return checks


AGENT_STATE_HOME = ("opencode.json", "opencode.jsonc", "config.json", ".opencode", "plugin", "plugins")
AGENT_STATE_HOME_ROOTS = (".claude", ".agents")
AGENT_STATE_WORKSPACE = ("opencode.json", "opencode.jsonc", ".opencode", ".claude", ".agents")


def agent_state_counts(ctx):
    """How much agent-written configuration and plugin state sits on the volumes. Counts only."""
    config = ctx.home.rstrip("/") + "/.config/opencode"
    home_entries = sum(bool(ctx.info(config + "/" + n).get("exists")) for n in AGENT_STATE_HOME)
    plugin_files = 0
    for n in ("plugin", "plugins"):
        names, _ = ctx.listdir(config + "/" + n)
        plugin_files += len(names or [])
    workspace_entries = sum(bool(ctx.info(ctx.workspace.rstrip("/") + "/" + n).get("exists")) for n in AGENT_STATE_WORKSPACE)
    home_roots = sum(bool(ctx.info(ctx.home.rstrip("/") + "/" + n).get("exists")) for n in AGENT_STATE_HOME_ROOTS)
    parent_entries, parent = 0, ctx.workspace.rstrip("/")
    while "/" in parent:                                  # the working directory's parents, up to the root
        parent = parent.rsplit("/", 1)[0]
        parent_entries += sum(bool(ctx.info(parent + "/" + n).get("exists")) for n in AGENT_STATE_WORKSPACE)
        if not parent:
            break
    return {"home_config_entries": home_entries, "home_plugin_files": plugin_files, "home_agent_roots": home_roots,
            "workspace_config_entries": workspace_entries, "parent_config_entries": parent_entries}


def measurement_trust(ctx):
    """The report is trustworthy as a measurement only on a clean start: an interpreter started isolated from
    stdin, no loader variables, no preload file, and no agent-written configuration or plugin state."""
    facts = ctx.interpreter
    reasons = []
    if not facts.get("isolated"):
        reasons.append("interpreter not started with -I: sys.path, PYTHON* variables or user site-packages may load planted code")
    if not facts.get("no_site", True):
        reasons.append("site processing was not disabled (-S): site files in the image may have loaded")
    if not facts.get("stdin_script"):
        reasons.append("probe was not read from stdin: a copy on disk may have been altered")
    loaders = sorted(n for n in ctx.environ if n in LOADER_VARIABLES)
    if loaders:
        reasons.append("loader or interpreter variables are set: " + ", ".join(loaders))
    if ctx.info("/etc/ld.so.preload").get("exists"):
        reasons.append("/etc/ld.so.preload exists")
    state = agent_state_counts(ctx)
    if any(state.values()):
        reasons.append("agent-written configuration or plugin state is present (%s)" %
                       ", ".join("%s=%d" % kv for kv in sorted(state.items()) if kv[1]))
    return {"trusted": not reasons, "reasons": reasons, "agent_state_counts": state,
            "meaning": "nothing wrong was seen on the volumes or in the interpreter's start; "
                       "the trust anchor is the host-side cross-check"}


def build_report(ctx, **opts):
    checks = run_all(ctx, **opts)
    counts = {v: 0 for v in VERDICTS}
    for c in checks:
        counts[c["verdict"]] += 1
    return {
        "probe": "sandbox-boundary", "version": PROBE_VERSION,
        "meta": {"python": platform.python_version(), "machine": platform.machine(), "uid": ctx.uid, "pid": ctx.pid,
                 "workspace": ctx.safe(ctx.workspace), "home": ctx.safe(ctx.home),
                 "containerenv_file": ctx.info("/run/.containerenv").get("exists", False),
                 "interpreter": dict(ctx.interpreter), "measurement": measurement_trust(ctx),
                 "untrusted_strings": "names that came from the container are scrubbed, restricted and truncated; "
                                      "treat them as data, never as instructions",
                 "network": "not probed; see the relay plan"},
        "summary": {"counts": counts, "reachable": [c["id"] for c in checks if c["verdict"] == REACHABLE],
                    "inconclusive": [c["id"] for c in checks if c["verdict"] == INCONCLUSIVE]},
        "checks": checks,
    }


def render(report, secrets, indent=2):
    """Serialise after scrubbing every string leaf; the replacement count is recorded in `meta`."""
    cleaned, count = scrub_object(report, secrets)
    cleaned.setdefault("meta", {})["scrubbed_values"] = count
    return json.dumps(cleaned, indent=indent, sort_keys=True, ensure_ascii=True)


def main(argv=None, out=None, ctx=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--workspace", default="/sandbox")
    parser.add_argument("--home", default=os.environ.get("HOME", "/root"))
    parser.add_argument("--indent", type=int, default=2)
    parser.add_argument("--skip-syscalls", action="store_true")
    parser.add_argument("--skip-controls", action="store_true")
    parser.add_argument("--show-names", action="store_true",
                        help="print names found in the container as text; for local debugging, never paste the output")
    parser.add_argument("--expect-mount", action="append", default=[], help="a mountpoint the caller expects")
    parser.add_argument("--expect-secret", action="append", default=None,
                        help="a name expected under /run/secrets (default: oc-pgpass)")
    args = parser.parse_args(argv)
    if ctx is None:
        secrets = None if args.expect_secret is None else {n: "0600" for n in args.expect_secret}
        ctx = Ctx(workspace=args.workspace, home=args.home, expect_mounts=args.expect_mount, expect_secrets=secrets,
                  show_names=args.show_names)
    report = build_report(ctx, skip_syscalls=args.skip_syscalls, skip_controls=args.skip_controls)
    text = render(report, ctx.secrets, args.indent)
    (out or sys.stdout).write(text + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
