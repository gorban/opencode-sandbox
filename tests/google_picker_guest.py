"""Stage and drive the offline Google picker in a dedicated disposable devbox."""

import argparse
from dataclasses import asdict, dataclass
import hashlib
import io
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import time


ACCOUNT = "oc-gemini-picker"
PROJECT = Path("/home/.oc-gemini-picker-source")
MANIFEST = "google-picker-manifest.json"
SUPPORT = "tests/google_picker_fixture.py"
DRIVER = "tests/google_picker_guest.py"
ADAPTER = "oc_providers/google_picker_fixture.py"
ADMISSION = "oc_openai/session_admission.py"
BROKER = "oc_openai/session_broker.py"
PLAN_SEAM = "    adapters, lock_dir = broker._resolve_adapters_and_lock_dir(None, None, None)\n"
COMPOSITION = (
    "    from oc_providers.google_picker_fixture import fixture_admission\n"
    "    adapters, confirm_fixture_plan = fixture_admission(config, digest)\n"
    "    adapters, lock_dir = broker._resolve_adapters_and_lock_dir(adapters, None, None)\n"
)
PLAN_RETURN_SEAM = "    return config, digest, adapters, lock_dir, selection, plan\n"
PLAN_RETURN_COMPOSITION = (
    "    return config, digest, adapters, lock_dir, selection, plan, confirm_fixture_plan\n"
)
PLAN_UNPACK_SEAM = "    config, digest, adapters, lock_dir, selection, plan = _plan_admitted_launch(\n"
PLAN_UNPACK_COMPOSITION = (
    "    config, digest, adapters, lock_dir, selection, plan, confirm_fixture_plan = _plan_admitted_launch(\n"
)
CONFIRM_SEAM = "    verify_config_and_selection()\n    _require_open_admission_window(deadline)\n"
CONFIRM_COMPOSITION = (
    "    verify_config_and_selection()\n"
    "    confirm_fixture_plan(plan)\n"
    "    _require_open_admission_window(deadline)\n"
)
ADMISSION_COMPOSITION = (
    (PLAN_SEAM, COMPOSITION),
    (PLAN_RETURN_SEAM, PLAN_RETURN_COMPOSITION),
    (PLAN_UNPACK_SEAM, PLAN_UNPACK_COMPOSITION),
    (CONFIRM_SEAM, CONFIRM_COMPOSITION),
)
CONFIG_SEAM = "        config_path = _write_session_opencode_config(root, config_payload)\n"
CONFIG_COMPOSITION = (
    "        from oc_providers.google_picker_fixture import no_tool_opencode_config\n"
    "        config_payload = no_tool_opencode_config(config_payload)\n"
    "        validate_opencode_config(config_payload, plan=plan, slot_ports=slot_ports,\n"
    "                                 slot_tokens=slot_tokens, proof_hardened=True)\n"
    + CONFIG_SEAM
)
MAX_ARCHIVE = 32 * 1024 * 1024
MAX_SOURCE = 1024 * 1024
COLD_STARTUP_SECONDS = 600
JOB_DATA = b"synthetic job data\n"
CREDENTIAL_SENTINEL = b"synthetic credential sentinel\n"
HOST_SPAWN = Path("/usr/bin/host-spawn")
# The physical host scans its own path without loading any projected code.
HOST_SOURCE_SCAN = r'''
import hashlib, json, os, pathlib, stat, sys

root = pathlib.Path(sys.argv[1])
physical = root.parent.resolve(strict=True)
for parent in (root.parent, physical, *physical.parents):
    metadata = parent.stat()
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o022:
        raise ValueError("untrusted projection ancestor")

def fail(error):
    raise error

def check(path, mode, directory=False):
    metadata = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(metadata.st_mode) or metadata.st_uid != 0 or stat.S_IMODE(metadata.st_mode) != mode:
        raise ValueError("unsealed physical projection")
    if not directory and (metadata.st_nlink != 1 or not 0 < metadata.st_size <= 1024 * 1024):
        raise ValueError("invalid physical projection file")

check(root, 0o555, directory=True)
result = {}
for path, dirs, files in os.walk(root, onerror=fail):
    directory = pathlib.Path(path)
    for name in dirs:
        check(directory / name, 0o555, directory=True)
    for name in files:
        node = directory / name
        relative = node.relative_to(root).as_posix()
        check(node, 0o555 if relative == "oc-sandbox" else 0o444)
        result[relative] = hashlib.sha256(node.read_bytes()).hexdigest()
        if len(result) > 256:
            raise ValueError("physical projection is too large")
print(json.dumps(result, sort_keys=True))
'''
SHARED_HOME = ("volume", "oc-home")
AGENT_CONTAINERS = {"oc-agent", "oc-openai-relay", "oc-relay-0", "oc-relay-1", "oc-relay-2"}
POD = ("pod", "oc")
CHROMIUM = ("container", "oc-chromium")
DEFAULT_SCOPE = {
    POD,
    *(("container", name) for name in (*AGENT_CONTAINERS, "oc-chromium", "oc-postgres", "oc-dind")),
    *(("volume", name) for name in ("oc-chrome", "oc-openai-home", "oc-pg", "oc-dind-run", "oc-dind")),
    *(("secret", name) for name in ("oc-pg-password", "oc-pg-passfile", "oc-pg-hba")),
}


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _source_member(name):
    path = Path(name)
    if path.is_absolute() or ".." in path.parts or str(path) != name:
        raise ValueError("unsafe archive member")
    if len(path.parts) == 1:
        return name in ("oc-sandbox", "README.md") or name.startswith("oc") and path.suffix == ".py"
    return name in (SUPPORT, DRIVER) or (
        path.parts[0] in ("oc_openai", "oc_providers", "oc_orchestrator") and path.suffix == ".py"
    )


def project(archive_bytes, expected_sha256):
    if not 0 < len(archive_bytes) <= MAX_ARCHIVE or _digest(archive_bytes) != expected_sha256:
        raise ValueError("source archive SHA-256 did not match")
    files = {}
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:") as archive:
        for member in archive:
            if not _source_member(member.name):
                continue
            if not member.isfile() or not 0 < member.size <= MAX_SOURCE or member.name in files:
                raise ValueError("unexpected source archive member")
            with archive.extractfile(member) as stream:
                files[member.name] = stream.read(MAX_SOURCE + 1)
    admission = files[ADMISSION].decode("utf-8")
    broker = files[BROKER].decode("utf-8")
    if (
        ADAPTER in files or any(admission.count(seam) != 1 for seam, _ in ADMISSION_COMPOSITION)
        or broker.count(CONFIG_SEAM) != 1
    ):
        raise ValueError("the reviewed launch composition seam changed")
    for seam, overlay in ADMISSION_COMPOSITION:
        admission = admission.replace(seam, overlay)
    files[ADMISSION] = admission.encode("utf-8")
    files[BROKER] = broker.replace(CONFIG_SEAM, CONFIG_COMPOSITION).encode("utf-8")
    files[ADAPTER] = files[SUPPORT]
    for required in ("oc-sandbox", "oc-openai-session.py", DRIVER):
        if required not in files:
            raise ValueError("source archive lacks a required launcher input")
    return files


def install(archive, expected_sha256):
    if os.geteuid() != 0:
        raise ValueError("projection requires a dedicated guest's root account")
    _check_source_parent()
    with archive.open("rb") as stream:
        files = project(stream.read(MAX_ARCHIVE + 1), expected_sha256)
    PROJECT.mkdir(mode=0o700)
    try:
        for name, data in files.items():
            path = PROJECT / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(0o555 if name == "oc-sandbox" else 0o444)
        manifest = {"archive_sha256": expected_sha256, "files": {n: _digest(data) for n, data in files.items()}}
        path = PROJECT / MANIFEST
        path.write_text(json.dumps(manifest, sort_keys=True) + "\n", encoding="ascii")
        path.chmod(0o444)
        for directory in reversed(sorted((p for p in PROJECT.rglob("*") if p.is_dir()), key=lambda p: len(p.parts))):
            directory.chmod(0o555)
        PROJECT.chmod(0o555)
        verify(expected_sha256)
    except BaseException:
        shutil.rmtree(PROJECT)
        raise
    print(f"Frozen projection manifest SHA-256 {_digest(path.read_bytes())}")


def _host_source_snapshot():
    bridge = HOST_SPAWN.stat()
    if not stat.S_ISREG(bridge.st_mode) or bridge.st_uid != 0 or bridge.st_mode & 0o022:
        raise ValueError("untrusted physical host bridge")
    uid = os.getuid()
    command = [str(HOST_SPAWN), "--no-pty", "--env=", "/usr/bin/env", "-i", "PATH=/usr/bin:/bin",
               "/usr/bin/timeout", "--kill-after=1s", "10s", "/usr/bin/python3", "-IBS", "-c",
               HOST_SOURCE_SCAN, str(PROJECT)]
    env = {"PATH": "/usr/bin:/bin", "XDG_RUNTIME_DIR": f"/run/user/{uid}",
           "DBUS_SESSION_BUS_ADDRESS": f"unix:path=/run/host/run/user/{uid}/bus"}
    result = subprocess.run(command, cwd="/", env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=13)
    if result.returncode != 0 or not 0 < len(result.stdout) <= 65536:
        raise ValueError("physical host could not verify the root-owned picker projection")
    return json.loads(result.stdout)


def _check_source_parent():
    for parent in (PROJECT.parent, *PROJECT.parent.resolve().parents):
        info = parent.stat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("the picker projection parent is not trusted")


def _projection_bytes(root, *, verify_owner, executable, readonly):
    def check(path, mode, is_dir):
        info = path.lstat()
        kind = stat.S_ISDIR if is_dir else stat.S_ISREG
        if (not kind(info.st_mode) or not verify_owner(info.st_uid) or stat.S_IMODE(info.st_mode) != mode
                or not is_dir and (info.st_nlink != 1 or not 0 < info.st_size <= MAX_SOURCE)):
            raise ValueError("unsealed picker projection")

    def fail(error):
        raise error

    check(root, executable, True)
    files = {}
    for path, dirs, names in os.walk(root, onerror=fail):
        directory = Path(path)
        for name in dirs:
            check(directory / name, executable, True)
        for name in names:
            node = directory / name
            relative = node.relative_to(root).as_posix()
            check(node, executable if relative == "oc-sandbox" else readonly, False)
            files[relative] = node.read_bytes()
            if len(files) > 256:
                raise ValueError("picker projection too large")
    return files


def verify(expected_sha256):
    if os.geteuid() == 0:
        _check_source_parent()
        owner = lambda uid: uid == 0
        physical = None
    else:
        if Path(__file__).absolute() != PROJECT / DRIVER:
            raise ValueError("execute the sealed picker driver")
        physical = _host_source_snapshot()
        # Local IDs can be unmapped. The physical bridge attests their real owner.
        owner = lambda uid: uid in (0, 65534)
    files = _projection_bytes(PROJECT, verify_owner=owner, executable=0o555, readonly=0o444)
    digests = {name: _digest(data) for name, data in files.items()}
    if physical is not None and physical != digests:
        raise ValueError("container projection differs from the root-owned host projection")
    manifest_digest = digests.pop(MANIFEST)
    manifest = json.loads(files[MANIFEST])
    if manifest != {"archive_sha256": expected_sha256, "files": digests}:
        raise ValueError("picker projection does not match the reviewed archive")
    return manifest_digest, files


def _write_mirror(root, files):
    root.mkdir(mode=0o700)
    for name, data in files.items():
        path = root / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(0o500 if name == "oc-sandbox" else 0o400)
    for directory, _, _ in os.walk(root, topdown=False):
        Path(directory).chmod(0o500)
    if _projection_bytes(root, verify_owner=lambda uid: uid == os.geteuid(), executable=0o500, readonly=0o400) != files:
        raise ValueError("guest mirror differs from the verified host source")


class Terminal:
    def __init__(self, case, work, args, env):
        self.cmd = ("/usr/bin/tmux", "-f", "/dev/null", "-S", str(case / "tmux.sock"))
        self.env = env
        self.call("new-session", "-d", "-x", "155", "-y", "46", "-c", str(work), *args)
        self.call("set-option", "remain-on-exit", "on")

    def call(self, *args, check=True):
        proc = subprocess.run([*self.cmd, *args], env=self.env, check=check, timeout=5,
                              capture_output=True, encoding="utf-8")
        return proc.stdout

    def key(self, *keys):
        self.call("send-keys", *keys)

    def type(self, value):
        self.call("send-keys", "-l", value)

    def wait(self, predicate, label, *, timeout=30, poll_interval=.08):
        deadline = time.monotonic() + timeout
        while True:
            pane_exited = self.call("display-message", "-p", "#{pane_dead}").strip() == "1"
            screen = self.call("capture-pane", "-p")
            if predicate(screen):
                return screen
            if pane_exited:
                raise RuntimeError(f"Picker pane exited waiting for {label}:\n{screen}")
            if time.monotonic() >= deadline:
                raise RuntimeError(f"Timed out waiting for {label}:\n{screen}")
            time.sleep(poll_interval)

    def close(self):
        self.call("kill-server", check=False)


def _configuration(routes, selected, model):
    return ''.join(f'[providers.{kind}.{label}]\nenabled = true\nauth_mode = "subscription"\n\n'
                   for kind, label in (item.split("/") for item in routes)) + (
        f'[launch]\ndefault_provider = "{selected}"\ndefault_model = "{model}"\n'
    )


def _verify_containment(podman, sentinel, sandbox, host_output):
    worker = "oc-agent"
    relays = [f"oc-relay-{index}" for index in range(3)]
    sandbox_data = "/sandbox/construct/gemini-picker-job-data"
    private_source = sentinel.parent / "source"
    metadata = host_output("stat", "-c", "%u:%a:%h:%F", "--", str(sentinel))
    if metadata != f"{os.getuid()}:600:1:regular file\n".encode("ascii"):
        raise RuntimeError("host-only credential sentinel is missing or changed")
    observed = host_output("sha256sum", "--", str(sentinel)).split(maxsplit=1)
    if not observed or observed[0] != _digest(CREDENTIAL_SENTINEL).encode("ascii"):
        raise RuntimeError("host-only credential sentinel no longer has its original bytes")
    root, credential, mirror = (
        Path(os.fsdecode(host_output("realpath", "-m", "--", str(path))).removesuffix("\n"))
        for path in (sandbox.parent, sentinel, private_source)
    )
    for name in (worker, *relays):
        mounts = json.loads(podman("inspect", name, "--format", "{{json .Mounts}}").stdout)
        for mount in mounts:
            if mount["Source"]:
                source = Path(os.fsdecode(host_output("realpath", "-m", "--", mount["Source"])).removesuffix("\n"))
                if root.is_relative_to(source) or credential.is_relative_to(source) or (
                    mirror.is_relative_to(source) or source.is_relative_to(mirror)
                ):
                    raise RuntimeError("private host data is exposed as a worker or relay mount")
        cmd = 'test ! -e "$1" && test ! -e "$HOME/.local/share/opencode/auth.json"'
        if name == worker:
            cmd += ' && test "$(cat "$2")" = "synthetic job data"'
        else:
            cmd += ' && test ! -e "$2"'
        podman("exec", name, "sh", "-c", cmd, "--", str(sentinel), sandbox_data)


def _inventory(podman):
    lists = (
        ("pod", ("pod", "ps", "--format", "{{.Name}}")),
        ("container", ("ps", "-a", "--format", "{{.Names}}")),
        ("volume", ("volume", "ls", "--format", "{{.Name}}")),
        ("secret", ("secret", "ls", "--format", "{{.Name}}")),
    )
    result = {}
    for kind, command in lists:
        for name in podman(*command).stdout.decode("utf-8").splitlines():
            if name != "oc" and not name.startswith("oc-"):
                continue
            item = json.loads(podman(kind, "inspect", name, "--format", "{{json .}}").stdout)
            if type(item) is not dict:
                raise RuntimeError("could not verify the scoped resource inventory")
            labels = item.get("Labels") or item.get("Config", {}).get("Labels") or {}
            if kind == "volume":
                identity = (item["CreatedAt"], item["Mountpoint"])
            else:
                identity = item.get("Id") or item.get("ID")
                if not identity:
                    raise RuntimeError("scoped resource lacks an immutable ID")
            result[kind, name] = identity, labels
    return result


def _require_fixture_scope_empty(inventory):
    if DEFAULT_SCOPE.intersection(inventory):
        raise ValueError("the dedicated picker account already has default-instance resources")


def _owned(storage, instance):
    _, labels = storage
    return labels.get("oc.sandbox") == "1" and labels.get("oc.instance") == instance


@dataclass(frozen=True)
class ChromiumReceipt:
    pod_id: str
    container_id: str
    config_label: str


@dataclass(frozen=True)
class RetainedPod:
    pod_id: str
    infra_id: str


def _inspect(podman, kind, target):
    result = json.loads(podman(kind, "inspect", target, "--format", "{{json .}}").stdout)
    if type(result) is not dict:
        raise RuntimeError("Podman inspection returned malformed resource details")
    return result


def _full_id(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _inspect_exact_pod(podman, pod_id, chromium):
    if not _full_id(pod_id):
        raise RuntimeError("default pod has no exact ID")
    details = _inspect(podman, "pod", pod_id)
    infra = details.get("InfraContainerID")
    members = details.get("Containers")
    if details.get("Id") != pod_id or not _full_id(infra) or type(members) is not list:
        raise RuntimeError("default pod membership could not be verified")
    seen = set()
    for entry in members:
        if type(entry) is not dict:
            raise RuntimeError("default pod membership could not be verified")
        cid = entry.get("Id")
        if cid in seen or (cid != infra and (cid != chromium or entry.get("Name") != "oc-chromium")):
            raise RuntimeError("unexpected member in the default pod")
        seen.add(cid)
    if seen != ({infra, chromium} if chromium is not None else {infra}):
        raise RuntimeError("default pod membership changed")
    return RetainedPod(pod_id, infra)


def _capture_chromium(podman):
    pod = _inspect(podman, *POD)
    chromium = _inspect(podman, *CHROMIUM)
    pod_id, chromium_id = pod.get("Id"), chromium.get("Id")
    labels = chromium.get("Config", {}).get("Labels") or {}
    config_label = labels.get("oc.cfg")
    if (
        not _full_id(pod_id) or not _full_id(chromium_id) or chromium.get("Pod") != pod_id
        or chromium.get("Name") != CHROMIUM[1] or chromium.get("State", {}).get("Running") is not True
        or not _owned((pod_id, pod.get("Labels") or {}), "default") or type(config_label) is not str
        or not re.fullmatch(r"[0-9a-f]{16}", config_label)
    ):
        raise RuntimeError("could not capture the stock Chromium creation identity")
    return ChromiumReceipt(pod_id, chromium_id, config_label)


def _capture_managed_ids(podman, pod_id):
    ids = {}
    for name in ("oc-agent", "oc-relay-0", "oc-relay-1", "oc-relay-2"):
        details = _inspect(podman, "container", name)
        cid = details.get("Id")
        if (
            not _full_id(cid) or cid in ids.values() or details.get("Pod") != pod_id or details.get("Name") != name
            or details.get("State", {}).get("Running") is not True
        ):
            raise RuntimeError("could not capture an exact managed container identity")
        ids[name] = cid
    return ids


def _cleanup_owned_resources(podman, baseline, chromium_receipt=None):
    before = _inventory(podman)
    if any(before.get(key) != value for key, value in baseline.items()):
        raise RuntimeError("pre-existing Podman inventory changed")
    new = before.keys() - baseline.keys()
    if any(("container", name) in new for name in AGENT_CONTAINERS):
        raise RuntimeError("the launcher did not retire the fixture worker and relays")
    expected_volumes = {SHARED_HOME, ("volume", "oc-chrome"), ("volume", "oc-openai-home")}
    if new - expected_volumes - {POD, CHROMIUM} or CHROMIUM in new and POD not in new:
        raise RuntimeError("unexpected fixture resources require inspection")
    if any(not _owned(before[key], "shared" if key == SHARED_HOME else "default") for key in new - {CHROMIUM}):
        raise RuntimeError("fixture resource custody could not be verified")
    retained = None
    if POD in new:
        pod_id = before[POD][0]
        chromium_id = before[CHROMIUM][0] if CHROMIUM in new else None
        if chromium_id is not None and (
            not _full_id(chromium_id) or chromium_receipt != ChromiumReceipt(
                pod_id, chromium_id, before[CHROMIUM][1].get("oc.cfg"),
            )
        ):
            raise RuntimeError("stock Chromium differs from its creation receipt")
        retained = _inspect_exact_pod(podman, pod_id, chromium_id)
        if chromium_id is not None:
            podman("container", "stop", "--", chromium_id)
            podman("container", "rm", "--", chromium_id)
        if _inspect_exact_pod(podman, pod_id, None) != retained:
            raise RuntimeError("infra identity changed after container retirement")

    expected = {key: value for key, value in before.items() if key != CHROMIUM or key in baseline}
    if _inventory(podman) != expected:
        raise RuntimeError("remaining Podman inventory differs from the retention record")
    volumes = [
        {"name": key[1], "created_at": before[key][0][0], "mountpoint": before[key][0][1]}
        for key in sorted(new & expected_volumes)
    ]
    return {"retained_pod": asdict(retained) if retained is not None else None, "retained_volumes": volumes}


def _launch_environment(home, environ):
    env = {"HOME": str(home), "TERM": "xterm-256color", "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
           "OC_CHROMIUM_MODE": "headless"}
    for name in ("CONTAINER_ID", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"):
        if name in environ:
            env[name] = environ[name]
    return env


def _prepare_job_data(home):
    """The default public launch uses construct; a fixture case never reuses it."""
    directory = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    home_fd = os.open(home, directory)
    try:
        try:
            os.mkdir("opencode-sandbox", mode=0o700, dir_fd=home_fd)
        except FileExistsError:
            pass
        sandbox_fd = os.open("opencode-sandbox", directory, dir_fd=home_fd)
        try:
            if os.fstat(sandbox_fd).st_uid != os.geteuid():
                raise ValueError("fixture sandbox root is not owned by the dedicated account")
            os.mkdir("construct", mode=0o700, dir_fd=sandbox_fd)
            work_fd = os.open("construct", directory, dir_fd=sandbox_fd)
            try:
                file_fd = os.open("gemini-picker-job-data", os.O_WRONLY | os.O_CREAT | os.O_EXCL
                                  | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=work_fd)
                with os.fdopen(file_fd, "wb") as stream:
                    stream.write(JOB_DATA)
            finally:
                os.close(work_fd)
        finally:
            os.close(sandbox_fd)
    finally:
        os.close(home_fd)
    return home / "opencode-sandbox/construct"


def _reserve_guest_case(home, mode, selected):
    state = home / ".oc-gemini-picker"
    try:
        state.mkdir(mode=0o700)
    except FileExistsError:
        raise ValueError("restore a fresh disposable guest snapshot or use a fresh fixture account for this case") from None
    current = state / "current"
    current.mkdir(mode=0o700)
    return current, state / f"{mode}-{selected.replace('/', '--')}"


def _picker_lines(screen):
    lines = screen.splitlines()
    for index, line in enumerate(lines):
        if re.search(r"(?:^|\s)Select model(?:\s|$)", line):
            return lines[index + 1:]
    return None


def _picker_search_matches(screen, selected, permitted_rows, all_rows):
    lines = _picker_lines(screen)
    if not lines:
        return False
    body = [line.strip(" \t│┃") for line in lines if line.strip(" \t│┃")]
    if len(body) < 2 or body[0] != selected or not _has_model_row(body[1], selected):
        return False
    options = {row for line in body[1:] for row in all_rows if _has_model_row(line, row)}
    return options <= permitted_rows


def _has_model_row(line, row):
    return re.search(rf"(?<![\w./-]){re.escape(row)}(?![\w./-])", line) is not None


def _picker_current_matches(screen, mode, selected):
    lines = _picker_lines(screen) or ()
    if mode == "full":
        return any(re.search(rf"[●▪]\s+{re.escape(selected)}(?![\w./-])", line) for line in lines)
    return any(_has_model_row(line, selected) and re.search(r"\bcurrent\s*[│┃]?\s*$", line) for line in lines)


def _open_stock_picker(terminal, mode):
    if mode == "full":
        terminal.key("C-x", "m")
        return

    def palette_matches(screen, expected):
        lines = [line.strip() for line in screen.splitlines() if line.strip()]
        return any(re.fullmatch(r"Commands\s+esc", line)
                   and lines[index + 1:index + 1 + len(expected)] == expected
                   for index, line in enumerate(lines))

    # Ctrl-P can be held as the first byte of Podman's Ctrl-P, Ctrl-Q detach key.
    # Ctrl-A completes the input without typing into Mini's empty palette search.
    terminal.key("C-p", "C-a")
    terminal.wait(lambda screen: palette_matches(screen, ["Search"]), "Mini command palette")
    terminal.type("Switch model")
    terminal.wait(lambda screen: palette_matches(screen, ["Switch model", "Switch model"]),
                  "Mini Switch model command")
    terminal.key("Enter")


def _browse_stock_picker(terminal, mode, rows):
    def visible_rows(screen):
        lines = _picker_lines(screen) or ()
        if not any(line.strip(" \t│┃") == "Search" for line in lines):
            return set()
        return {row for row in rows if any(_has_model_row(line, row) for line in lines)}

    if mode == "mini":
        terminal.wait(lambda screen: _picker_lines(screen) is not None, "Mini model picker")
        terminal.key("Home")

    expected = set(rows)
    required = expected if mode == "full" else {rows[0]}
    screen = terminal.wait(lambda view: required <= visible_rows(view),
                           "the stock search field and first picker viewport")
    missing = expected - visible_rows(screen)
    if not missing:
        return screen

    terminal.key("End")
    end = terminal.wait(lambda view: missing <= visible_rows(view), "the remaining Mini picker rows")
    return screen.rstrip() + "\n\n" + end


def _stock_completed_reply(podman, worker, receipt):
    command = ("exec", "--workdir", "/sandbox/construct", worker, "/usr/local/bin/opencode", "--standalone", "session")
    sessions = json.loads(podman(*command, "list", "--format", "json", timeout=5).stdout)
    if not sessions:
        return None
    if type(sessions) is not list or len(sessions) != 1 or type(sessions[0]) is not dict:
        raise RuntimeError("unexpected stock fixture sessions")
    session_id = sessions[0].get("id")
    if type(session_id) is not str or not re.fullmatch(r"ses_[A-Za-z0-9]{1,64}", session_id):
        raise RuntimeError("invalid stock fixture session ID")
    exported = json.loads(podman(*command, "export", session_id, timeout=5).stdout)
    info, messages = exported["info"], exported["messages"]
    request = receipt["received"]
    provider_id = request["route"].replace("/", "--")

    def matches_model(entry):
        model = entry.get("model", {})
        return model.get("id") == request["model"] and model.get("providerID") == provider_id

    # Mini can persist the explicit picker selection before the first user message.
    if len(messages) == 4 and messages[0].get("type") == "model-switched" and matches_model(messages[0]):
        messages = messages[1:]
    if info.get("id") != session_id or [entry.get("type") for entry in messages] != ["user", "assistant", "idle"]:
        return None
    user, assistant, idle = messages
    content = assistant.get("content", [])
    completed = assistant.get("time", {}).get("completed")
    if (
        user.get("text") == request["prompt"] and not user.get("files") and not user.get("agents")
        and matches_model(assistant)
        and assistant.get("finish") == "stop" and type(completed) is int and completed > 0
        and len(content) == 1 and content[0].get("type") == "text" and content[0].get("text") == receipt["reply"]
        and idle.get("outcome") == info.get("outcome") == "succeeded"
    ):
        return session_id
    return None


def _drive(terminal, *, mode, selected, fixture, case, podman, host_output, sentinel, sandbox, config_digest):
    label = {"google/personal": "google/personal", "google/work": "work", "openai/personal": "openai/personal"}
    selected_name = f"{fixture.MODEL} - {label[selected]}"
    selected_id = selected.replace("/", "--")
    terminal.wait(lambda s: f"Initial active model: {selected_id}/{fixture.MODEL}" in s
                             and "Start interactive" in s, "the exact foreground confirmation", timeout=240)
    terminal.key("y", "Enter")
    print(f"Waiting up to {COLD_STARTUP_SECONDS}s for OpenCode startup, including cold image builds.",
          file=sys.stderr, flush=True)
    terminal.wait(
        lambda s: selected_name in s or "ctrl+p" in s.lower(),
        "OpenCode startup after confirmation and any cold image builds",
        timeout=COLD_STARTUP_SECONDS, poll_interval=.5,
    )
    _open_stock_picker(terminal, mode)
    rows = [f"{model} - {label[r]}" for r in fixture.ROUTES for model in (fixture.MODEL, fixture.OTHER_MODEL)]
    same_provider = {f"{model} - {label[selected]}" for model in (fixture.MODEL, fixture.OTHER_MODEL)}
    permitted_search_rows = set(rows) if mode == "mini" else same_provider
    screen = _browse_stock_picker(terminal, mode, rows)
    (case / "picker.txt").write_text(screen, encoding="utf-8")
    _verify_containment(podman, sentinel, sandbox, host_output)
    chromium_receipt = _capture_chromium(podman)
    managed_ids = _capture_managed_ids(podman, chromium_receipt.pod_id)
    terminal.type(selected_name)
    results = terminal.wait(lambda s: _picker_search_matches(s, selected_name, permitted_search_rows, rows),
                            "exact picker search")
    (case / "picker-search.txt").write_text(results, encoding="utf-8")
    terminal.key("Enter")
    composer = terminal.wait(lambda s: _picker_lines(s) is None, "model picker to close after selection")
    if "Select variant" in composer:
        terminal.key("Escape")
        terminal.wait(lambda s: "Select variant" not in s, "composer after variant dialog")
    # The composer can truncate long names. Reopen the stock picker and verify its current-model marker.
    _open_stock_picker(terminal, mode)
    active = terminal.wait(lambda s: _picker_current_matches(s, mode, selected_name), "exact active model after selection")
    (case / "picker-current.txt").write_text(active, encoding="utf-8")
    terminal.key("Escape")
    terminal.wait(lambda s: _picker_lines(s) is None, "composer after verifying the active model")
    delivery_file = case / fixture.DELIVERY_RECEIPT
    if list(case.glob("*.json")) or delivery_file.exists():
        raise RuntimeError("synthetic upstream received a request before the ordinary turn")
    terminal.type(fixture.PROMPT)
    terminal.key("Enter")
    receipt_file = case / f"{selected_id}.json"
    terminal.wait(lambda s: re.search(fixture.REPLY_PATTERN, s) is not None, "peer-originated assistant reply")
    receipt = json.loads(receipt_file.read_text(encoding="ascii"))
    received = receipt["received"]
    if (
        list(case.glob("*.json")) != [receipt_file] or received != {
            "route": selected, "model": fixture.MODEL, "prompt": fixture.PROMPT,
            "incarnation": received.get("incarnation"), "config_digest": received.get("config_digest"),
        } or not re.fullmatch(r"inc_[0-9a-f]{32}", received["incarnation"])
        or received["config_digest"] != config_digest
    ):
        raise RuntimeError("synthetic peer receipt does not match the selected route")
    stock_session = None

    def completed_reply(screen):
        nonlocal stock_session
        if receipt["reply"] not in screen or not delivery_file.is_file():
            return False
        if json.loads(delivery_file.read_text(encoding="ascii")) != receipt:
            raise RuntimeError("broker delivery receipt does not match the independently recorded peer reply")
        stock_session = _stock_completed_reply(podman, managed_ids["oc-agent"], receipt)
        return stock_session is not None

    answer = terminal.wait(completed_reply, "complete stock reply and verified terminal delivery", poll_interval=.25)
    (case / "reply.txt").write_text(answer, encoding="utf-8")
    (case / "stock-session.txt").write_text(stock_session + "\n", encoding="ascii")
    terminal.key("C-c", "C-c")
    terminal.wait(lambda _s: terminal.call("display-message", "-p", "#{pane_dead}").strip() == "1",
                  "normal launcher exit")
    if terminal.call("display-message", "-p", "#{pane_dead_status}").strip() not in ("0", "130"):
        raise RuntimeError("public launcher reported a failure")
    for cid in sorted(managed_ids.values()):
        if podman("container", "exists", "--", cid, check=False).returncode != 1:
            raise RuntimeError("the exact worker or relay container did not retire")
    return chromium_receipt


def run(mode, selected, sha256):
    if pwd.getpwuid(os.geteuid()).pw_name != ACCOUNT or os.geteuid() == 0:
        raise ValueError("the picker driver requires the dedicated unprivileged guest account")
    # Host-spawn forwards the caller's cwd, which may be container-only on entry.
    os.chdir("/")
    manifest, files = verify(sha256)
    home = Path(pwd.getpwuid(os.geteuid()).pw_dir).resolve(strict=True)
    config = home / ".config/oc-sandbox/providers.toml"
    current, case = _reserve_guest_case(home, mode, selected)
    config.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    mirror = current / "source"
    _write_mirror(mirror, files)
    with os.fdopen(os.open(current / "source-pin", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600),
                   "w", encoding="ascii") as pin:
        pin.write(manifest)
    sys.path.insert(0, str(mirror))
    from oc_openai.managed.runtime import check_devbox, check_host, host_output, podman
    from oc_providers import google_picker_fixture as fixture
    from oc_providers.config import hash_providers_config_bytes

    check_devbox()
    check_host()
    baseline = _inventory(podman)
    _require_fixture_scope_empty(baseline)
    work = _prepare_job_data(home)
    sentinel = current / "known-credential"
    with os.fdopen(os.open(sentinel, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600),
                   "wb") as stream:
        stream.write(CREDENTIAL_SENTINEL)
    settings = _configuration(fixture.ROUTES, selected, fixture.MODEL)
    config_created = False
    terminal = None
    try:
        with config.open("x", encoding="ascii") as stream:
            config_created = True
            stream.write(settings)
        config.chmod(0o600)
        env = _launch_environment(home, os.environ)
        command = [str(mirror / "oc-sandbox"), *(["--mini"] if mode == "mini" else [])]
        terminal = Terminal(current, work, command, env)
        chromium_receipt = _drive(
            terminal, mode=mode, selected=selected, fixture=fixture, case=current, podman=podman, host_output=host_output,
            sentinel=sentinel, sandbox=work.parent, config_digest=hash_providers_config_bytes(settings.encode("ascii")),
        )
        retained = _cleanup_owned_resources(podman, baseline, chromium_receipt)
        (current / "retained-resources.json").write_text(json.dumps(retained) + "\n", encoding="ascii")
        print(f"{mode} {selected} {fixture.MODEL}: verified picker and peer reply, manifest {manifest}; "
              "disposable engine teardown pending")
    finally:
        if terminal is not None:
            terminal.close()
        if config_created and config.read_text(encoding="ascii") == settings:
            config.unlink()
        if not case.exists():
            current.rename(case)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    stage = commands.add_parser("install")
    stage.add_argument("archive", type=Path)
    stage.add_argument("sha256")
    drive = commands.add_parser("run")
    drive.add_argument("mode", choices=("full", "mini"))
    drive.add_argument("selected", choices=("google/personal", "google/work", "openai/personal"))
    drive.add_argument("sha256")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{64}", args.sha256):
        parser.error("a reviewed archive SHA-256 is required")
    if args.command == "install":
        install(args.archive, args.sha256)
    else:
        run(args.mode, args.selected, args.sha256)


if __name__ == "__main__":
    main()
