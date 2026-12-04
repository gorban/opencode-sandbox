"""Build fixed, local Podman argv and closed environments for acquisition.

Preboot qualification must pin the Podman binary, helper paths and local
configuration, verify that this Podman supports the exact flags and image ID
selectors, and measure the pull and inspect stdout shapes. The supervisor
must verify the owned filesystem identities, exact private authfile bytes,
empty guest HOME, disk-backed runtime and temp directories, and exclusive OCI
archive creation with mode 0600 under umask 0077. This module only validates
the syntax of guest path pins.

PODMAN_NO_PAUSE_PROCESS=1 requests that rootless Podman avoid a persistent
pause process. Podman can fall back when nsfs handles are unavailable. Test
this with the exact Fedora Podman build and kernel and require independent
acquisition cgroup emptiness for every command.
"""

from collections.abc import Mapping
from dataclasses import dataclass
import re
from types import MappingProxyType

from peer_acquisition_plan import AcquisitionPlan, _IMAGE, _IMAGE_DIGEST, _PLATFORM, _PROXY_ADDRESS


EMPTY_AUTHFILE_BYTES = b'{"auths":{}}\n'
_PODMAN_NO_PAUSE_PROCESS = "PODMAN_NO_PAUSE_PROCESS"
_PATH_COMPONENT = re.compile(r"[a-zA-Z0-9_.-]{1,255}")
_IMAGE_ID = re.compile(r"(?:sha256:)?([0-9a-f]{64})")
_PATH_MAX = 4095


class AcquisitionCommandError(ValueError):
    """A local command pin was invalid."""


def _check_path(pin: str) -> None:
    if (type(pin) is not str or not pin.startswith("/") or len(pin) > _PATH_MAX
            or any(part in {".", ".."} or not _PATH_COMPONENT.fullmatch(part)
                   for part in pin[1:].split("/"))):
        raise AcquisitionCommandError("Expected a canonical absolute guest path")


@dataclass(frozen=True, slots=True)
class GuestPaths:
    """Canonical guest paths from the reviewed preboot package."""

    podman: str
    home: str
    runtime_dir: str
    temp_dir: str
    authfile: str
    archive: str

    def __post_init__(self) -> None:
        pins = (self.podman, self.home, self.runtime_dir, self.temp_dir, self.authfile, self.archive)
        for pin in pins:
            _check_path(pin)
        if len(set(pins)) != len(pins):
            raise AcquisitionCommandError("Guest path pins must be distinct")


@dataclass(frozen=True, slots=True)
class AcquisitionCommand:
    """An immutable argv and complete subprocess environment."""

    argv: tuple[str, ...]
    env: Mapping[str, str]


def _local_environment(paths: GuestPaths) -> dict[str, str]:
    if type(paths) is not GuestPaths:
        raise AcquisitionCommandError("Expected reviewed guest path pins")
    return {
        "HOME": paths.home,
        "XDG_RUNTIME_DIR": paths.runtime_dir,
        "TMPDIR": paths.temp_dir,
        "PATH": "/usr/bin",
        "LC_ALL": "C",
        _PODMAN_NO_PAUSE_PROCESS: "1",
    }


def _full_image_id(image_id: str) -> str:
    match = _IMAGE_ID.fullmatch(image_id) if type(image_id) is str else None
    if match is None:
        raise AcquisitionCommandError("Expected a full SHA-256 image configuration ID")
    return f"sha256:{match[1]}"


def build_pull(plan: AcquisitionPlan, paths: GuestPaths) -> AcquisitionCommand:
    """Build the network-bearing pull from the result of load_plan()."""
    if type(plan) is not AcquisitionPlan:
        raise AcquisitionCommandError("Expected a reviewed acquisition plan")
    image_pins = (plan.image, plan.image_digest, plan.platform)
    if any(type(pin) is not str for pin in image_pins) or image_pins != (_IMAGE, _IMAGE_DIGEST, _PLATFORM):
        raise AcquisitionCommandError("Expected the pinned R3 pull image and platform")
    if (type(plan.proxy_address) is not str or plan.proxy_address != _PROXY_ADDRESS
            or type(plan.proxy_port) is not int or not 1024 <= plan.proxy_port <= 65535):
        raise AcquisitionCommandError("Expected the pinned loopback proxy endpoint")
    env = _local_environment(paths)
    env.update(plan.proxy_environment)
    return AcquisitionCommand(
        (paths.podman, "image", "pull", "--quiet", "--policy=always", "--tls-verify=true",
         f"--platform={plan.platform}", f"--authfile={paths.authfile}", plan.pull_reference),
        MappingProxyType(env),
    )


def build_inspect(paths: GuestPaths, image_id: str) -> AcquisitionCommand:
    """Inspect the complete local image record by full configuration ID."""
    env = _local_environment(paths)
    return AcquisitionCommand(
        (paths.podman, "image", "inspect", _full_image_id(image_id)),
        MappingProxyType(env),
    )


def build_save(paths: GuestPaths, image_id: str) -> AcquisitionCommand:
    """Export the verified local image ID to the dedicated OCI path."""
    env = _local_environment(paths)
    return AcquisitionCommand(
        (paths.podman, "image", "save", "--format=oci-archive", f"--output={paths.archive}",
         _full_image_id(image_id)),
        MappingProxyType(env),
    )
