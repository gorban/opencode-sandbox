"""Offline bindings shared by the acquisition proxy and guest firewall.

The supervisor supplies the expected SHA-256 from independently reviewed
package metadata. It must verify account and namespace custody, the actual
listener and installed rules, tool and path identities, clean registry
configuration and runtime environment independently before acquisition.
"""

from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import json
import re
from types import MappingProxyType

from peer_acquisition_firewall import render_firewall
from peer_origin_proxy import ValidatedOrigins, validate_origins


_SCHEMA = "google-peer-image-acquisition-v1"
_IMAGE_REPOSITORY = "docker.io/library/python"
_IMAGE = f"{_IMAGE_REPOSITORY}:3.12-alpine"
_IMAGE_DIGEST = "sha256:6d43704baacd1bfbe7c295d7f13079d5d8104ed33568873133f8fc69980419df"
_PLATFORM = "linux/amd64"
_PROXY_ADDRESS = "127.0.0.1"
_MAX_PLAN_SIZE = 16 * 1024
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_FIELDS = frozenset({
    "schema", "image", "image_digest", "platform", "acquisition_uid", "proxy_uid",
    "proxy_address", "proxy_port", "origins",
})


class AcquisitionPlanError(ValueError):
    """The acquisition plan failed its hash binding or schema checks."""


@dataclass(frozen=True, slots=True)
class AcquisitionPlan:
    """Validated pins and their derived policies, without runtime evidence."""

    sha256: str
    image: str
    image_digest: str
    platform: str
    acquisition_uid: int
    proxy_uid: int
    proxy_address: str
    proxy_port: int
    origins: ValidatedOrigins
    firewall: str

    @property
    def pull_reference(self) -> str:
        """Return the digest-qualified R3 reference for acquisition."""
        return f"{_IMAGE_REPOSITORY}@{self.image_digest}"

    @property
    def proxy_environment(self) -> Mapping[str, str]:
        """Return the only proxy variable permitted in a clean acquisition env."""
        return MappingProxyType({"HTTPS_PROXY": f"http://{self.proxy_address}:{self.proxy_port}"})


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise AcquisitionPlanError("Repeated plan key")
        result[key] = value
    return result


def _reject_other_number(_value):
    raise AcquisitionPlanError("Invalid plan number")


def _read_plan(raw: bytes, expected_sha256: str) -> dict:
    if type(raw) is not bytes or not 1 <= len(raw) <= _MAX_PLAN_SIZE:
        raise AcquisitionPlanError("Invalid plan byte length")
    if type(expected_sha256) is not str or not _SHA256.fullmatch(expected_sha256):
        raise AcquisitionPlanError("Invalid expected plan SHA-256")
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise AcquisitionPlanError("Plan SHA-256 mismatch")
    try:
        record = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique_object,
            parse_float=_reject_other_number, parse_constant=_reject_other_number,
        )
    except AcquisitionPlanError:
        raise
    except (ValueError, RecursionError) as error:
        raise AcquisitionPlanError("Invalid plan JSON") from error
    if type(record) is not dict or record.keys() != _FIELDS or record["schema"] != _SCHEMA:
        raise AcquisitionPlanError("Invalid plan schema or fields")
    return record


def load_plan(raw: bytes, expected_sha256: str) -> AcquisitionPlan:
    """Verify raw plan bytes and derive both network policies from one map."""
    record = _read_plan(raw, expected_sha256)
    if (record["image"], record["image_digest"], record["platform"]) != (_IMAGE, _IMAGE_DIGEST, _PLATFORM):
        raise AcquisitionPlanError("Plan does not pin the R3 image and platform")

    acquisition_uid = record["acquisition_uid"]
    proxy_uid = record["proxy_uid"]
    proxy_address = record["proxy_address"]
    proxy_port = record["proxy_port"]
    if proxy_address != _PROXY_ADDRESS:
        raise AcquisitionPlanError("Plan does not pin the exact proxy listener address")
    try:
        origins = validate_origins(record["origins"])
        origin_addresses = tuple({address for addresses in origins.values() for address in addresses})
        firewall = render_firewall(
            acquisition_uid=acquisition_uid,
            proxy_uid=proxy_uid,
            proxy_address=proxy_address,
            proxy_port=proxy_port,
            origin_addresses=origin_addresses,
        )
    except ValueError as error:
        raise AcquisitionPlanError(str(error)) from error

    return AcquisitionPlan(
        expected_sha256, _IMAGE, _IMAGE_DIGEST, _PLATFORM,
        acquisition_uid, proxy_uid, proxy_address, proxy_port, origins, firewall,
    )
