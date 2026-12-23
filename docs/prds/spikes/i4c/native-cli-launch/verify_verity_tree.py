"""Verify a bounded Proposal A dm-verity v1 tree against caller-owned pins."""

from hashlib import sha256
from hmac import compare_digest

from projection_manifest import (
    VerityGeometry,
    _BLOCK_BYTES,
    _HASHES_PER_BLOCK,
    _SHA256_BYTES,
    _minimum_hash_blocks,
    _verify_geometry,
)
from runnable_elf import Refused


_REFUSAL = "Inert projection verity tree refused"


def _verify_extent(raw: bytes, expected: VerityGeometry) -> None:
    try:
        _verify_geometry(expected)
    except Refused:
        raise Refused(_REFUSAL) from None
    if (
        type(raw) is not bytes
        or expected.data_start != 0
        or expected.data_blocks < 2
        or expected.hash_start != expected.data_blocks
        or expected.hash_blocks != _minimum_hash_blocks(expected.data_blocks)
        or expected.raw_blocks != expected.hash_start + expected.hash_blocks
        or len(raw) != expected.raw_blocks * _BLOCK_BYTES
    ):
        raise Refused(_REFUSAL)


def verify_verity_tree(raw: bytes, expected: VerityGeometry) -> None:
    """Check the complete headerless tree and its independently supplied root."""
    _verify_extent(raw, expected)
    salt = bytes.fromhex(expected.salt)
    lower_start = 0
    lower_blocks = expected.data_blocks
    level_start = len(raw)

    # Levels are stored root first. Walk backward from the end to verify leaves first.
    while lower_blocks > 1:
        level_blocks = (lower_blocks + _HASHES_PER_BLOCK - 1) // _HASHES_PER_BLOCK
        level_end = level_start
        level_start -= level_blocks * _BLOCK_BYTES
        for index in range(lower_blocks):
            block_start = lower_start + index * _BLOCK_BYTES
            digest_start = level_start + index * _SHA256_BYTES
            digest = sha256(salt + raw[block_start:block_start + _BLOCK_BYTES]).digest()
            packed_digest = raw[digest_start:digest_start + _SHA256_BYTES]
            if not compare_digest(packed_digest, digest):
                raise Refused(_REFUSAL)
        padding_start = level_start + lower_blocks * _SHA256_BYTES
        if any(raw[padding_start:level_end]):
            raise Refused(_REFUSAL)
        lower_start = level_start
        lower_blocks = level_blocks

    root = sha256(salt + raw[level_start:level_start + _BLOCK_BYTES]).digest()
    if not compare_digest(root, bytes.fromhex(expected.root_digest)):
        raise Refused(_REFUSAL)
