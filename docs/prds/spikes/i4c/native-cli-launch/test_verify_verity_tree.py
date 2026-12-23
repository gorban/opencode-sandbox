"""Synthetic dm-verity vectors with independently pinned roots and layout."""

from dataclasses import replace
from hashlib import sha256
import unittest

from projection_manifest import VerityGeometry
from runnable_elf import Refused
from verify_verity_tree import verify_verity_tree


_BLOCK = 4096
_SALT = "9e2b49be5b6b96b452b027fbd99a46d4728fc414abc40387be15221ca8239b0c"
# Generated separately with sha256sum over the salted blocks.
_TWO_BLOCK_ROOT = "b9dc6d4948db1aaeb220ca42afa6b03929ef7dd0a8f53ed63596f5daf09ab254"
_FULL_SINGLE_LEVEL_ROOT = "ad0938b01f9c4183c08578b8e109c3fa39be5d251e36452146281f34dea08267"
_ASYMMETRIC_ROOT = "590d99d35b3c5594a88554d8acb6ec7bffda08e65b479ee8cdd90f575c982195"
_ASYMMETRIC_TREE_SHA = "340b4f9353603ac9db3e70403e9b60e921fec862545f19957ce87cdae3b57cc1"


def _hash(block):
    return sha256(bytes.fromhex(_SALT) + block).digest()


def _fixture(data_blocks):
    data = [bytes([index % 251]) * _BLOCK for index in range(data_blocks)]
    # For the bounded fixture there is at most one intermediate level. Pack all
    # digests contiguously before adding the final block's zero padding.
    entries = b"".join(map(_hash, data))
    leaves = entries.ljust(len(entries) + (-len(entries) % _BLOCK), b"\0")
    if len(leaves) == _BLOCK:
        tree = leaves
    else:
        root = b"".join(
            _hash(leaves[start:start + _BLOCK]) for start in range(0, len(leaves), _BLOCK)
        ).ljust(_BLOCK, b"\0")
        tree = root + leaves
    geometry = VerityGeometry(
        version=1,
        data_block_size=_BLOCK,
        hash_block_size=_BLOCK,
        raw_blocks=data_blocks + len(tree) // _BLOCK,
        data_start=0,
        data_blocks=data_blocks,
        hash_start=data_blocks,
        hash_blocks=len(tree) // _BLOCK,
        algorithm="sha256",
        salt=_SALT,
        root_digest=_hash(tree[:_BLOCK]).hex(),
        optional_args=(),
    )
    return b"".join(data) + tree, geometry


def _flip(raw, offset):
    return raw[:offset] + bytes([raw[offset] ^ 1]) + raw[offset + 1:]


class VerityTreeTests(unittest.TestCase):
    def _assert_refused(self, raw, geometry):
        with self.assertRaisesRegex(Refused, "^Inert projection verity tree refused$"):
            verify_verity_tree(raw, geometry)

    def test_minimal_golden_tree(self):
        raw, geometry = _fixture(2)
        self.assertEqual(geometry.hash_blocks, 1)
        self.assertEqual(geometry.root_digest, _TWO_BLOCK_ROOT)
        self.assertIsNone(verify_verity_tree(raw, replace(geometry, root_digest=_TWO_BLOCK_ROOT)))

    def test_exactly_full_single_level_golden_tree(self):
        raw, geometry = _fixture(128)
        self.assertEqual(geometry.hash_blocks, 1)
        self.assertEqual(geometry.root_digest, _FULL_SINGLE_LEVEL_ROOT)
        pinned = replace(geometry, root_digest=_FULL_SINGLE_LEVEL_ROOT)
        self.assertIsNone(verify_verity_tree(raw, pinned))

    def test_asymmetric_root_first_golden_tree(self):
        raw, geometry = _fixture(129)
        tree = raw[129 * _BLOCK:]
        self.assertEqual(sha256(tree).hexdigest(), _ASYMMETRIC_TREE_SHA)
        self.assertEqual(geometry.root_digest, _ASYMMETRIC_ROOT)
        self.assertIsNone(verify_verity_tree(raw, replace(geometry, root_digest=_ASYMMETRIC_ROOT)))

    def test_data_block_bound(self):
        raw, geometry = _fixture(4096)
        self.assertEqual(geometry.hash_blocks, 33)
        self.assertIsNone(verify_verity_tree(raw, geometry))
        oversized_raw, oversized_geometry = _fixture(4097)
        self._assert_refused(oversized_raw, oversized_geometry)

    def test_wrong_independent_root_or_salt(self):
        raw, geometry = _fixture(2)
        self._assert_refused(raw, replace(geometry, root_digest="ab" * 32))
        self._assert_refused(raw, replace(geometry, salt="ab" * 32))

    def test_modified_final_data_or_any_hash_block(self):
        raw, geometry = _fixture(129)
        for block in range(128, 132):
            with self.subTest(block=block):
                self._assert_refused(_flip(raw, block * _BLOCK + 31), geometry)

    def test_rehashed_root_padding_is_refused(self):
        raw, geometry = _fixture(129)
        root_start = 129 * _BLOCK
        changed = _flip(raw, root_start + 64)
        root_digest = _hash(changed[root_start:root_start + _BLOCK]).hex()
        self._assert_refused(changed, replace(geometry, root_digest=root_digest))

    def test_rehashed_leaf_padding_is_refused(self):
        raw, geometry = _fixture(129)
        root_start = 129 * _BLOCK
        leaves_start = root_start + _BLOCK
        first_leaf = raw[leaves_start:leaves_start + _BLOCK]
        last_leaf = _flip(raw[-_BLOCK:], 32)
        root = (_hash(first_leaf) + _hash(last_leaf)).ljust(_BLOCK, b"\0")
        changed = raw[:root_start] + root + first_leaf + last_leaf
        self._assert_refused(changed, replace(geometry, root_digest=_hash(root).hex()))

    def test_reversed_levels_are_refused(self):
        raw, geometry = _fixture(129)
        root_start = 129 * _BLOCK
        leaves_start = root_start + _BLOCK
        reversed_levels = raw[:root_start] + raw[leaves_start:] + raw[root_start:leaves_start]
        self._assert_refused(reversed_levels, geometry)

    def test_header_gap_trailer_and_reserved_hash_padding_are_refused(self):
        raw, geometry = _fixture(129)
        pad = bytes(_BLOCK)
        data_end = 129 * _BLOCK
        layouts = (
            (pad + raw, replace(geometry, data_start=1, hash_start=130, raw_blocks=133)),
            (raw[:data_end] + pad + raw[data_end:], replace(geometry, hash_start=130, raw_blocks=133)),
            (raw + pad, replace(geometry, raw_blocks=133)),
            (raw + pad, replace(geometry, hash_blocks=4, raw_blocks=133)),
        )
        for image, changed in layouts:
            with self.subTest(geometry=changed):
                self._assert_refused(image, changed)

    def test_single_data_block_and_missing_hash_level_are_refused(self):
        raw, geometry = _fixture(2)
        self._assert_refused(raw[_BLOCK:], replace(geometry, data_blocks=1, hash_start=1, raw_blocks=2))
        raw, geometry = _fixture(129)
        self._assert_refused(raw[:-_BLOCK], replace(geometry, hash_blocks=2, raw_blocks=131))

    def test_noncanonical_fields_are_refused(self):
        raw, geometry = _fixture(2)
        changes = (
            {"version": True},
            {"version": 0},
            {"data_block_size": 8192},
            {"hash_block_size": 8192},
            {"algorithm": "sha512"},
            {"salt": _SALT.upper()},
            {"salt": "a " * 32},
            {"root_digest": _TWO_BLOCK_ROOT.upper()},
            {"root_digest": _TWO_BLOCK_ROOT[:-1]},
            {"optional_args": ("ignore_zero_blocks",)},
            {"optional_args": []},
        )
        for fields in changes:
            with self.subTest(fields=fields):
                self._assert_refused(raw, replace(geometry, **fields))
        self._assert_refused(raw, None)

    def test_exact_immutable_bytes_and_extent_are_required(self):
        class BytesSubclass(bytes):
            pass

        raw, geometry = _fixture(2)
        for image in (bytearray(raw), memoryview(raw), BytesSubclass(raw), raw[:-1], raw + b"\0"):
            with self.subTest(type=type(image), length=len(image)):
                self._assert_refused(image, geometry)


if __name__ == "__main__":
    unittest.main()
