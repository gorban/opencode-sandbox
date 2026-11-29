"""Inspect captured bytes for the pinned inert ELF fixture under PR #164."""

from dataclasses import dataclass
from enum import IntEnum
import hashlib
import hmac
import json
import re
from struct import Struct


_ENTRY = "/bin/holder-fixture"
_MARKER = "/lib64/libfixture-marker.so.1"
_LIBC = "/lib64/libc.so.6"
_LOADER = "/lib64/ld-linux-x86-64.so.2"
_REFUSAL_MESSAGE = "Inert ELF fixture refused"
_MANIFEST_SHA256 = "4ab1f5c8c3d65367a9a7e25668aedced879e160220b020fbafb7b28f8d4af009"
_MAX_MANIFEST = 8192
_ELF_TOTAL = 3_577_704
_PAGE_SIZE = 4096
_MAX_VIRTUAL_END = 4 * 1024 * 1024
_ELF_HEADER = Struct("<16sHHIQQQIHHHHHH")
_PROGRAM_HEADER = Struct("<IIQQQQQQ")
_DYNAMIC_SLOT = Struct("<qQ")
_READ, _RX, _RW = 4, 5, 6
_BASENAME = re.compile(r"[a-zA-Z0-9_+.-]+\.so(?:\.\d+)*", re.ASCII)


class Refused(ValueError):
    """The input does not match the offline inert profile."""


class _Program(IntEnum):
    LOAD = 1
    DYNAMIC = 2
    INTERP = 3
    NOTE = 4
    PHDR = 6
    TLS = 7
    GNU_PROPERTY = 0x6474E553
    GNU_EH_FRAME = 0x6474E550
    GNU_STACK = 0x6474E551
    GNU_RELRO = 0x6474E552


class _Tag(IntEnum):
    NEEDED = 1
    PLTRELSZ = 2
    PLTGOT = 3
    HASH = 4
    STRTAB = 5
    SYMTAB = 6
    RELA = 7
    RELASZ = 8
    RELAENT = 9
    STRSZ = 10
    SYMENT = 11
    INIT = 12
    FINI = 13
    SONAME = 14
    PLTREL = 20
    DEBUG = 21
    JMPREL = 23
    INIT_ARRAY = 25
    FINI_ARRAY = 26
    INIT_ARRAYSZ = 27
    FINI_ARRAYSZ = 28
    FLAGS = 30
    RELRSZ = 35
    RELR = 36
    RELRENT = 37
    GNU_HASH = 0x6FFFFEF5
    VERSYM = 0x6FFFFFF0
    RELACOUNT = 0x6FFFFFF9
    FLAGS_1 = 0x6FFFFFFB
    VERDEF = 0x6FFFFFFC
    VERDEFNUM = 0x6FFFFFFD
    VERNEED = 0x6FFFFFFE
    VERNEEDNUM = 0x6FFFFFFF
    X86_64_PLT = 0x70000000
    X86_64_PLTSZ = 0x70000001
    X86_64_PLTENT = 0x70000003


@dataclass(frozen=True)
class _Shape:
    headers: str
    tags: str
    dynamic_slots: int
    string_bytes: int


_SHAPES = {
    _ENTRY: _Shape(
        "PHDR INTERP LOAD LOAD LOAD DYNAMIC NOTE NOTE NOTE GNU_PROPERTY GNU_EH_FRAME GNU_STACK GNU_RELRO",
        "NEEDED NEEDED INIT FINI INIT_ARRAY INIT_ARRAYSZ FINI_ARRAY FINI_ARRAYSZ GNU_HASH STRTAB SYMTAB STRSZ "
        "SYMENT DEBUG PLTGOT PLTRELSZ PLTREL JMPREL RELA RELASZ RELAENT FLAGS FLAGS_1 VERNEED VERNEEDNUM "
        "VERSYM RELACOUNT",
        32, 180,
    ),
    _MARKER: _Shape(
        "LOAD LOAD LOAD DYNAMIC NOTE NOTE GNU_PROPERTY GNU_EH_FRAME GNU_STACK GNU_RELRO",
        "NEEDED SONAME INIT FINI INIT_ARRAY INIT_ARRAYSZ FINI_ARRAY FINI_ARRAYSZ GNU_HASH STRTAB SYMTAB STRSZ "
        "SYMENT PLTGOT PLTRELSZ PLTREL JMPREL RELA RELASZ RELAENT FLAGS FLAGS_1 VERNEED VERNEEDNUM VERSYM "
        "RELACOUNT",
        31, 145,
    ),
    _LIBC: _Shape(
        "PHDR INTERP LOAD LOAD LOAD DYNAMIC NOTE NOTE NOTE TLS GNU_PROPERTY GNU_EH_FRAME GNU_STACK GNU_RELRO",
        "NEEDED SONAME INIT_ARRAY INIT_ARRAYSZ HASH GNU_HASH STRTAB SYMTAB STRSZ SYMENT X86_64_PLT X86_64_PLTSZ "
        "X86_64_PLTENT PLTGOT PLTRELSZ PLTREL JMPREL RELA RELASZ RELAENT VERDEF VERDEFNUM FLAGS FLAGS_1 VERNEED "
        "VERNEEDNUM VERSYM RELR RELRSZ RELRENT",
        36, 35268,
    ),
    _LOADER: _Shape(
        "LOAD LOAD LOAD DYNAMIC NOTE NOTE NOTE GNU_PROPERTY GNU_EH_FRAME GNU_STACK GNU_RELRO",
        "SONAME HASH GNU_HASH STRTAB SYMTAB STRSZ SYMENT RELA RELASZ RELAENT VERDEF VERDEFNUM FLAGS FLAGS_1 "
        "VERSYM RELR RELRSZ RELRENT",
        24, 709,
    ),
}


@dataclass(frozen=True)
class _Segment:
    tag: int
    flags: int
    offset: int
    address: int
    physical: int
    size: int
    memory: int
    alignment: int

    @property
    def end_page(self):
        return (self.address + self.memory + _PAGE_SIZE - 1) // _PAGE_SIZE


@dataclass(frozen=True)
class StaticMember:
    """Measured ELF metadata, with no projected mount or launch authority."""

    osabi: int
    entry: int
    interpreter: str | None
    soname: str | None
    needed: tuple[str, ...]


def _require(condition):
    if not condition:
        raise Refused(_REFUSAL_MESSAGE)


def _distinct_keys(items):
    result = {}
    for key, value in items:
        _require(key not in result)
        result[key] = value
    return result


def _reject_number(_text):
    raise Refused(_REFUSAL_MESSAGE)


def _object_name(name):
    return type(name) is str and len(name) <= 128 and bool(_BASENAME.fullmatch(name))


def _manifest(data):
    _require(type(data) is bytes and 0 < len(data) <= _MAX_MANIFEST
             and hmac.compare_digest(hashlib.sha256(data).hexdigest(), _MANIFEST_SHA256))
    try:
        document = json.loads(data.decode("utf-8"), object_pairs_hook=_distinct_keys,
                              parse_float=_reject_number, parse_constant=_reject_number)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise Refused(_REFUSAL_MESSAGE) from None
    _require(type(document) is dict and document.keys() == {
        "schema", "kind", "architecture", "argv", "cwd", "environment", "files",
    })
    _require(document["schema"] == "google-cli-runnable-capsule@1" and document["kind"] == "inert"
             and document["architecture"] == "x86_64-gnu-linux" and document["argv"] == [_ENTRY]
             and document["cwd"] == "/fixture-state/empty" and document["environment"] == {
                 "HOME": "/fixture-state/home",
                 "LC_ALL": "C",
                 "XDG_CACHE_HOME": "/fixture-state/cache",
                 "XDG_CONFIG_HOME": "/fixture-state/config",
                 "XDG_DATA_HOME": "/fixture-state/data",
                 "XDG_RUNTIME_DIR": "/fixture-state/runtime",
                 "XDG_STATE_HOME": "/fixture-state/state",
             })
    members = document["files"]
    _require(type(members) is dict and members.keys() == _SHAPES.keys())
    for path, item in members.items():
        role, mode = {_ENTRY: ("entry", "0555"), _LOADER: ("interpreter", "0555")}.get(path, ("library", "0444"))
        _require(type(item) is dict and item.keys() == {
            "role", "mode", "size", "sha256", "osabi", "entry", "interpreter", "soname", "needed",
        })
        _require(item["role"] == role and item["mode"] == mode
                 and type(item["size"]) is int and 0 < item["size"] <= _ELF_TOTAL
                 and type(item["sha256"]) is str and bool(re.fullmatch(r"[0-9a-f]{64}", item["sha256"]))
                 and type(item["osabi"]) is int and item["osabi"] in (0, 3)
                 and type(item["entry"]) is int and 0 <= item["entry"] < _MAX_VIRTUAL_END
                 and item["interpreter"] in (None, _LOADER)
                 and item["soname"] == (None if path == _ENTRY else path.rsplit("/", 1)[1])
                 and type(item["needed"]) is list and len(item["needed"]) <= 2
                 and all(_object_name(name) for name in item["needed"]))
    _require(sum(item["size"] for item in members.values()) == _ELF_TOTAL)
    return members


def _file_offset(loads, address, length, flags=None):
    """Translate a nonempty range contained in exactly one file-backed load."""
    _require(length > 0)
    matches = [load for load in loads if load.address <= address
               and address + length <= load.address + load.size]
    _require(len(matches) == 1 and (flags is None or matches[0].flags == flags))
    return matches[0].offset + address - matches[0].address


def _validate_metadata(segment, loads, table_end, notes):
    expected_flags = _RW if segment.tag in (_Program.DYNAMIC, _Program.GNU_STACK) else _READ
    _require(segment.flags == expected_flags)
    if segment.tag == _Program.GNU_STACK:
        _require((segment.offset, segment.address, segment.size, segment.memory) == (0, 0, 0, 0))
        return
    _require(segment.size > 0 and _file_offset(loads, segment.address, segment.size) == segment.offset)
    if segment.tag == _Program.TLS:
        rw = loads[2]
        _require(rw.address <= segment.address and segment.address + segment.memory <= rw.address + rw.memory)
    else:
        _require(segment.size == segment.memory)
    if segment.tag == _Program.PHDR:
        _require(segment.offset == _ELF_HEADER.size and segment.size == table_end - _ELF_HEADER.size)
    if segment.tag == _Program.GNU_PROPERTY:
        _require(sum((note.offset, note.address, note.size, note.alignment)
                     == (segment.offset, segment.address, segment.size, segment.alignment) for note in notes) == 1)


def _programs(data, shape):
    _require(len(data) >= _ELF_HEADER.size)
    (ident, kind, machine, version, entry, offset, _, flags, ehsize, phsize, count,
     _, _, _) = _ELF_HEADER.unpack_from(data)
    _require(ident[:7] == b"\x7fELF\x02\x01\x01" and ident[7] in (0, 3) and ident[8:] == bytes(8)
             and kind == 3 and machine == 62 and version == 1 and flags == 0)
    tags = tuple(_Program[name] for name in shape.headers.split())
    _require(ehsize == _ELF_HEADER.size and offset == _ELF_HEADER.size
             and phsize == _PROGRAM_HEADER.size and count == len(tags))
    table_end = offset + count * phsize
    _require(table_end <= len(data))
    segments = tuple(_Segment(*fields) for fields in _PROGRAM_HEADER.iter_unpack(data[offset:table_end]))
    _require(tuple(segment.tag for segment in segments) == tags)

    loads = [segment for segment in segments if segment.tag == _Program.LOAD]
    _require(tuple(load.flags for load in loads) == (_READ, _RX, _RW))
    _require(loads[0].offset == loads[0].address == 0 and loads[0].size >= table_end
             and loads[1].size == loads[1].memory)
    _require(all(load.alignment == _PAGE_SIZE and load.size > 0
                 and load.offset % _PAGE_SIZE == load.address % _PAGE_SIZE for load in loads))
    _require(all(left.end_page <= right.address // _PAGE_SIZE for left, right in zip(loads, loads[1:])))
    if entry:
        _file_offset(loads, entry, 1, _RX)

    notes = sorted((segment for segment in segments if segment.tag == _Program.NOTE), key=lambda note: note.offset)
    _require(all(left.offset + left.size <= right.offset for left, right in zip(notes, notes[1:])))
    metadata = {}
    for segment in segments:
        _require(segment.offset + segment.size <= len(data) and 0 <= segment.size <= segment.memory
                 and segment.address + segment.memory <= _MAX_VIRTUAL_END)
        alignment = segment.alignment
        _require(alignment > 0 and alignment & (alignment - 1) == 0
                 and segment.offset % alignment == segment.address % alignment)
        if segment.tag != _Program.LOAD:
            _validate_metadata(segment, loads, table_end, notes)
            if segment.tag != _Program.NOTE:
                metadata[segment.tag] = segment

    relro, dynamic = metadata[_Program.GNU_RELRO], metadata[_Program.DYNAMIC]
    rw = loads[2]
    _require(relro.offset == rw.offset and relro.address == rw.address and relro.size <= rw.size
             and relro.address <= dynamic.address and dynamic.address + dynamic.size <= relro.address + relro.size)
    return ident[7], entry, loads, metadata


# Each table is file-backed at its declared span. Its pinned contents and
# sealed loader observation cover semantics beyond these static layout checks.
_TABLE_SPANS = (
    (_Tag.INIT_ARRAY, _Tag.INIT_ARRAYSZ, 8, None),
    (_Tag.FINI_ARRAY, _Tag.FINI_ARRAYSZ, 8, None),
    (_Tag.RELA, _Tag.RELASZ, 24, None),
    (_Tag.JMPREL, _Tag.PLTRELSZ, 24, None),
    (_Tag.RELR, _Tag.RELRSZ, 8, None),
    (_Tag.X86_64_PLT, _Tag.X86_64_PLTSZ, 16, _RX),
)
_POINTERS = (
    (_Tag.INIT, 1, _RX), (_Tag.FINI, 1, _RX), (_Tag.PLTGOT, 8, _RW),
    (_Tag.HASH, 8, None), (_Tag.GNU_HASH, 16, None), (_Tag.SYMTAB, 24, None),
    (_Tag.VERSYM, 2, None), (_Tag.VERDEF, 1, None), (_Tag.VERNEED, 1, None),
)


def _identifier(strings, index):
    _require(0 < index < len(strings) and strings[index - 1] == 0)
    end = strings.find(b"\x00", index)
    _require(index < end <= index + 128 and strings[index:end].isascii())
    name = strings[index:end].decode("ascii")
    _require(_object_name(name))
    return name


def _dynamic(data, segment, loads, path, shape):
    _require(segment.size == shape.dynamic_slots * _DYNAMIC_SLOT.size)
    slots = tuple(_DYNAMIC_SLOT.iter_unpack(data[segment.offset:segment.offset + segment.size]))
    order = tuple(_Tag[name] for name in shape.tags.split())
    _require(tuple(tag for tag, _ in slots[:len(order)]) == order)
    _require(slots[len(order)] == (0, 0))
    _require(all(padding == (0, 0) for padding in slots[len(order) + 1:]))
    values = {tag: value for tag, value in slots[:len(order)] if tag != _Tag.NEEDED}
    _require(values[_Tag.FLAGS] == (0x18 if path == _LIBC else 0x8)
             and values[_Tag.FLAGS_1] == (0x08000001 if path == _ENTRY else 1)
             and values[_Tag.STRSZ] == shape.string_bytes)
    required = {_Tag.SYMENT: 24, _Tag.RELAENT: 24, _Tag.PLTREL: _Tag.RELA, _Tag.DEBUG: 0,
                _Tag.RELRENT: 8, _Tag.X86_64_PLTENT: 16}
    _require(all(values.get(tag, expected) == expected for tag, expected in required.items()))
    for tag, size_tag, width, flags in _TABLE_SPANS:
        if tag in values:
            length = values[size_tag]
            _require(length % width == 0)
            _file_offset(loads, values[tag], length, flags)
    for tag, width, flags in _POINTERS:
        if tag in values:
            _file_offset(loads, values[tag], width, flags)

    start = _file_offset(loads, values[_Tag.STRTAB], shape.string_bytes)
    strings = data[start:start + shape.string_bytes]
    _require(strings[0] == strings[-1] == 0)
    needed = tuple(_identifier(strings, value) for tag, value in slots[:len(order)] if tag == _Tag.NEEDED)
    _require(len(needed) == len(set(needed)))
    soname = _identifier(strings, values[_Tag.SONAME]) if _Tag.SONAME in values else None
    return soname, needed


def _measure(path, data, expected):
    shape = _SHAPES[path]
    osabi, entry, loads, metadata = _programs(data, shape)
    interpreter = None
    if _Program.INTERP in metadata:
        segment = metadata[_Program.INTERP]
        _require(data[segment.offset:segment.offset + segment.size] == _LOADER.encode("ascii") + b"\x00")
        interpreter = _LOADER
    soname, needed = _dynamic(data, metadata[_Program.DYNAMIC], loads, path, shape)
    actual = StaticMember(osabi, entry, interpreter, soname, needed)
    _require(actual == StaticMember(expected["osabi"], expected["entry"], expected["interpreter"],
                                    expected["soname"], tuple(expected["needed"])))
    return actual


def inspect_member(manifest: bytes, path: str, data: bytes) -> StaticMember:
    """Hash and inspect one immutable capture at its exact manifest path."""
    members = _manifest(manifest)
    _require(type(path) is str and path in members and type(data) is bytes)
    expected = members[path]
    _require(len(data) == expected["size"]
             and hmac.compare_digest(hashlib.sha256(data).hexdigest(), expected["sha256"]))
    return _measure(path, data, expected)
