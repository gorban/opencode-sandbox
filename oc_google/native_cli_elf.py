"""Read the static dependency closure of bounded synthetic ELF fixtures."""

import re
import struct


INTERPRETER = "/lib64/ld-linux-x86-64.so.2"
LOADER = INTERPRETER.rsplit("/", 1)[1]
_OBJECT_NAME = re.compile(r"[a-zA-Z0-9_+.-]+\.so(?:\.[0-9]+)*", re.ASCII)
_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
_SEGMENT = struct.Struct("<IIQQQQQQ")
_DYNAMIC = struct.Struct("<qQ")
_PT_LOAD, _PT_DYNAMIC, _PT_INTERP = 1, 2, 3
_DT_NULL, _DT_NEEDED, _DT_STRTAB, _DT_STRSZ = 0, 1, 5, 10
_MAX_HEADERS = 32
_MAX_DYNAMIC = 128
_MAX_STRING_TABLE = 8192
_PAGE_SIZE = 4096


def object_name(name):
    return type(name) is str and len(name) <= 128 and _OBJECT_NAME.fullmatch(name) is not None


def _require(condition):
    if not condition:
        raise ValueError("invalid synthetic ELF")


def _file_offset(loads, start, size):
    offsets = [
        offset + start - virtual
        for virtual, offset, length in loads
        if virtual <= start and start + size <= virtual + length
    ]
    _require(len(offsets) == 1)
    return offsets[0]


def _load_mapping(start, virtual, size, memory, align, mappings):
    _require(0 < memory and size <= memory and virtual % _PAGE_SIZE == start % _PAGE_SIZE)
    _require(align in {0, 1} or (align & (align - 1) == 0 and virtual % align == start % align))
    # A later mapping can replace an entire page, even if its logical range
    # starts after the measured bytes or it only supplies zero-filled memory.
    start_page = virtual // _PAGE_SIZE
    end_page = (virtual + memory + _PAGE_SIZE - 1) // _PAGE_SIZE
    _require(all(end_page <= low or high <= start_page for low, high in mappings))
    mappings.append((start_page, end_page))


def _programs(data):
    _require(len(data) >= _HEADER.size)
    (ident, kind, machine, version, _, offset, _, flags, ehsize, phsize, phcount,
     _, _, _) = _HEADER.unpack_from(data)
    # ELF64, little endian, current version, System V or GNU ABI on x86-64.
    _require(ident[:7] == b"\x7fELF\x02\x01\x01" and ident[7] in {0, 3}
             and ident[8:] == bytes(8) and machine == 62 and version == 1 and flags == 0)
    table_end = offset + phcount * phsize
    _require(kind in {2, 3} and ehsize == _HEADER.size and phsize == _SEGMENT.size
             and 0 < phcount <= _MAX_HEADERS and offset >= ehsize and offset % 8 == 0
             and table_end <= len(data))
    loads = []
    mappings = []
    unique = {}
    for index in range(phcount):
        tag, _, start, virtual, _, size, memory, align = _SEGMENT.unpack_from(data, offset + index * phsize)
        # This fixture dialect has no PT_PHDR or other segments that can
        # introduce a separate address or interpretation for the program table.
        _require(tag in {_PT_LOAD, _PT_INTERP, _PT_DYNAMIC})
        _require(start + size <= len(data) and virtual + memory < 1 << 64)
        if tag == _PT_LOAD:
            _load_mapping(start, virtual, size, memory, align, mappings)
            loads.append((virtual, start, size))
        else:
            _require(tag not in unique and 0 < size <= memory)
            unique[tag] = (start, virtual, size)
    _require(_PT_DYNAMIC in unique and loads)
    _, first_offset, first_size = loads[0]
    _require(first_offset == 0 and first_size >= table_end
             and all(start >= table_end for _, start, _ in loads[1:]))
    return kind, loads, unique


def _dynamic_tags(data, start, size):
    _require(size % _DYNAMIC.size == 0 and 0 < size // _DYNAMIC.size <= _MAX_DYNAMIC)
    needed = []
    singles = {}
    terminated = False
    for tag, value in _DYNAMIC.iter_unpack(memoryview(data)[start:start + size]):
        if tag == _DT_NULL:
            _require(value == 0)
            terminated = True
        elif terminated:
            _require(False)
        elif tag == _DT_NEEDED:
            needed.append(value)
        else:
            # Keep the fixture dialect closed. No RPATH/RUNPATH, AUDIT/DEPAUDIT,
            # FILTER/AUXILIARY or other dynamic controls are admitted.
            _require(tag in {_DT_STRTAB, _DT_STRSZ} and tag not in singles)
            singles[tag] = value
    _require(terminated and singles.keys() == {_DT_STRTAB, _DT_STRSZ})
    return needed, singles[_DT_STRTAB], singles[_DT_STRSZ]


def dependency_names(data, *, entry):
    """Measure DT_NEEDED and the fixed interpreter from already captured bytes."""
    kind, loads, segments = _programs(data)
    _require((_PT_INTERP in segments) == entry and (entry or kind == 3))
    if entry:
        start, virtual, size = segments[_PT_INTERP]
        _require(_file_offset(loads, virtual, size) == start
                 and data[start:start + size] == INTERPRETER.encode("ascii") + b"\x00")

    start, virtual, size = segments[_PT_DYNAMIC]
    _require(_file_offset(loads, virtual, size) == start)
    needed, virtual, length = _dynamic_tags(data, start, size)
    _require(0 < length <= _MAX_STRING_TABLE)
    start = _file_offset(loads, virtual, length)
    strings = data[start:start + length]
    _require(strings[0] == strings[-1] == 0)
    names = []
    for index in needed:
        _require(0 < index < length and strings[index - 1] == 0)
        end = strings.index(b"\0", index)
        name = strings[index:end].decode("ascii")
        _require(object_name(name) and name not in names)
        names.append(name)
    return tuple(names)
