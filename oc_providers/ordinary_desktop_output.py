"""Protected allow-list filter for stock pane output on its way to the desktop terminal.

Output that the grammar does not recognise is dropped, never passed through. Split
sequences are carried across PTY reads within bounds. A fresh filter is used for each phase,
so no state crosses a phase boundary, and only PICKER and WORKER_VIEW forward pane bytes.
"""

import re

from .contracts import ProviderIntegrityError

MAX_READ = 64 * 1024
MAX_PENDING = 4 * 1024

_ESC = 0x1B
_CAN, _SUB = 0x18, 0x1A
_PASSED_C0 = frozenset((0x08, 0x09, 0x0A, 0x0D))  # BS, HT, LF, CR
_BIDI_CONTROLS = frozenset((0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A)))
_EXCLUDED_SCALARS = _BIDI_CONTROLS.union(range(0x80, 0xA0), (0x2028, 0x2029))
_UTF8_FIRST_RANGES = {0xE0: (0xA0, 0xBF), 0xED: (0x80, 0x9F), 0xF0: (0x90, 0xBF), 0xF4: (0x80, 0x8F)}
_REPLACEMENT = "�".encode()

# Raw C1 bytes that introduce a sequence in 8-bit form. Their sequences are consumed and dropped.
_C1_CSI = 0x9B
_C1_STRINGS = frozenset((0x90, 0x98, 0x9D, 0x9E, 0x9F))  # DCS, SOS, OSC, PM, APC
_C1_ST = 0x9C
_ESC_STRINGS = frozenset(b"]P_^X")  # OSC, DCS, APC, PM, SOS

_CURSOR_FINALS = frozenset(b"ABCDEFGHfd")
_EDIT_FINALS = frozenset(b"XLM@P")
_NUMBERS = re.compile(rb"[0-9]*(?:;[0-9]*)*\Z")
_MAX_NUMBER = 65535
_PRIVATE_MODES = frozenset((25, 1049))
_RELAY_PRIVATE_MODES = frozenset((25,))  # The prepared worker stays on the primary screen.

PICKER = "picker"
WORKER_VIEW = "worker_view"
_PHASE_MODES = {PICKER: _PRIVATE_MODES, WORKER_VIEW: _RELAY_PRIVATE_MODES}


class OutputRefused(ProviderIntegrityError):
    def __init__(self):
        super().__init__("ordinary_desktop_output_refused")


class _State:
    GROUND = "ground"
    UTF8 = "utf8"
    ESC = "esc"
    ESC_INTERMEDIATE = "esc-intermediate"
    CSI = "csi"
    CSI_IGNORE = "csi-ignore"
    STRING = "string"
    STRING_ESC = "string-esc"


def _numbers(text: bytes) -> list[int] | None:
    """Return decimal parameters, empty ones as 0, or None when any is out of range."""
    values = [int(item) if item else 0 for item in text.split(b";")]
    return None if any(value > _MAX_NUMBER for value in values) else values


def _colour_operands(items: list[bytes], index: int) -> int | None:
    """Consume a semicolon colour after 38 or 48. Return the next index, or None when malformed."""
    if index + 1 >= len(items):
        return None
    mode = items[index + 1]
    count = {b"5": 1, b"2": 3}.get(mode)
    if count is None or index + 1 + count >= len(items):
        return None
    operands = items[index + 2:index + 2 + count]
    if not all(item and int(item) <= 255 for item in operands):
        return None
    return index + 2 + count


def _colour_subparameters(item: bytes) -> bool:
    """Accept only 38:5:n, 38:2:r:g:b and 38:2::r:g:b (and the same after 48)."""
    parts = item.split(b":")
    if parts[0] not in (b"38", b"48") or not all(re.fullmatch(rb"[0-9]*", part) for part in parts):
        return False
    if len(parts) == 3 and parts[1] == b"5":
        operands = parts[2:]
    elif len(parts) == 5 and parts[1] == b"2":
        operands = parts[2:]
    elif len(parts) == 6 and parts[1] == b"2" and parts[2] == b"":
        operands = parts[3:]
    else:
        return False
    return all(part and int(part) <= 255 for part in operands)


def _sgr_allowed(params: bytes) -> bool:
    """Drop conceal (8) wherever it is a selector; colour operands are never selectors."""
    if not re.fullmatch(rb"[0-9:;]*", params):
        return False
    items = params.split(b";")
    index = 0
    while index is not None and index < len(items):
        index = _sgr_next(items, index)
    return index is not None


def _sgr_next(items: list[bytes], index: int) -> int | None:
    """Check one SGR selector and return the index after it, or None when it is not allowed."""
    item = items[index]
    if b":" in item:
        return index + 1 if _colour_subparameters(item) else None
    value = int(item) if item else 0
    if value > _MAX_NUMBER or value in (8, 58):
        return None
    if value in (38, 48):
        return _colour_operands(items, index)
    return index + 1


def _csi_allowed(params: bytes, intermediates: bytes, final: int, private_modes: frozenset[int]) -> bool:
    if intermediates:
        return False
    if params.startswith(b"?"):
        if final not in b"hl" or not re.fullmatch(rb"[0-9]+(?:;[0-9]+)*", params[1:]):
            return False
        values = _numbers(params[1:])
        return values is not None and all(value in private_modes for value in values)
    if final == ord("m"):
        return _sgr_allowed(params)
    if not _NUMBERS.fullmatch(params):
        return False
    values = _numbers(params)
    if values is None:
        return False
    if final in _CURSOR_FINALS or final in _EDIT_FINALS or final == ord("r"):
        return True
    if final in b"JK":
        return len(values) == 1 and values[0] in (0, 1, 2)
    return False


class _OutputFilter:
    """Stateful filter across reads. One instance per forwarding phase; never shared between phases."""

    def __init__(self, *, private_modes: frozenset[int] = _PRIVATE_MODES):
        self._private_modes = private_modes
        self._state = _State.GROUND
        self._pending = bytearray()
        self._need = 0
        self._low, self._high = 0x80, 0xBF
        self._string_ends_on_bel = False

    def feed(self, data: bytes) -> bytes:
        if type(data) is not bytes or len(data) > MAX_READ:
            raise OutputRefused()
        out = bytearray()
        for byte in data:
            self._step(byte, out)
        return bytes(out)

    def _reset(self) -> None:
        self._state = _State.GROUND
        self._pending.clear()

    def _step(self, byte: int, out: bytearray) -> None:
        state = self._state
        if state == _State.UTF8:
            if self._low <= byte <= self._high:
                self._pending.append(byte)
                self._low, self._high = 0x80, 0xBF
                self._need -= 1
                if self._need == 0:
                    self._emit_scalar(out)
                return
            out += _REPLACEMENT
            self._reset()
            # The interrupting byte is processed in ground state, below.
        elif state in (_State.STRING, _State.STRING_ESC):
            self._string(byte)
            return
        elif state in (_State.ESC, _State.ESC_INTERMEDIATE):
            if self._escape(byte, out):
                return
        elif state in (_State.CSI, _State.CSI_IGNORE):
            if self._csi(byte, out):
                return
        self._ground(byte, out)

    def _ground(self, byte: int, out: bytearray) -> None:
        if 0x20 <= byte <= 0x7E or byte in _PASSED_C0:
            out.append(byte)
        elif byte == _ESC:
            self._state = _State.ESC
            self._pending[:] = b"\x1b"
        elif byte == _C1_CSI:
            self._state = _State.CSI_IGNORE
        elif byte in _C1_STRINGS:
            self._state = _State.STRING
            self._string_ends_on_bel = byte == 0x9D
        elif 0xC2 <= byte <= 0xF4:
            self._state = _State.UTF8
            self._pending[:] = bytes((byte,))
            self._need = 1 if byte < 0xE0 else 2 if byte < 0xF0 else 3
            self._low, self._high = _UTF8_FIRST_RANGES.get(byte, (0x80, 0xBF))
        elif byte >= 0xA0:
            out += _REPLACEMENT  # A stray continuation byte, or an invalid lead byte.
        # Every other C0 control, DEL and every other raw C1 byte is dropped.

    def _emit_scalar(self, out: bytearray) -> None:
        encoded = bytes(self._pending)
        self._reset()
        if ord(encoded.decode()) not in _EXCLUDED_SCALARS:
            out += encoded

    def _escape(self, byte: int, out: bytearray) -> bool:
        """Return True when the byte was consumed by the escape sequence."""
        interrupted = self._interrupt(byte)
        if interrupted is not None:
            return interrupted
        if self._state == _State.ESC_INTERMEDIATE:
            if 0x30 <= byte <= 0x7E:
                self._reset()  # Designations such as ESC ( B are dropped.
            return True
        if byte == ord("["):
            self._state = _State.CSI
            self._pending[:] = b"\x1b["
        elif byte in _ESC_STRINGS:
            self._state = _State.STRING
            self._string_ends_on_bel = byte == ord("]")
            self._pending.clear()
        elif byte in b"78":
            out += bytes((_ESC, byte))
            self._reset()
        elif 0x20 <= byte <= 0x2F:
            self._state = _State.ESC_INTERMEDIATE
        else:
            self._reset()  # RIS, keypad modes, SS2/SS3 and every other final are dropped.
        return True

    def _interrupt(self, byte: int) -> bool | None:
        """Handle CAN, SUB, ESC, raw C1 and C0 inside a sequence; None when the byte is not one."""
        if byte in (_CAN, _SUB):
            self._reset()
            return True
        if byte == _ESC:
            self._pending[:] = b"\x1b"
            self._state = _State.ESC
            return True
        if byte >= 0x80:
            self._reset()
            return False
        if byte < 0x20:
            return True  # Executed by a real terminal; dropped here.
        return None

    def _csi(self, byte: int, out: bytearray) -> bool:
        """Return True when the byte was consumed by the control sequence."""
        interrupted = self._interrupt(byte)
        if interrupted is not None:
            return interrupted
        if 0x40 <= byte <= 0x7E:
            if self._state == _State.CSI:
                self._emit_csi(byte, out)
            self._reset()
            return True
        if self._state == _State.CSI:
            self._pending.append(byte)
            if len(self._pending) > MAX_PENDING:
                # Keep consuming to the final byte without storing it, so nothing spills as text.
                self._state = _State.CSI_IGNORE
                self._pending.clear()
        return True

    def _emit_csi(self, final: int, out: bytearray) -> None:
        body = bytes(self._pending[2:])
        split = len(body) - len(body.lstrip(bytes(range(0x30, 0x40))))
        params, intermediates = body[:split], body[split:]
        if all(0x20 <= item <= 0x2F for item in intermediates) and _csi_allowed(
                params, intermediates, final, self._private_modes):
            out += self._pending + bytes((final,))

    def _string(self, byte: int) -> None:
        """Discard a string sequence through BEL (OSC only), ESC backslash or C1 ST."""
        if self._state == _State.STRING_ESC:
            if byte == ord("\\"):
                self._reset()
                return
            self._state = _State.STRING
        if byte == _ESC:
            self._state = _State.STRING_ESC
        elif byte == _C1_ST or (byte == 0x07 and self._string_ends_on_bel) or byte in (_CAN, _SUB):
            self._reset()


def output_filter_for(phase: str) -> _OutputFilter | None:
    """A fresh filter for a forwarding phase, or None where no pane byte may be sent."""
    modes = _PHASE_MODES.get(phase)
    return None if modes is None else _OutputFilter(private_modes=modes)
