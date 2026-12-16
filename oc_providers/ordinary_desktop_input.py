"""Protected tokenizer for desktop terminal input records, and the qualifying Enter rule.

The manager receives each terminal read as one INPUT record and owns the only tokenizer.
Overflowing a bound, a paste-drain timeout, or ambiguous context ends the session with a
refusal: the tokenizer never returns to NORMAL in the middle of a sequence, so no tail of
a terminal reply or a paste can become a key or an Enter.
"""

from dataclasses import dataclass

from .contracts import ProviderIntegrityError

PREFIX_BOUND = 8
CSI_BOUND = 256
STRING_BOUND = 4 * 1024
PASTE_BOUND = 512
DRAIN_BOUND = 64 * 1024
DRAIN_SECONDS_NS = 2_000_000_000
LONE_ESC_NS = 50_000_000
MAX_INPUT_BYTES = 1024

FLAG_NONE = 0x00
FLAG_SOLO_CR_QUIESCENT = 0x01
FLAG_RESERVED_ESC = 0x02

_ESC = 0x1B
_CANCEL_BYTES = frozenset((0x03, 0x04, 0x1C, 0x1A))
_PASTE_START = b"\x1b[200~"
_PASTE_END = b"\x1b[201~"
_BIDI_CONTROLS = frozenset((0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A)))
_EXCLUDED_SCALARS = _BIDI_CONTROLS.union(range(0x80, 0xA0), (0x2028, 0x2029))
_UTF8_FIRST_RANGES = {0xE0: (0xA0, 0xBF), 0xED: (0x80, 0x9F), 0xF0: (0x90, 0xBF), 0xF4: (0x80, 0x8F)}


class InputRefused(ProviderIntegrityError):
    """The session ends with a refusal. Carries a reason code and never terminal bytes."""

    def __init__(self, reason: str):
        super().__init__("ordinary_desktop_input_refused")
        self.reason = reason


@dataclass(frozen=True, slots=True)
class Key:
    data: bytes


@dataclass(frozen=True, slots=True)
class Paste:
    data: bytes


@dataclass(frozen=True, slots=True)
class Other:
    """A byte the grammar names as no key: other C0 controls and excluded scalars."""

    data: bytes


class _Marker:
    __slots__ = ("_name",)

    def __init__(self, name: str):
        self._name = name

    def __repr__(self) -> str:
        return self._name


ENTER = _Marker("Enter")
CANCEL = _Marker("Cancel")
REPLY = _Marker("Reply")
ESCAPE = _Marker("Escape")


class _State:
    NORMAL = "normal"
    ESC = "esc"
    SS3 = "ss3"
    UTF8 = "utf8"
    CSI = "csi"
    OSC = "osc"
    STRING = "string"  # DCS, APC, PM, SOS
    STRING_ESC = "string-esc"
    PASTE = "paste"
    PASTE_END = "paste-end"
    PASTE_DRAIN = "paste-drain"


def _reply(sequence: bytes) -> bool:
    """Classify a complete CSI sequence that a terminal sends as a report, never as a key."""
    body, final = sequence[2:-1], sequence[-1:]
    prefix = body[:1]
    if final in (b"R", b"n", b"t", b"c"):
        return True
    if final == b"y" and prefix == b"?" and body.endswith(b"$"):
        return True
    if final == b"u" and prefix == b"?":
        return True
    if final in (b"M", b"m") and prefix == b"<":
        return True
    return final in (b"I", b"O") and body == b""


class InputTokenizer:
    """One streaming tokenizer whose state is carried across records and phases."""

    def __init__(self):
        self._state = _State.NORMAL
        self._buffer = bytearray()
        self._need = 0
        self._low, self._high = 0x80, 0xBF
        self._since = 0
        self._drained = 0
        self._paste = bytearray()
        self._string_kind = _State.STRING

    def idle(self) -> bool:
        """NORMAL with an empty prefix buffer: no pending sequence and no pending lone Esc."""
        return self._state == _State.NORMAL and not self._buffer

    def feed(self, data: bytes, now: int) -> list:
        if type(data) is not bytes or type(now) is not int:
            raise InputRefused("input")
        tokens: list = []
        for byte in data:
            self._step(byte, now, tokens)
        return tokens

    def expire(self, now: int) -> list:
        """Resolve a lone Esc after LONE_ESC_NS and enforce the paste-drain deadline."""
        if type(now) is not int:
            raise InputRefused("input")
        escape, drain = self.escape_deadline(), self.drain_deadline()
        if escape is not None and now >= escape:
            self._normal()
            return [ESCAPE]
        if drain is not None and now >= drain:
            raise InputRefused("paste")
        return []

    def escape_deadline(self) -> int | None:
        """The receipt moment plus LONE_ESC_NS while a lone Esc is pending, else None."""
        if self._state == _State.ESC and self._buffer == b"\x1b":
            return self._since + LONE_ESC_NS
        return None

    def drain_deadline(self) -> int | None:
        """When an oversized or nested paste's drain refuses (entry plus DRAIN_SECONDS_NS), else None."""
        if self._state == _State.PASTE_DRAIN:
            return self._since + DRAIN_SECONDS_NS
        return None

    def next_deadline(self) -> int | None:
        """The earliest moment expire() acts: a lone Esc resolves or a paste drain refuses."""
        escape = self.escape_deadline()
        return escape if escape is not None else self.drain_deadline()

    def _normal(self) -> None:
        self._state = _State.NORMAL
        self._buffer.clear()

    def _step(self, byte: int, now: int, tokens: list) -> None:
        handler = {
            _State.NORMAL: self._in_normal, _State.ESC: self._in_escape, _State.SS3: self._in_ss3,
            _State.UTF8: self._in_utf8, _State.CSI: self._in_csi, _State.OSC: self._in_string,
            _State.STRING: self._in_string, _State.STRING_ESC: self._in_string,
            _State.PASTE: self._in_paste, _State.PASTE_END: self._in_paste_end,
            _State.PASTE_DRAIN: self._in_drain,
        }[self._state]
        handler(byte, now, tokens)

    def _in_normal(self, byte: int, now: int, tokens: list) -> None:
        if byte == _ESC:
            self._state, self._since = _State.ESC, now
            self._buffer[:] = b"\x1b"
        elif byte in _CANCEL_BYTES:
            tokens.append(CANCEL)
        elif 0x20 <= byte <= 0x7E or byte in (0x0D, 0x7F):
            tokens.append(Key(bytes((byte,))))  # A CR here is Key(CR); Enter is decided per record.
        elif 0xC2 <= byte <= 0xF4:
            self._state = _State.UTF8
            self._buffer[:] = bytes((byte,))
            self._need = 1 if byte < 0xE0 else 2 if byte < 0xF0 else 3
            self._low, self._high = _UTF8_FIRST_RANGES.get(byte, (0x80, 0xBF))
        else:
            tokens.append(Other(bytes((byte,))))

    def _in_utf8(self, byte: int, now: int, tokens: list) -> None:
        if not self._low <= byte <= self._high:
            raise InputRefused("utf8")
        self._buffer.append(byte)
        self._low, self._high = 0x80, 0xBF
        self._need -= 1
        if self._need:
            return
        scalar = bytes(self._buffer)
        self._normal()
        tokens.append(Other(scalar) if ord(scalar.decode()) in _EXCLUDED_SCALARS else Key(scalar))

    def _in_escape(self, byte: int, now: int, tokens: list) -> None:
        if byte < 0x20 or byte == 0x7F:
            # A second Esc, or a control key, right after Esc: the first Esc stands alone.
            self._normal()
            tokens.append(ESCAPE)
            self._in_normal(byte, now, tokens)
            return
        self._buffer.append(byte)
        if byte == ord("["):
            self._state = _State.CSI
        elif byte == ord("O"):
            self._state = _State.SS3
        elif byte == ord("]"):
            self._state = _State.OSC
            self._buffer.clear()
        elif byte in b"P_^X":
            self._state = _State.STRING
            self._buffer.clear()
        elif byte <= 0x7E:
            key = bytes(self._buffer)
            self._normal()
            tokens.append(Key(key))  # Alt plus a printable key.
        else:
            raise InputRefused("escape")

    def _in_ss3(self, byte: int, now: int, tokens: list) -> None:
        if not 0x40 <= byte <= 0x7E:
            raise InputRefused("ss3")
        self._buffer.append(byte)
        key = bytes(self._buffer)
        self._normal()
        tokens.append(Key(key))

    def _in_csi(self, byte: int, now: int, tokens: list) -> None:
        self._buffer.append(byte)
        if 0x40 <= byte <= 0x7E:
            sequence = bytes(self._buffer)
            self._normal()
            if sequence == _PASTE_START:
                self._state, self._since = _State.PASTE, now
                self._paste.clear()
            elif sequence == _PASTE_END or _reply(sequence):
                tokens.append(REPLY)
            else:
                tokens.append(Key(sequence))
            return
        if not 0x20 <= byte <= 0x3F:
            raise InputRefused("csi")
        if len(self._buffer) - 2 > CSI_BOUND:
            raise InputRefused("bound")

    def _in_string(self, byte: int, now: int, tokens: list) -> None:
        self._drained += 1
        if self._drained > STRING_BOUND:
            raise InputRefused("bound")
        if self._state == _State.STRING_ESC:
            if byte == ord("\\"):
                self._finish_string(tokens)
                return
            self._state = self._string_kind
        if byte == _ESC:
            self._string_kind = self._state
            self._state = _State.STRING_ESC
        elif byte == 0x07 and self._state == _State.OSC:
            self._finish_string(tokens)

    def _finish_string(self, tokens: list) -> None:
        self._drained = 0
        self._normal()
        tokens.append(REPLY)

    def _in_paste(self, byte: int, now: int, tokens: list) -> None:
        if byte == _ESC:
            self._state = _State.PASTE_END
            self._buffer[:] = b"\x1b"
            return
        self._paste.append(byte)
        if len(self._paste) > PASTE_BOUND:
            self._drain(now)

    def _in_paste_end(self, byte: int, now: int, tokens: list) -> None:
        self._buffer.append(byte)
        candidate = bytes(self._buffer)
        if candidate == _PASTE_END:
            body = bytes(self._paste)
            self._paste.clear()
            self._normal()
            if not body:
                raise InputRefused("paste")
            tokens.append(Paste(body))
        elif candidate == _PASTE_START:
            self._drain(now)  # A nested paste is refused after draining.
        elif not (_PASTE_END.startswith(candidate) or _PASTE_START.startswith(candidate)):
            self._paste += candidate  # An escape inside the body is body content.
            self._buffer.clear()
            self._state = _State.PASTE
            if len(self._paste) > PASTE_BOUND:
                self._drain(now)

    def _drain(self, now: int) -> None:
        self._state, self._since = _State.PASTE_DRAIN, now
        self._paste.clear()
        self._buffer.clear()
        self._drained = 0

    def _in_drain(self, byte: int, now: int, tokens: list) -> None:
        self._drained += 1
        if self._drained > DRAIN_BOUND or now - self._since >= DRAIN_SECONDS_NS:
            raise InputRefused("paste")
        self._buffer.append(byte)
        del self._buffer[:-len(_PASTE_END)]
        if self._buffer == _PASTE_END:
            raise InputRefused("paste")  # Drained without spilling; the paste itself still refuses.


class RecordTokenizer:
    """Applies the INPUT record flags, epoch provenance and the Enter rule to one tokenizer."""

    def __init__(self, tokenizer: InputTokenizer | None = None):
        self._tokenizer = InputTokenizer() if tokenizer is None else tokenizer
        self._stale_prefix = False

    def idle(self) -> bool:
        return self._tokenizer.idle() and not self._stale_prefix

    def escape_deadline(self) -> int | None:
        return self._tokenizer.escape_deadline()

    def next_deadline(self) -> int | None:
        return self._tokenizer.next_deadline()

    def feed(self, flags: int, raw: bytes, now: int, *, stale: bool) -> list:
        """Tokenize one INPUT record.

        A stale-epoch record is fed for context only and its tokens are dropped. A token
        begun in a stale record is never completed by fresh input: fresh input arriving while
        that prefix is still open refuses.
        """
        _check_record(flags, raw, now, stale)
        if stale:
            self._tokenizer.feed(raw, now)
            self._stale_prefix = not self._tokenizer.idle()
            return []
        if self._stale_prefix:
            raise InputRefused("stale")
        if flags == FLAG_SOLO_CR_QUIESCENT and self._tokenizer.idle():
            return [ENTER]
        return self._tokenizer.feed(raw, now)

    def expire(self, now: int) -> list:
        """Resolve a pending lone Esc; one begun in a stale record refuses instead."""
        tokens = self._tokenizer.expire(now)
        if tokens and self._stale_prefix:
            raise InputRefused("stale")
        return tokens


def _check_record(flags: int, raw: bytes, now: int, stale: bool) -> None:
    if type(flags) is not int or type(raw) is not bytes or type(now) is not int or type(stale) is not bool:
        raise InputRefused("input")
    if not 1 <= len(raw) <= MAX_INPUT_BYTES:
        raise InputRefused("input")
    if flags == FLAG_SOLO_CR_QUIESCENT:
        if raw != b"\r":
            raise InputRefused("flags")
    elif flags == FLAG_RESERVED_ESC:
        if raw != b"\x1b":
            raise InputRefused("flags")
    elif flags != FLAG_NONE:
        raise InputRefused("flags")
