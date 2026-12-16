"""Route tokenized desktop input by interaction stage for the protected host.

The manager owns the channel, the pane and every effect. This class owns the only
tokenizer, created at F0 and carried through PICKER, stabilization, the composer reset and
COMPOSER, and decides what each INPUT record means in the current stage. It performs no I/O.

Every outcome that ends the session is raised as InputRefused, so a caller that forgets to
handle it still ends the session. After a refusal every further call refuses.
"""

from dataclasses import dataclass

from .ordinary_desktop_input import (
    _EXCLUDED_SCALARS, CANCEL, ENTER, ESCAPE, REPLY, InputRefused, Key, Paste, RecordTokenizer,
)

_MAX_EPOCH = 2 ** 32 - 1
_MAX_PROMPT_BYTES = 512
_BACKSPACE = b"\x7f"


@dataclass(frozen=True, slots=True)
class Forward:
    """Bytes for the stock pane in PICKER, in record order."""

    data: bytes


@dataclass(frozen=True, slots=True)
class PickerEnter:
    """A qualifying picker Enter received at `moment`.

    The manager runs the gesture check. On success it calls begin_stabilization() and
    forwards the one CR; otherwise it forwards the CR as an ordinary key.
    """

    moment: int


@dataclass(frozen=True, slots=True)
class DraftEcho:
    """The composer draft changed; the manager renders an untagged echo frame."""

    draft: bytes


@dataclass(frozen=True, slots=True)
class DraftReady:
    """The draft equals the literal: `edit` returns. `kind` is "replace" or "paste"."""

    kind: str
    moment: int


@dataclass(frozen=True, slots=True)
class ComposerEnter:
    """The qualifying Enter after the tagged draft ACK. The non-reading latch is now set."""

    moment: int


class Stage:
    PICKER = "picker"
    STABILIZATION = "stabilization"
    COMPOSER_RESET = "composer-reset"
    EDIT = "edit"
    DRAFTED = "drafted"  # edit returned; the tagged frame is not sent yet
    DRAFT_SENT = "draft-sent"  # tagged frame sent, its ACK not yet received
    ENTER = "enter"  # after the tagged ACK
    LATCHED = "latched"  # Enter accepted: no further inbound record is accepted
    CLOSED = "closed"


_PHASE = {
    Stage.PICKER: "picker", Stage.STABILIZATION: "stabilization", Stage.COMPOSER_RESET: "stabilization",
    Stage.EDIT: "composer", Stage.DRAFTED: "composer", Stage.DRAFT_SENT: "composer",
    Stage.ENTER: "composer", Stage.LATCHED: "latched",
}


def _require(condition: bool, reason: str) -> None:
    if not condition:
        raise InputRefused(reason)


def _picker_paste(body: bytes) -> bytes:
    """Pasted text only. Every control, invalid byte and excluded scalar becomes one space, so a
    paste can never carry a key, a gesture or a sequence to the stock pane."""
    text = body.decode("utf-8", errors="replace")
    return "".join(" " if _paste_blank(ord(char)) else char for char in text).encode("utf-8")


def _paste_blank(scalar: int) -> bool:
    return scalar < 0x20 or scalar == 0x7F or scalar == 0xFFFD or scalar in _EXCLUDED_SCALARS


class _ForegroundInteraction:
    def __init__(self, *, epoch: int, prompt: bytes, floor: int):
        _require(type(epoch) is int and 0 < epoch <= _MAX_EPOCH, "epoch")
        _require(type(prompt) is bytes and 0 < len(prompt) <= _MAX_PROMPT_BYTES
                 and all(0x20 <= byte <= 0x7E for byte in prompt), "prompt")
        _require(type(floor) is int and floor >= 0, "clock")
        self._records = RecordTokenizer()
        self._epoch = epoch
        self._prompt = prompt
        self._last = floor
        self._stage = Stage.PICKER
        self._draft = bytearray()

    @property
    def stage(self) -> str:
        return self._stage

    def idle(self) -> bool:
        return self._stage != Stage.CLOSED and self._records.idle()

    def escape_deadline(self) -> int | None:
        """When a pending lone Esc resolves."""
        return None if self._stage == Stage.CLOSED else self._records.escape_deadline()

    def next_deadline(self) -> int | None:
        """When on_expiry next acts: a lone Esc resolves, or a paste drain refuses. The manager's
        poll wakes for it, bounded by the earlier applicable phase deadline."""
        return None if self._stage == Stage.CLOSED else self._records.next_deadline()

    def on_input(self, epoch: int, flags: int, raw: bytes, moment: int) -> tuple:
        """Handle one INPUT record received at `moment`, a strictly advancing BOOTTIME sample.

        Any older epoch (the startup reset's epoch 0 included) is stale: fed for context only."""
        with self._guard():
            _require(self._stage != Stage.LATCHED, "latched")
            self._advance(moment)
            _require(type(epoch) is int and 0 <= epoch <= self._epoch, "epoch")
            stale = epoch != self._epoch
            tokens = self._records.feed(flags, raw, moment, stale=stale)
            return self._route(tokens, moment)

    def on_expiry(self, now: int) -> tuple:
        """Resolve a pending lone Esc. Call only after every readable record was fed and the
        manager found no disconnect, so a continuation and a disconnect both win.

        A pending Esc always resolves in the phase it arrived in: every stage change that
        changes routing requires an idle tokenizer, and refuses while an Esc is pending.
        """
        with self._guard():
            self._advance(now)
            return self._route(self._records.expire(now), now)

    def begin_stabilization(self) -> None:
        with self._guard():
            _require(self._stage == Stage.PICKER and self._records.idle(), "stage")
            self._stage = Stage.STABILIZATION

    def begin_composer_reset(self) -> None:
        with self._guard():
            _require(self._stage == Stage.STABILIZATION, "stage")
            self._stage = Stage.COMPOSER_RESET

    def begin_composer(self, epoch: int) -> None:
        """Before PHASE(COMPOSER) is sent: the tokenizer must be idle, with nothing pending."""
        with self._guard():
            _require(self._stage == Stage.COMPOSER_RESET, "stage")
            _require(type(epoch) is int and self._epoch < epoch <= _MAX_EPOCH, "epoch")
            _require(self._records.idle(), "pending")
            self._epoch = epoch
            self._stage = Stage.EDIT

    def draft_frame_sent(self) -> None:
        """Before the tagged show_draft frame is sent: the tokenizer must be idle."""
        with self._guard():
            _require(self._stage == Stage.DRAFTED, "stage")
            _require(self._records.idle(), "pending")
            self._stage = Stage.DRAFT_SENT

    def draft_acked(self) -> None:
        """At the tagged frame's RENDER_ACK, in record order: the tokenizer must still be idle."""
        with self._guard():
            _require(self._stage == Stage.DRAFT_SENT, "stage")
            _require(self._records.idle(), "pending")
            self._stage = Stage.ENTER

    def close(self) -> None:
        self._stage = Stage.CLOSED

    def _guard(self):
        return _Guard(self)

    def _advance(self, moment: int) -> None:
        _require(type(moment) is int and moment > self._last, "clock")
        self._last = moment

    def _route(self, tokens: list, moment: int) -> tuple:
        actions: list = []
        for token in tokens:
            if token is CANCEL:
                raise InputRefused("cancel")
            if token is REPLY:
                continue  # Terminal reports are never forwarded and never gestures.
            phase = _PHASE[self._stage]
            if phase == "picker":
                self._picker(token, moment, actions)
            elif phase == "composer":
                self._composer(token, moment, actions)
            # Stabilization and the composer reset drop every other token.
        return _coalesce(actions)

    def _picker(self, token, moment: int, actions: list) -> None:
        if token is ENTER:
            actions.append(PickerEnter(moment))
        elif token is ESCAPE:
            actions.append(Forward(b"\x1b"))  # So stock can close its dialog.
        elif type(token) is Key:
            actions.append(Forward(token.data))
        elif type(token) is Paste:
            actions.append(Forward(_picker_paste(token.data)))
        # Other: control bytes and excluded scalars are never forwarded.

    def _composer(self, token, moment: int, actions: list) -> None:
        if token is ESCAPE:
            raise InputRefused("cancel")
        if self._stage == Stage.EDIT:
            self._edit(token, moment, actions)
        elif self._stage == Stage.ENTER:
            _require(token is ENTER, "composer")
            self._stage = Stage.LATCHED
            actions.append(ComposerEnter(moment))
        else:
            # After edit returned and before the tagged ACK: a qualifying CR is discarded,
            # never buffered or counted; any other token refuses.
            _require(token is ENTER, "composer")

    def _edit(self, token, moment: int, actions: list) -> None:
        if token is ENTER:
            return  # Discarded: the draft is not acknowledged.
        if type(token) is Paste:
            _require(not self._draft and token.data == self._prompt, "composer")
            self._draft += token.data
            self._stage = Stage.DRAFTED
            actions.append(DraftReady("paste", moment))
            return
        _require(type(token) is Key, "composer")
        if token.data == _BACKSPACE:
            if self._draft:
                del self._draft[-1]
                actions.append(DraftEcho(bytes(self._draft)))
            return
        _require(self._prompt.startswith(bytes(self._draft) + token.data), "composer")
        self._draft += token.data
        if self._draft == self._prompt:
            self._stage = Stage.DRAFTED
            actions.append(DraftReady("replace", moment))
        else:
            actions.append(DraftEcho(bytes(self._draft)))


def _coalesce(actions: list) -> tuple:
    """Merge adjacent forwards and keep only the newest echo. An echo just before DraftReady is
    dropped: the tagged draft frame redraws the whole draft."""
    merged: list = []
    for action in actions:
        previous = merged[-1] if merged else None
        if type(action) is Forward and type(previous) is Forward:
            merged[-1] = Forward(previous.data + action.data)
        elif type(action) in (DraftEcho, DraftReady) and type(previous) is DraftEcho:
            merged[-1] = action
        else:
            merged.append(action)
    return tuple(merged)


class _Guard:
    """Closes the interaction on any refusal or unexpected error, then re-raises."""

    __slots__ = ("_owner",)

    def __init__(self, owner: _ForegroundInteraction):
        self._owner = owner

    def __enter__(self) -> None:
        _require(self._owner._stage != Stage.CLOSED, "closed")

    def __exit__(self, kind, value, trace) -> bool:
        if kind is not None:
            self._owner.close()
        return False
