"""Private, offline checks for the Gate 2 native holder evidence contract."""

from dataclasses import dataclass, field
import re


MAX_TEXT = 4096
MAX_TOOL_EVENTS = 1024
HEX_256 = re.compile(r"[0-9a-f]{64}")
TOOL_KINDS = frozenset({"callback", "attempt", "execution", "declaration", "invocation", "effect"})


class Unqualified(Exception):
    """A closed failure with a static, credential-free reason."""


@dataclass(frozen=True)
class AttemptBinding:
    run: str
    boot: str
    source: str
    policy: str
    generation: str
    holder: str
    model: str
    attempt: str


@dataclass(frozen=True)
class FakeReceipt:
    binding: AttemptBinding
    request_digest: str
    response_challenge: str = field(repr=False)


class TextEvidence:
    """Reconcile normalized private events with a receipt from the trusted fake.

    The ACP parser and independently authenticated fake receipt handoff are
    fixture dependencies. These methods have no ACP or fake wire dialect.
    """

    def __init__(self, binding: AttemptBinding, request_digest: str) -> None:
        self._binding = binding
        self._request_digest = request_digest
        self._answer = ""
        self._receipt: FakeReceipt | None = None
        self._terminal = False
        self._failed = False

    def _reject(self, reason: str) -> None:
        self._failed = True
        self._answer = ""
        raise Unqualified(reason)

    def _verify_receipt(self, receipt: FakeReceipt | None) -> FakeReceipt:
        if self._failed or self._terminal:
            self._reject("text evidence is closed")
        if (
            receipt is None
            or receipt.binding != self._binding
            or receipt.request_digest != self._request_digest
            or HEX_256.fullmatch(receipt.response_challenge) is None
            or (self._receipt is not None and receipt != self._receipt)
        ):
            self._reject("missing or mismatched fake receipt")
        return receipt

    def text(self, chunk: str, receipt: FakeReceipt | None) -> None:
        receipt = self._verify_receipt(receipt)
        if not self._answer and not chunk.startswith(receipt.response_challenge):
            self._reject("first text event lacks the complete response challenge")
        expected = receipt.response_challenge + " ok"
        if not chunk or len(chunk) > MAX_TEXT or not expected.startswith(self._answer + chunk):
            self._reject("unexpected fixture text")
        self._answer += chunk
        self._receipt = receipt

    def terminal(self, receipt: FakeReceipt | None) -> None:
        receipt = self._verify_receipt(receipt)
        if self._answer != receipt.response_challenge + " ok":
            self._reject("missing final fixture text")
        self._terminal = True
        self._answer = ""

    def verify_complete(self) -> None:
        if self._failed or not self._terminal:
            raise Unqualified("unsettled text evidence")


@dataclass(frozen=True)
class Watermark:
    binding: AttemptBinding
    source: str
    sequence: int
    complete: bool
    drops: int
    overflow: bool


class ToolEvidence:
    """Reconcile trusted producers after retirement and a bounded drain."""

    def __init__(self, binding: AttemptBinding, sources: frozenset[str]) -> None:
        if not sources or len(sources) > MAX_TOOL_EVENTS:
            raise Unqualified("missing or excessive tool source inventory")
        self._binding = binding
        self._events: dict[str, dict[int, str]] = {source: {} for source in sources}
        self._watermarks: dict[str, int] = {}
        self._failed = False
        self._sealed = False

    def _reject(self, reason: str) -> None:
        self._failed = True
        raise Unqualified(reason)

    def _verify_source(self, binding: AttemptBinding, source: str) -> None:
        if self._failed or self._sealed or binding != self._binding or source not in self._events:
            self._reject("unexpected tool evidence source")

    def event(self, binding: AttemptBinding, source: str, sequence: int, kind: str) -> None:
        self._verify_source(binding, source)
        events = self._events[source]
        if (
            kind not in TOOL_KINDS
            or type(sequence) is not int
            or not 1 <= sequence <= self._watermarks.get(source, MAX_TOOL_EVENTS)
            or sequence in events
            or sum(map(len, self._events.values())) >= MAX_TOOL_EVENTS
        ):
            self._reject("invalid or saturated tool event stream")
        events[sequence] = kind

    def watermark(self, mark: Watermark) -> None:
        self._verify_source(mark.binding, mark.source)
        if (
            mark.source in self._watermarks
            or mark.complete is not True
            or type(mark.drops) is not int
            or mark.drops != 0
            or mark.overflow is not False
            or type(mark.sequence) is not int
            or not max(self._events[mark.source], default=0) <= mark.sequence <= MAX_TOOL_EVENTS
        ):
            self._reject("incomplete or invalid tool watermark")
        self._watermarks[mark.source] = mark.sequence

    def seal(self) -> dict[str, int]:
        if self._failed or self._sealed or self._watermarks.keys() != self._events.keys():
            self._reject("unclosed tool evidence inventory")
        counts = dict.fromkeys(sorted(TOOL_KINDS), 0)
        for source, events in self._events.items():
            if len(events) != self._watermarks[source]:
                self._reject("missing tool event")
            for kind in events.values():
                counts[kind] += 1
        self._sealed = True
        return counts


def verify_tool_free(counts: dict[str, int]) -> None:
    if counts.keys() != TOOL_KINDS or any(type(count) is not int or count != 0 for count in counts.values()):
        raise Unqualified("tool-free evidence is incomplete or nonzero")
