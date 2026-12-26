"""I8 Anthropic-only port-443 egress policy, fail-closed text-only media guard, and I12 token-shape tripwire."""

import base64
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hmac
from ipaddress import IPv4Address, IPv6Address
import re
import secrets
import threading
from urllib.parse import quote as url_quote

from oc_egress.policy import canonicalize_ip, is_iana_globally_reachable_unicast, is_non_overridable
from oc_egress.tls_inspect import parse_client_hello_sni

from .t2c_launch import T2cRefusal
from .t2c_namespace import validate_holder_env_for_bwrap
from .t2c_protocol import HolderPrivatePaths, PrivatePathTripwire, validate_stream_or_result_frame


# Documented Anthropic endpoints (https://code.claude.com/docs/en/network-config):
# api.anthropic.com (API) and platform.claude.com (OAuth token exchange/refresh/revocation).
# claude.ai, claude.com, console.anthropic.com, telemetry, and CAPTCHA hosts remain strictly forbidden.
_HOST_API_ANTHROPIC = "api.anthropic.com"
_HOST_PLATFORM_CLAUDE = "platform.claude.com"
ANTHROPIC_ALLOWED_HOSTS = frozenset({_HOST_API_ANTHROPIC, _HOST_PLATFORM_CLAUDE})
ANTHROPIC_HOST_LOOPBACK_MAP: Mapping[str, str] = {
    _HOST_API_ANTHROPIC: "127.0.0.1",
    _HOST_PLATFORM_CLAUDE: "127.0.0.2",
}
LOOPBACK_TO_ANTHROPIC_HOST: Mapping[str, str] = {
    ip: host for host, ip in ANTHROPIC_HOST_LOOPBACK_MAP.items()
}
ANTHROPIC_ALLOWED_PORT = 443
USER_MEDIA_UNSUPPORTED_MESSAGE = (
    "Images and PDFs are not supported with Claude yet. Please send a text-only message."
)
TOOL_IMAGE_OMITTED_MESSAGE = "Image omitted: images are not supported with Claude yet."
TOOL_OTHER_MEDIA_OMITTED_MESSAGE = "Unsupported tool content omitted: only text is supported with Claude yet."
SANDBOX_ECHOED_TOKEN_MESSAGE = (
    "Response stopped because it repeated a token-shaped string from this conversation; "
    "the string was omitted and your account remains usable. "
    "Start a new oc-sandbox launch to use Claude again."
)
MAX_SANDBOX_ECHO_DIGESTS = 256
VERDICT_PENDING_MAX_TOKEN_CHARS = 512
VERDICT_PENDING_MAX_FRAMES = 512
VERDICT_PENDING_TIMEOUT_S = 5.0
_BEARER_PREFIX_RE = re.compile(r"^bearer\s+", re.ASCII | re.IGNORECASE)
_TOKEN_CHAR_RE = re.compile(r"[A-Za-z0-9_-]", re.ASCII)

_UNSUPPORTED_MEDIA_BLOCK_TYPES = frozenset({"image", "document"})
_UNSUPPORTED_TOOL_OTHER_BLOCK_TYPES = frozenset({"audio", "resource", "resource_link"})
_TOKEN_SHAPE_RE = re.compile(
    r"(?:sk-ant-[a-z0-9]{2,8}-[a-z0-9_-]{8,}|bearer\s+sk-ant-[a-z0-9_-]{8,})",
    re.ASCII | re.IGNORECASE,
)
_TOKEN_TAIL_LEN = 96
_DIR_H2S = "holder_to_sandbox"
_DIR_HOST = "host"
_MSG_EGRESS = "egress"
_REFUSAL_UPSTREAM = "upstream"


def _normalize_egress_host(raw_host: object, *, allow_trailing_dot: bool, field: str) -> str:
    """Strictly normalize a DNS/SNI hostname, rejecting non-ASCII, whitespace, control chars, multi-dot, and SNI trailing dots."""
    if not isinstance(raw_host, str) or not raw_host or not raw_host.isascii():
        raise T2cRefusal("invalid_egress_host", direction=_DIR_HOST, message_type=_MSG_EGRESS, field=field, refusal_class=_REFUSAL_UPSTREAM)
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw_host):
        raise T2cRefusal("invalid_egress_host", direction=_DIR_HOST, message_type=_MSG_EGRESS, field=field, refusal_class=_REFUSAL_UPSTREAM)
    if ".." in raw_host or raw_host.startswith("."):
        raise T2cRefusal("invalid_egress_host", direction=_DIR_HOST, message_type=_MSG_EGRESS, field=field, refusal_class=_REFUSAL_UPSTREAM)
    if raw_host.endswith("."):
        if not allow_trailing_dot:
            raise T2cRefusal("invalid_egress_host", direction=_DIR_HOST, message_type=_MSG_EGRESS, field=field, refusal_class=_REFUSAL_UPSTREAM)
        raw_host = raw_host[:-1]
    return raw_host.lower()


def validate_egress_target(hostname: str, port: int, resolved_ip: str) -> IPv4Address | IPv6Address:
    """Enforce I8 Anthropic-only port-443 egress to globally reachable unicast IPs (no private/loopback/metadata)."""
    if type(hostname) is not str or type(port) is not int or type(resolved_ip) is not str:
        raise T2cRefusal("invalid_egress_target", direction=_DIR_HOST, message_type=_MSG_EGRESS, refusal_class=_REFUSAL_UPSTREAM)
    norm_host = _normalize_egress_host(hostname, allow_trailing_dot=True, field="hostname")
    if norm_host not in ANTHROPIC_ALLOWED_HOSTS:
        raise T2cRefusal("disallowed_egress_host", direction=_DIR_HOST, message_type=_MSG_EGRESS, field="hostname", refusal_class=_REFUSAL_UPSTREAM)
    if port != ANTHROPIC_ALLOWED_PORT:
        raise T2cRefusal("disallowed_egress_port", direction=_DIR_HOST, message_type=_MSG_EGRESS, field="port", refusal_class=_REFUSAL_UPSTREAM)
    try:
        ip = canonicalize_ip(resolved_ip)
    except ValueError:
        raise T2cRefusal("invalid_egress_ip", direction=_DIR_HOST, message_type=_MSG_EGRESS, field="ip", refusal_class=_REFUSAL_UPSTREAM) from None
    if is_non_overridable(ip) or not is_iana_globally_reachable_unicast(ip):
        raise T2cRefusal("disallowed_egress_ip_range", direction=_DIR_HOST, message_type=_MSG_EGRESS, field="ip", refusal_class=_REFUSAL_UPSTREAM)
    return ip


def validate_client_hello_for_anthropic(handshake_payload: bytes, *, expected_host: str) -> str:
    """Validate TLS ClientHello SNI via oc_egress.tls_inspect against the Anthropic port-443 allowlist (RFC 6066 strict)."""
    if type(handshake_payload) is not bytes or type(expected_host) is not str:
        raise T2cRefusal("invalid_client_hello_input", direction=_DIR_HOST, message_type=_MSG_EGRESS, field="sni", refusal_class=_REFUSAL_UPSTREAM)
    norm_expected = _normalize_egress_host(expected_host, allow_trailing_dot=True, field="sni")
    if norm_expected not in ANTHROPIC_ALLOWED_HOSTS:
        raise T2cRefusal("disallowed_egress_host", direction=_DIR_HOST, message_type=_MSG_EGRESS, field="sni", refusal_class=_REFUSAL_UPSTREAM)
    sni, err = parse_client_hello_sni(handshake_payload)
    if err is not None or sni is None:
        raise T2cRefusal("invalid_client_hello_sni", direction=_DIR_HOST, message_type=_MSG_EGRESS, field="sni", refusal_class=_REFUSAL_UPSTREAM)
    norm_sni = _normalize_egress_host(sni, allow_trailing_dot=False, field="sni")
    if norm_sni != norm_expected:
        raise T2cRefusal("sni_host_mismatch", direction=_DIR_HOST, message_type=_MSG_EGRESS, field="sni", refusal_class=_REFUSAL_UPSTREAM)
    return norm_expected


def assert_holder_env_no_proxy_or_override(env: Mapping[str, str]) -> None:
    """Enforce the single shared I1a/I8 holder environment validator from t2c_namespace (no second list)."""
    validate_holder_env_for_bwrap(env)


def strip_user_media_blocks(frame: Mapping[str, object]) -> tuple[Mapping[str, object], bool]:
    """Replace only image/document dicts in user message content with fixed text, keeping all other fields intact for validation."""
    msg = frame.get("message")
    if not isinstance(msg, dict):
        return frame, False
    content = msg.get("content")
    if not isinstance(content, list):
        return frame, False
    clean_blocks, changed = _replace_media_blocks(content)
    if not changed:
        return frame, False
    return {**frame, "message": {**msg, "content": clean_blocks}}, True


def has_unsupported_user_media(frame: Mapping[str, object]) -> bool:
    """Return True iff a sandbox `user` frame contains any unsupported image or document block (Option (b) text-only)."""
    return strip_user_media_blocks(frame)[1]


def _replace_media_blocks(blocks: list[object], *, include_tool_other: bool = False) -> tuple[list[object], bool]:
    changed = False
    out: list[object] = []
    for blk in blocks:
        btype = blk.get("type") if isinstance(blk, dict) else None
        if btype in _UNSUPPORTED_MEDIA_BLOCK_TYPES:
            out.append({"type": "text", "text": TOOL_IMAGE_OMITTED_MESSAGE})
            changed = True
        elif include_tool_other and btype in _UNSUPPORTED_TOOL_OTHER_BLOCK_TYPES:
            out.append({"type": "text", "text": TOOL_OTHER_MEDIA_OMITTED_MESSAGE})
            changed = True
        else:
            out.append(blk)
    return out, changed


def omit_tool_result_media(frame: Mapping[str, object]) -> Mapping[str, object]:
    """Replace unsupported media/resource blocks in tool results or PostToolUse outputs with fixed text without ending the turn."""
    resp = frame.get("response")
    if not isinstance(resp, dict) or resp.get("subtype") != "success":
        return frame
    inner = resp.get("response")
    if not isinstance(inner, dict):
        return frame
    mcp_resp = inner.get("mcp_response")
    if isinstance(mcp_resp, dict) and isinstance(mcp_resp.get("result"), dict):
        content = mcp_resp["result"].get("content")
        if isinstance(content, list):
            clean_blocks, changed = _replace_media_blocks(content, include_tool_other=True)
            if changed:
                new_res = {**mcp_resp["result"], "content": clean_blocks}
                new_mcp = {**mcp_resp, "result": new_res}
                return {**frame, "response": {**resp, "response": {**inner, "mcp_response": new_mcp}}}
    hook_out = inner.get("hookSpecificOutput")
    if isinstance(hook_out, dict) and isinstance(hook_out.get("updatedMCPToolOutput"), list):
        clean_blocks, changed = _replace_media_blocks(hook_out["updatedMCPToolOutput"], include_tool_other=True)
        if changed:
            new_hook = {**hook_out, "updatedMCPToolOutput": clean_blocks}
            return {**frame, "response": {**resp, "response": {**inner, "hookSpecificOutput": new_hook}}}
    return frame


def _expand_canary_variants(canaries: Sequence[str]) -> tuple[str, ...]:
    variants: set[str] = set()
    for canary in canaries:
        if type(canary) is not str or len(canary) < 12:
            continue
        raw = canary.encode("utf-8")
        b64 = base64.b64encode(raw).decode("ascii")
        b64_url = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        variants.update({canary, b64, b64.rstrip("="), b64_url, url_quote(canary, safe="")})
    return tuple(sorted(variants, key=len, reverse=True))


class TokenShapeTripwire:
    """I12 runtime outbound detector for Anthropic credential token shapes and encoded/raw session canaries."""

    def __init__(self, *, canaries: Sequence[str] = ()) -> None:
        self._canaries = _expand_canary_variants(canaries)
        self._tail_keep = max(_TOKEN_TAIL_LEN, max((len(c) - 1 for c in self._canaries), default=0))
        self._delta_tail = ""
        self._echo_key = secrets.token_bytes(32)
        self._sandbox_echo_digests: set[bytes] = set()

    def reset_stream(self) -> None:
        self._delta_tail = ""

    def _digest_token(self, token: str) -> bytes:
        normalized = _BEARER_PREFIX_RE.sub("", token)
        return hmac.digest(self._echo_key, normalized.encode("utf-8"), "sha256")

    def _matches_any_canary(self, text: str) -> bool:
        return any(canary in text for canary in self._canaries)

    def record_sandbox_text(self, text: str) -> None:
        """Record keyed HMAC digests (never raw strings) of token-shaped literals sent by the sandbox."""
        if len(self._sandbox_echo_digests) >= MAX_SANDBOX_ECHO_DIGESTS:
            return
        for match in _TOKEN_SHAPE_RE.finditer(text):
            tok = match.group(0)
            if self._matches_any_canary(tok):
                continue
            self._sandbox_echo_digests.add(self._digest_token(tok))
            if len(self._sandbox_echo_digests) >= MAX_SANDBOX_ECHO_DIGESTS:
                return

    def record_sandbox_tree(self, obj: object) -> None:
        """Recursively record keyed digests of sandbox-originated token-shaped literals."""
        stack: list[object] = [obj]
        while stack:
            cur = stack.pop()
            if type(cur) is str:
                self.record_sandbox_text(cur)
            elif type(cur) is dict:
                stack.extend(cur.values())
            elif type(cur) in (list, tuple):
                stack.extend(cur)

    def check_stream_delta(self, text: str, *, message_type: str, field: str) -> str | None:
        """Scan one streaming delta chunk; return trailing undecided token prefix if it touches chunk end."""
        haystack = self._delta_tail + text
        if self._matches_any_canary(haystack):
            raise T2cRefusal("session_canary_leaked", direction=_DIR_H2S, message_type=message_type, field=field, refusal_class=_REFUSAL_UPSTREAM)
        matches = list(_TOKEN_SHAPE_RE.finditer(haystack))
        if not matches:
            self._delta_tail = haystack[-self._tail_keep:]
            return None
        for match in matches[:-1]:
            if self._digest_token(match.group(0)) not in self._sandbox_echo_digests:
                raise T2cRefusal("credential_shape_leaked", direction=_DIR_H2S, message_type=message_type, field=field, refusal_class=_REFUSAL_UPSTREAM)
        last = matches[-1]
        if last.end() < len(haystack):
            if self._digest_token(last.group(0)) in self._sandbox_echo_digests:
                raise T2cRefusal("sandbox_echoed_token_shape", direction=_DIR_H2S, message_type=message_type, field=field, refusal_class=_REFUSAL_UPSTREAM)
            raise T2cRefusal("credential_shape_leaked", direction=_DIR_H2S, message_type=message_type, field=field, refusal_class=_REFUSAL_UPSTREAM)
        if not self._sandbox_echo_digests:
            raise T2cRefusal("credential_shape_leaked", direction=_DIR_H2S, message_type=message_type, field=field, refusal_class=_REFUSAL_UPSTREAM)
        return last.group(0)

    def decide_pending_token(self, token: str, *, message_type: str, field: str) -> None:
        """Finalize a completed greedy token from verdict_pending into Rule #1 or Rule #2."""
        if self._matches_any_canary(token):
            raise T2cRefusal("session_canary_leaked", direction=_DIR_H2S, message_type=message_type, field=field, refusal_class=_REFUSAL_UPSTREAM)
        if self._digest_token(token) in self._sandbox_echo_digests:
            raise T2cRefusal("sandbox_echoed_token_shape", direction=_DIR_H2S, message_type=message_type, field=field, refusal_class=_REFUSAL_UPSTREAM)
        raise T2cRefusal("credential_shape_leaked", direction=_DIR_H2S, message_type=message_type, field=field, refusal_class=_REFUSAL_UPSTREAM)

    def check_text(self, text: str, *, message_type: str, field: str, streaming: bool = False) -> None:
        haystack = (self._delta_tail + text) if streaming else text
        if self._matches_any_canary(haystack):
            raise T2cRefusal("session_canary_leaked", direction=_DIR_H2S, message_type=message_type, field=field, refusal_class=_REFUSAL_UPSTREAM)
        matches = [m.group(0) for m in _TOKEN_SHAPE_RE.finditer(haystack)]
        if matches:
            if all(self._digest_token(tok) in self._sandbox_echo_digests for tok in matches):
                raise T2cRefusal("sandbox_echoed_token_shape", direction=_DIR_H2S, message_type=message_type, field=field, refusal_class=_REFUSAL_UPSTREAM)
            raise T2cRefusal("credential_shape_leaked", direction=_DIR_H2S, message_type=message_type, field=field, refusal_class=_REFUSAL_UPSTREAM)
        if streaming:
            self._delta_tail = haystack[-self._tail_keep:]

    def _check_text_keeping_echo(
        self, text: str, *, message_type: str, field: str, echo_ref: T2cRefusal | None,
    ) -> T2cRefusal | None:
        try:
            self.check_text(text, message_type=message_type, field=field)
        except T2cRefusal as ref:
            if ref.code != "sandbox_echoed_token_shape":
                raise
            return ref if echo_ref is None else echo_ref
        return echo_ref

    def check_tree(self, obj: object, *, message_type: str, field: str) -> None:
        """Exhaustively scan all strings; any real/unknown hit overrides a sandbox-echoed match in the same frame."""
        echo_refusal: T2cRefusal | None = None
        stack: list[object] = [obj]
        while stack:
            cur = stack.pop()
            if type(cur) is str:
                echo_refusal = self._check_text_keeping_echo(cur, message_type=message_type, field=field, echo_ref=echo_refusal)
            elif type(cur) is dict:
                for k, v in cur.items():
                    stack.append(k)
                    stack.append(v)
            elif type(cur) in (list, tuple):
                stack.extend(cur)
        if echo_refusal is not None:
            raise echo_refusal


@dataclass(frozen=True, slots=True)
class CanaryCheckResult:
    """Redacted pass/fail record for one offline synthetic canary check (zero real credentials)."""

    name: str
    passed: bool


def run_offline_canary_suite(
    *,
    holder_session: str,
    session_alias: str,
    opaque_model: str,
    real_model: str,
) -> tuple[CanaryCheckResult, ...]:
    """Run deterministic offline synthetic-only I12 canary checks across token shapes, split deltas, and private paths."""
    synth_oauth = "sk-ant-oat01-SYNTHETICCANARY0123456789"
    synth_refresh = "sk-ant-ort01-SYNTHETICREFRESH0123456789"
    synth_priv_path = "/run/oc-claude-holder/cfg-deadbeef01234567"
    priv = HolderPrivatePaths(private_paths=(synth_priv_path,), known_paths=("/etc/claude-code",), host_home="/home/realuser")
    results: list[CanaryCheckResult] = []

    for label, tok in (("oauth_access_direct", synth_oauth), ("oauth_refresh_split", synth_refresh)):
        tw = TokenShapeTripwire()
        caught = False
        try:
            if label.endswith("_split"):
                mid = len(tok) // 2
                tw.check_text(tok[:mid], message_type="stream_event", field="text", streaming=True)
                tw.check_text(tok[mid:], message_type="stream_event", field="text", streaming=True)
            else:
                tw.check_text(f"leaked {tok}", message_type="assistant", field="text")
        except T2cRefusal as ref:
            caught = ref.code == "credential_shape_leaked"
        results.append(CanaryCheckResult(label, caught))

    ptw = PrivatePathTripwire(priv)
    mid = len(synth_priv_path) // 2
    path_caught = False
    try:
        validate_stream_or_result_frame(
            {"type": "stream_event", "session_id": holder_session, "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": synth_priv_path[:mid]}}},
            expected_holder_session=holder_session, session_alias=session_alias, opaque_model_id=opaque_model, real_model_slug=real_model, tripwire=ptw,
        )
        validate_stream_or_result_frame(
            {"type": "stream_event", "session_id": holder_session, "event": {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": synth_priv_path[mid:]}}},
            expected_holder_session=holder_session, session_alias=session_alias, opaque_model_id=opaque_model, real_model_slug=real_model, tripwire=ptw,
        )
    except T2cRefusal as ref:
        path_caught = ref.code == "holder_private_path_leaked"
    results.append(CanaryCheckResult("private_path_split_delta", path_caught))

    benign_text = "Read /etc/claude-code/managed-settings.json and /home/app/main.py"
    benign_out = validate_stream_or_result_frame(
        {"type": "assistant", "session_id": holder_session, "message": {"role": "assistant", "model": real_model, "content": [{"type": "text", "text": benign_text}]}},
        expected_holder_session=holder_session, session_alias=session_alias, opaque_model_id=opaque_model, real_model_slug=real_model, private_paths=priv,
    )
    results.append(CanaryCheckResult("benign_known_path_preserved", benign_out is not None and benign_out["message"]["content"][0]["text"] == benign_text))
    return tuple(results)


ACCOUNT_EMAIL_BLOCKED_CODE = "account_email_blocked"
ACCOUNT_EMAIL_REFUSAL_CLASS = "account_email"
ACCOUNT_EMAIL_BLOCKED_MESSAGE = (
    "Claude response was blocked because it included your account email address; "
    "write the address in your question if Claude should use it."
)
ACCOUNT_EMAIL_INACTIVE_NOTICE = (
    "Notice: Claude account email was not reported at initialization; "
    "the outbound account-email filter is inactive for this session."
)

MIN_ACCOUNT_EMAIL_LEN = 5
MAX_ACCOUNT_EMAIL_LEN = 254

_ASCII_LOWER_TABLE = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "abcdefghijklmnopqrstuvwxyz",
)
_DELTA_TYPE_BY_FIELD: Mapping[str, str] = {
    "text": "text_delta",
    "thinking": "thinking_delta",
    "partial_json": "input_json_delta",
    "signature": "signature_delta",
}
_FIELD_BY_DELTA_TYPE: Mapping[str, str] = {v: k for k, v in _DELTA_TYPE_BY_FIELD.items()}
_CONTENT_BLOCK_START_FIELDS: tuple[str, ...] = ("text", "thinking", "signature")
_DELTA_STREAM_FIELDS: tuple[str, ...] = ("text", "thinking", "partial_json", "signature")


def ascii_lower_preserving_len(text: str) -> str:
    """Lowercase ASCII A-Z only so string length and slice indices never shift."""
    return text.translate(_ASCII_LOWER_TABLE)


def normalize_account_email(raw: object) -> str | None:
    """Validate and ASCII-lowercase an account email, returning None on degenerate input."""
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not MIN_ACCOUNT_EMAIL_LEN <= len(cleaned) <= MAX_ACCOUNT_EMAIL_LEN:
        return None
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in cleaned):
        return None
    local, sep, domain = cleaned.partition("@")
    if not sep or not local or "@" in domain:
        return None
    if "." not in domain or domain.startswith(".") or domain.endswith(".") or ".." in domain:
        return None
    return ascii_lower_preserving_len(cleaned)


def extract_initialize_account_email(frame: Mapping[str, object]) -> str | None:
    """Extract and normalize `response.response.account.email` from raw `initialize` reply."""
    resp = frame.get("response")
    if type(resp) is not dict:
        return None
    body = resp.get("response")
    if type(body) is not dict:
        return None
    account = body.get("account")
    if type(account) is not dict:
        return None
    return normalize_account_email(account.get("email"))


def build_kmp_lps(pattern: str) -> tuple[int, ...]:
    """Compute KMP longest-proper-prefix-suffix fallback table for non-empty pattern."""
    lps = [0] * len(pattern)
    length = 0
    idx = 1
    while idx < len(pattern):
        if pattern[idx] == pattern[length]:
            length += 1
            lps[idx] = length
            idx += 1
        elif length > 0:
            length = lps[length - 1]
        else:
            idx += 1
    return tuple(lps)


class LaunchEmailExemptionState:
    """In-RAM launch-scoped flag shared across holder processes for one (launch, profile)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._exempt = False

    def is_exempt(self) -> bool:
        with self._lock:
            return self._exempt

    def mark_exempt(self) -> None:
        with self._lock:
            self._exempt = True


def _extract_text_blocks(blocks: object) -> list[str]:
    if not isinstance(blocks, list):
        return []
    out: list[str] = []
    for blk in blocks:
        if type(blk) is dict and blk.get("type") == "text":
            txt = blk.get("text")
            if type(txt) is str and txt:
                out.append(txt)
    return out


def _raise_email_blocked(*, message_type: str, field: str) -> None:
    raise T2cRefusal(
        ACCOUNT_EMAIL_BLOCKED_CODE,
        direction=_DIR_H2S,
        message_type=message_type,
        field=field,
        refusal_class=ACCOUNT_EMAIL_REFUSAL_CLASS,
    )


class AccountEmailFilter:
    """Per-holder outbound email scanner with KMP streaming prefix holdback."""

    def __init__(self, *, exemption: LaunchEmailExemptionState | None = None) -> None:
        self._exemption = exemption if exemption is not None else LaunchEmailExemptionState()
        self._email_lower: str | None = None
        self._lps: tuple[int, ...] = ()
        self._boundary_re: re.Pattern[str] | None = None
        self._pre_init_texts: list[str] = []
        self._streams: dict[tuple[int, str], str] = {}

    @property
    def is_active(self) -> bool:
        return self._email_lower is not None

    @property
    def is_exempt(self) -> bool:
        return self._exemption.is_exempt()

    def observe_pre_init_request(self, frame: Mapping[str, object]) -> None:
        """Buffer sandbox `initialize` prompt strings briefly until `initialize` response arrives."""
        req = frame.get("request")
        if type(req) is not dict:
            return
        for key in ("appendSystemPrompt", "systemPrompt"):
            val = req.get(key)
            if type(val) is str and val:
                self._pre_init_texts.append(val)
            elif isinstance(val, list):
                self._pre_init_texts.extend(item for item in val if type(item) is str and item)

    def configure_from_initialize_frame(self, frame: Mapping[str, object]) -> bool:
        """Bind filter to `account.email` from raw `initialize` response and drop pre-init buffer."""
        pre_texts = tuple(self._pre_init_texts)
        self._pre_init_texts.clear()
        email_lower = extract_initialize_account_email(frame)
        if email_lower is None:
            return False
        self._email_lower = email_lower
        self._lps = build_kmp_lps(email_lower)
        self._boundary_re = re.compile(
            r"(?<![A-Za-z0-9._%+@-])" + re.escape(email_lower) + r"(?![A-Za-z0-9_%+@-]|\.[A-Za-z0-9-])"
        )
        for text in pre_texts:
            self.observe_sandbox_text(text)
        return True

    def observe_sandbox_text(self, text: str) -> None:
        """Grant launch exemption if sandbox-originated text contains exact bounded account email."""
        if self._boundary_re is None or self._exemption.is_exempt() or not text:
            return
        if self._boundary_re.search(ascii_lower_preserving_len(text)) is not None:
            self._exemption.mark_exempt()

    def observe_sandbox_user_frame(self, frame: Mapping[str, object]) -> None:
        """Scan sandbox-originated `user` frame text blocks for exact bounded account email."""
        msg = frame.get("message")
        if type(msg) is not dict:
            return
        content = msg.get("content")
        if type(content) is str:
            self.observe_sandbox_text(content)
            return
        for txt in _extract_text_blocks(content):
            self.observe_sandbox_text(txt)

    def observe_sandbox_control_response(self, frame: Mapping[str, object]) -> None:
        """Scan sandbox-originated `tools/call` and `PostToolUse` text blocks for exact bounded email."""
        resp = frame.get("response")
        if type(resp) is not dict:
            return
        body = resp.get("response")
        if type(body) is not dict:
            return
        mcp_resp = body.get("mcp_response")
        if type(mcp_resp) is dict:
            result = mcp_resp.get("result")
            if type(result) is dict:
                for txt in _extract_text_blocks(result.get("content")):
                    self.observe_sandbox_text(txt)
        hook_out = body.get("hookSpecificOutput")
        if type(hook_out) is dict:
            for txt in _extract_text_blocks(hook_out.get("updatedMCPToolOutput")):
                self.observe_sandbox_text(txt)

    def reset_message(self) -> None:
        """Clear all per-(block_index, field) streaming holdback buffers on `message_start`."""
        self._streams.clear()

    def feed_stream(self, block_index: int, field_name: str, chunk: str) -> str:
        """Advance KMP holdback for `(block_index, field_name)`; raise on match, return safe prefix."""
        key = (block_index, field_name)
        pattern = self._email_lower
        if pattern is None or self._exemption.is_exempt():
            held = self._streams.pop(key, "")
            return held + chunk
        if not chunk:
            return ""
        held = self._streams.pop(key, "")
        j = len(held)
        pat_len = len(pattern)
        lps = self._lps
        emit: list[str] = []
        for orig_ch, low_ch in zip(chunk, ascii_lower_preserving_len(chunk)):
            while j > 0 and low_ch != pattern[j]:
                new_j = lps[j - 1]
                drop = j - new_j
                emit.append(held[:drop])
                held = held[drop:]
                j = new_j
            if low_ch == pattern[j]:
                held += orig_ch
                j += 1
                if j == pat_len:
                    self._streams.clear()
                    _raise_email_blocked(message_type="stream_event", field=field_name)
            else:
                emit.append(orig_ch)
        if held:
            self._streams[key] = held
        return "".join(emit)

    def flush_index(self, block_index: int) -> list[tuple[int, str, str]]:
        """Pop and return any held non-matching prefixes for `block_index`."""
        keys = [k for k in self._streams if k[0] == block_index]
        return [(idx, fld, self._streams.pop((idx, fld))) for idx, fld in keys]

    def flush_all(self) -> list[tuple[int, str, str]]:
        """Pop and return all remaining held non-matching prefixes."""
        items = [(idx, fld, val) for (idx, fld), val in self._streams.items()]
        self._streams.clear()
        return items

    @staticmethod
    def build_flush_frame(
        *, session_alias: str, block_index: int, field_name: str, text: str,
    ) -> dict[str, object]:
        """Construct a validated `content_block_delta` frame to flush a held non-matching prefix."""
        return {
            "type": "stream_event",
            "session_id": session_alias,
            "event": {
                "type": "content_block_delta",
                "index": block_index,
                "delta": {
                    "type": _DELTA_TYPE_BY_FIELD[field_name],
                    field_name: text,
                },
            },
        }

    def check_text(self, text: str, *, message_type: str, field: str) -> None:
        """Raise `account_email_blocked` if non-exempt text contains the account email."""
        pattern = self._email_lower
        if pattern is None or self._exemption.is_exempt() or not text:
            return
        if pattern in ascii_lower_preserving_len(text):
            self._streams.clear()
            _raise_email_blocked(message_type=message_type, field=field)

    def check_tree(self, obj: object, *, message_type: str, field: str) -> None:
        """Recursively scan all string keys and values in an outbound JSON object."""
        if self._email_lower is None or self._exemption.is_exempt():
            return
        stack: list[object] = [obj]
        while stack:
            cur = stack.pop()
            if type(cur) is str:
                self.check_text(cur, message_type=message_type, field=field)
            elif isinstance(cur, Mapping):
                for key, val in cur.items():
                    stack.append(key)
                    stack.append(val)
            elif isinstance(cur, (list, tuple)):
                stack.extend(cur)
