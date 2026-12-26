"""I8 Anthropic-only port-443 egress policy, fail-closed text-only media guard, and I12 token-shape tripwire."""

import base64
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hmac
from ipaddress import IPv4Address, IPv6Address
import re
import secrets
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
