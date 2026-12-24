"""I8 Anthropic-only port-443 egress policy, fail-closed text-only media guard, and I12 token-shape tripwire."""

import base64
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address
import re
from urllib.parse import quote as url_quote

from oc_egress.policy import canonicalize_ip, is_iana_globally_reachable_unicast, is_non_overridable
from oc_egress.tls_inspect import parse_client_hello_sni

from .t2c_launch import T2cRefusal
from .t2c_namespace import validate_holder_env_for_bwrap
from .t2c_protocol import HolderPrivatePaths, PrivatePathTripwire, validate_stream_or_result_frame


# Starting Stage 0 I8 allowlist per AUTHORIZATION.md:452, 848 (fail-closed until first live run reconciles OAuth/profile endpoints).
ANTHROPIC_ALLOWED_HOSTS = frozenset({"api.anthropic.com"})
ANTHROPIC_ALLOWED_PORT = 443
USER_MEDIA_UNSUPPORTED_MESSAGE = (
    "Images and PDFs are not supported with Claude yet. Please send a text-only message."
)
TOOL_IMAGE_OMITTED_MESSAGE = "Image omitted: images are not supported with Claude yet."

_UNSUPPORTED_MEDIA_BLOCK_TYPES = frozenset({"image", "document"})
_TOKEN_SHAPE_RE = re.compile(
    r"(?:sk-ant-[a-z0-9]{2,8}-[A-Za-z0-9_-]{8,}|bearer\s+sk-ant-[A-Za-z0-9_-]{8,})",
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


def _replace_media_blocks(blocks: list[object]) -> tuple[list[object], bool]:
    changed = False
    out: list[object] = []
    for blk in blocks:
        if isinstance(blk, dict) and blk.get("type") in _UNSUPPORTED_MEDIA_BLOCK_TYPES:
            out.append({"type": "text", "text": TOOL_IMAGE_OMITTED_MESSAGE})
            changed = True
        else:
            out.append(blk)
    return out, changed


def omit_tool_result_media(frame: Mapping[str, object]) -> Mapping[str, object]:
    """Replace unsupported image/document blocks in tool results or PostToolUse outputs with fixed text without ending the turn."""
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
            clean_blocks, changed = _replace_media_blocks(content)
            if changed:
                new_res = {**mcp_resp["result"], "content": clean_blocks}
                new_mcp = {**mcp_resp, "result": new_res}
                return {**frame, "response": {**resp, "response": {**inner, "mcp_response": new_mcp}}}
    hook_out = inner.get("hookSpecificOutput")
    if isinstance(hook_out, dict) and isinstance(hook_out.get("updatedMCPToolOutput"), list):
        clean_blocks, changed = _replace_media_blocks(hook_out["updatedMCPToolOutput"])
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

    def reset_stream(self) -> None:
        self._delta_tail = ""

    def check_text(self, text: str, *, message_type: str, field: str, streaming: bool = False) -> None:
        haystack = (self._delta_tail + text) if streaming else text
        if _TOKEN_SHAPE_RE.search(haystack) is not None:
            raise T2cRefusal("credential_shape_leaked", direction=_DIR_H2S, message_type=message_type, field=field, refusal_class=_REFUSAL_UPSTREAM)
        for canary in self._canaries:
            if canary in haystack:
                raise T2cRefusal("session_canary_leaked", direction=_DIR_H2S, message_type=message_type, field=field, refusal_class=_REFUSAL_UPSTREAM)
        if streaming:
            self._delta_tail = haystack[-self._tail_keep:]

    def check_tree(self, obj: object, *, message_type: str, field: str) -> None:
        stack: list[object] = [obj]
        while stack:
            cur = stack.pop()
            if type(cur) is str:
                self.check_text(cur, message_type=message_type, field=field)
            elif type(cur) is dict:
                for k, v in cur.items():
                    stack.append(k)
                    stack.append(v)
            elif type(cur) in (list, tuple):
                stack.extend(cur)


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
