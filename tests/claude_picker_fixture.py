"""Static adapter composition for the disposable Claude picker source projection."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import pwd
import tempfile
import threading

from oc_openai.session_protocol import format_error_response

from oc_providers.contracts import InstancePreflight, ProviderInstanceSpec, ReadinessState
if __package__ == "oc_providers":
    from .claude_picker_slots import _SyntheticPodAdapter
else:
    from tests.test_mixed_provider_launch import _SyntheticPodAdapter

ACCOUNT = "oc-claude-picker"
MODEL = "opal-v2"
MODEL_NAME = "Opal v2"
AUDIT_NAME = "requests.jsonl"
AUDIT_LIMIT = 16
PROMPT = "Reply with exactly: ok"
CONFIG = """[launch]
default_provider = "claude/personal"
default_model = "opal-v2"

[providers.claude.personal]
enabled = true
auth_mode = "subscription"

[providers.claude.work]
enabled = true
auth_mode = "subscription"

[providers.openai.personal]
enabled = true
auth_mode = "subscription"
"""

CONFIGS = {
    "claude/personal": CONFIG,
    "claude/work": CONFIG.replace('default_provider = "claude/personal"', 'default_provider = "claude/work"'),
}
CONFIG_DIGESTS = {
    "claude/personal": "11275694347c10b80419ae84cb14c1bcaa76d718a2c2cd32372c09a6929e204e",
    "claude/work": "b344ec9e7e1e0384e48328f9bde62ff84a26d9d2331a610bb2827d16109dbcf9",
}


class SlotAudit:
    """Journal authenticated local refusals for one exact slot."""

    def __init__(self, scoped_id, audit_path):
        self.scoped_id = scoped_id
        self.audit_path = audit_path
        self.attempts = []
        self._attempt_count = 0
        self._audit_failed = False
        self._audit_lock = threading.Lock()

    def _refuse_turn(self, peer, request, _arrival):
        attempt = {"slot": self.scoped_id, "kind": request_kind(request.body)}
        with self._audit_lock:
            self._attempt_count += 1
            if len(self.attempts) <= AUDIT_LIMIT:
                if len(self.attempts) == AUDIT_LIMIT:
                    attempt["kind"] = "overflow"
                self.attempts.append(attempt)
                if self.audit_path is not None:
                    try:
                        self._append_audit(attempt)
                    except OSError:
                        self._audit_failed = True
        peer.sendall(format_error_response(
            403, "proof_slot_not_approved", f"Synthetic slot {self.scoped_id} refused.",
        ))

    def _append_audit(self, attempt):
        _write_audit(self.audit_path, attempt, os.O_APPEND)

    def _complete_audit(self, broker):
        if (
            not broker.is_revoked() or broker.has_active_clients()
            or broker._thread.is_alive() or broker.socket_path.exists()
        ):
            raise RuntimeError("Could not confirm closed slot broker retirement")
        with self._audit_lock:
            marker = self.audit_path.with_name(f"{self.scoped_id}.audit.json")
            _publish_audit_completion(marker, {
                "slot": self.scoped_id, "count": self._attempt_count, "audit_failed": self._audit_failed,
            })


class DiscoveryAdapter(_SyntheticPodAdapter):
    """Supply individually audited, permanently closed synthetic routes."""

    def __init__(self, kind, audit_path=None, *, labels=("personal",)):
        specs = (ProviderInstanceSpec(kind, label, True, "subscription") for label in labels)
        preflights = {
            spec.label: InstancePreflight(spec, ReadinessState.READY, (MODEL,), route_policy="synthetic discovery only")
            for spec in specs
        }
        # Prepared public launch needs the real job to authenticate the relay readiness log.
        super().__init__(kind, preflights=preflights, approved_scoped_id="", recorder=[], opaque_handle=False)
        self.audits = {item.spec.scoped_id: SlotAudit(item.spec.scoped_id, audit_path) for item in preflights.values()}

    @contextmanager
    def open_slot(self, preflight, **kwargs):
        audit = self.audits[preflight.spec.scoped_id]
        with super().open_slot(preflight, **kwargs) as handle:
            # Install before the prepared launcher can activate the pending lease.
            handle.broker._dispatch_turn = audit._refuse_turn
            yield handle
        if audit.audit_path is not None:
            audit._complete_audit(handle.broker)

    def provider_config_entry(self, preflight, *, port, worker_token, display_label=None):
        entry = super().provider_config_entry(
            preflight, port=port, worker_token=worker_token, display_label=display_label,
        )
        model = entry["models"][MODEL]
        model["name"] = f"{MODEL_NAME} - {preflight.spec.qualified_name}"
        model["capabilities"]["tools"] = False
        return entry


def _write_audit(path, record, mode):
    payload = json.dumps(record, sort_keys=True).encode("ascii") + b"\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | mode, 0o600)
    try:
        if os.write(fd, payload) != len(payload):
            raise OSError("Could not record closed slot audit")
        os.fsync(fd)
    finally:
        os.close(fd)


def _publish_audit_completion(marker, record):
    with tempfile.TemporaryDirectory(prefix=".audit-", dir=marker.parent) as scratch:
        pending = Path(scratch) / marker.name
        _write_audit(pending, record, os.O_EXCL)
        parent = os.open(marker.parent, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            # A hard link publishes the verified bytes without overwriting an existing record.
            os.link(pending, marker, follow_symlinks=False)
            try:
                os.fsync(parent)
            except BaseException:
                marker.unlink()
                raise
        finally:
            os.close(parent)


def request_kind(body):
    entries = body["input"]
    if len(entries) != 1 or entries[0].get("role") != "user" or body.get("tools"):
        return "other"
    content = entries[0]["content"]
    if isinstance(content, list) and len(content) == 1:
        content = content[0].get("text")
    if content == PROMPT:
        return "ordinary"
    if (isinstance(content, str) and content.startswith("Here is the first message of the conversation:")
            and content.endswith("\n\nReply with only the title.")):
        return "title"
    return "other"


def fixture_adapters(digest):
    """Compose only for the dedicated owner and exact scratch launch configuration."""
    account = pwd.getpwuid(os.geteuid())
    home = Path(account.pw_dir).resolve(strict=True)
    expected_path = home / ".oc-claude-picker/source/oc_providers/claude_picker_fixture.py"
    if os.geteuid() == 0 or account.pw_name != ACCOUNT or Path(__file__) != expected_path:
        raise ValueError("Claude adapters require the dedicated guest source projection")
    if digest not in CONFIG_DIGESTS.values():
        raise ValueError("Claude picker admission differs from the reviewed synthetic configuration")
    audit_path = expected_path.parents[2] / AUDIT_NAME
    return {
        "claude": DiscoveryAdapter("claude", audit_path, labels=("personal", "work")),
        "openai": DiscoveryAdapter("openai", audit_path),
    }


def disable_tools(payload):
    """Apply the existing hardened config shape to the scratch launcher only."""
    payload.pop("mcp")
    payload["snapshots"] = False
    payload["permissions"] = [{"action": "*", "resource": "*", "effect": "deny"}]
    payload["plugins"] = ["-opencode.tool.*"]
    return payload
