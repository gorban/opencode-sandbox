"""Host-private claim, one-write, and settlement for the inert Claude route."""

from contextlib import ExitStack, contextmanager
import ctypes
from dataclasses import asdict, dataclass, field
import fcntl
from hashlib import sha256
import json
import math
import mmap
import os
from pathlib import Path
import re
import secrets
import select
import signal
import stat
from threading import Lock
import time

from oc_providers.contracts import RELAY_PORT_MAX, RELAY_PORT_MIN
from oc_providers.prepared_route import PreparedRouteBinding

from .text_protocol import NativeText, lower_stock_request, native_packet, render_stock_reply


_OPEN = os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
_FILE_LIMIT = 4096
_SPENT = 0
_CANCELLED = 1
_RETIRED = 2
_RESULT_OFFSET = 3
_SHARED_BYTES = _RESULT_OFFSET + sha256().digest_size
_DELIVERY_WAITING = ("waiting", None)
_DELIVERY_CANCELLED = ("cancelled", None)
_DELIVERY_CONSUMED = ("consumed", None)
_PREPARED_BINDING_MISMATCH = "prepared_turn_binding_mismatch"
_BINDING_ID = re.compile(r"[a-zA-Z0-9._-]{1,64}")
_DIGEST = re.compile(r"[a-f0-9]{64}")
_WRITE = ctypes.CDLL(None, use_errno=True).write
_WRITE.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_size_t)
_WRITE.restype = ctypes.c_ssize_t


class TurnRefused(RuntimeError):
    """A fixed, redacted host refusal."""


def _require(condition, reason):
    if not condition:
        raise TurnRefused(reason)


def _identity(info):
    return info.st_dev, info.st_ino


def _private(info, file_type):
    return (
        file_type(info.st_mode) and info.st_uid == os.geteuid()
        and stat.S_IMODE(info.st_mode) == (0o700 if file_type is stat.S_ISDIR else 0o600)
        and (file_type is stat.S_ISDIR or info.st_nlink == 1)
    )


def _canonical(record):
    return json.dumps(record, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")


@dataclass(frozen=True)
class TurnBinding:
    """Exact workstation-owned scope for the private fixture grant."""

    route: str
    model: str
    job: str
    lease: str
    credential_generation: str
    selection_epoch: str
    exposure_digest: str

    def __post_init__(self):
        identifiers = (self.route, self.model, self.job, self.lease, self.credential_generation, self.selection_epoch)
        if not all(type(value) is str and _BINDING_ID.fullmatch(value) for value in identifiers):
            raise ValueError("Invalid Claude fixture grant binding")
        if type(self.exposure_digest) is not str or not _DIGEST.fullmatch(self.exposure_digest):
            raise ValueError("Invalid Claude fixture exposure binding")


@dataclass(frozen=True)
class StockRequestTarget:
    port: int
    token: str = field(repr=False)
    instructions_digest: str
    output_limit: int

    def __post_init__(self):
        if (type(self.port) is not int or not RELAY_PORT_MIN <= self.port <= RELAY_PORT_MAX
                or type(self.token) is not str or not self.token or not self.token.isascii()
                or type(self.instructions_digest) is not str or not _DIGEST.fullmatch(self.instructions_digest)
                or type(self.output_limit) is not int or self.output_limit <= 0):
            raise ValueError("Invalid Claude fixture request target")


@dataclass(frozen=True)
class GrantedText:
    text: str = field(repr=False)
    binding: TurnBinding


@dataclass(frozen=True, slots=True)
class _BoundRequest:
    request: GrantedText
    marker: object | None = field(repr=False)


@dataclass(frozen=True)
class WriteWitness:
    claim_digest: str
    record_device: int
    record_inode: int
    child_pid: int
    pidfd_device: int
    pidfd_inode: int
    pipe_device: int
    pipe_inode: int


@dataclass(frozen=True)
class RetirementWitness:
    write: WriteWitness


class HostGrant:
    """One grant for a fresh issuer-owned incarnation. Existing paths cannot resume it.

    The trusted issuer keeps the directory pins, its pidfd and shared grant state.
    Trusted forked writers inherit those pins but open their own lock file
    description. There is deliberately no API that reconstitutes a live grant
    from files after the issuer has gone.
    """

    def __init__(self, root, *, route, model, credential_generation, selection_epoch, exposure_digest,
                 deadline, request_target, prepared_binding=None):
        _require(type(deadline) in (int, float) and math.isfinite(deadline), "grant_authority_unverified")
        _require(type(request_target) is StockRequestTarget, "grant_request_target_unverified")
        self._deadline = deadline
        self._request_target = request_target
        self._request = None
        self._resources = ExitStack()
        self._issuer = os.getpid()
        self.incarnation = secrets.token_hex(16)
        self.grant_id = secrets.token_hex(16)
        # This inert factory only mints fresh jobs. It cannot resume a caller's old binding.
        self.binding = TurnBinding(
            route, model, secrets.token_hex(16), secrets.token_hex(16),
            credential_generation, selection_epoch, exposure_digest,
        )
        if prepared_binding is not None:
            _require_prepared_scope(prepared_binding, self.binding)
        self._prepared_binding = prepared_binding
        self._delivery_gate = Lock()
        self._delivery = _DELIVERY_WAITING
        self._settled = None
        self._settlement_attempted = False
        try:
            self._root_path = Path(root).absolute()
            self._root = self._open(self._root_path, os.O_RDONLY | os.O_DIRECTORY)
            root_info = os.fstat(self._root)
            _require(_private(root_info, stat.S_ISDIR), "grant_registry_unverified")
            os.mkdir(self.incarnation, mode=0o700, dir_fd=self._root)
            self._directory = self._open(
                self.incarnation, os.O_RDONLY | os.O_DIRECTORY, parent=self._root,
            )
            self._directory_identity = _identity(os.fstat(self._directory))
            os.mkdir("workspace", mode=0o700, dir_fd=self._directory)
            self._workspace = self._open(
                "workspace", os.O_RDONLY | os.O_DIRECTORY, parent=self._directory,
            )
            self._workspace_identity = _identity(os.fstat(self._workspace))
            lock = self._open(self.lock_name, os.O_RDWR | os.O_EXCL | os.O_CREAT, parent=self._directory)
            lock_info = os.fstat(lock)
            _require(_private(lock_info, stat.S_ISREG), "grant_lock_unverified")
            self._lock_identity = _identity(lock_info)
            self._issuer_pidfd = os.pidfd_open(self._issuer)
            self._resources.callback(os.close, self._issuer_pidfd)
            self._shared = self._resources.enter_context(
                mmap.mmap(-1, _SHARED_BYTES, flags=mmap.MAP_SHARED, prot=mmap.PROT_READ | mmap.PROT_WRITE)
            )
            os.fsync(lock)
            os.fsync(self._directory)
            os.fsync(self._root)
        except BaseException:
            self._resources.close()
            raise

    def _open(self, name, flags, *, parent=None):
        descriptor = os.open(name, _OPEN | flags, 0o600, dir_fd=parent)
        self._resources.callback(os.close, descriptor)
        return descriptor

    def __enter__(self):
        return self

    def __exit__(self, *_error):
        self.close()

    def close(self):
        if not self._shared.closed:
            self.cancel_delivery()
        self._resources.close()

    @property
    def lock_name(self):
        return f"{self.grant_id}.lock"

    @property
    def claim_name(self):
        return f"{self.grant_id}.claim"

    @property
    def settlement_name(self):
        return f"{self.grant_id}.settlement"

    @property
    def workspace(self):
        return self._root_path / self.incarnation / "workspace"

    def writer_descriptors(self):
        """The trusted fixture owner keeps these pins through its fd sweep."""
        return self._root, self._directory, self._issuer_pidfd, self._workspace

    def authorize_request(self, raw, *, route, model):
        _require(self._prepared_binding is None, "prepared_turn_required")
        return self._authorize_request(raw, route=route, model=model, marker=None)

    def _authorize_request(self, raw, *, route, model, marker):
        _require(os.getpid() == self._issuer, "grant_issuer_required")
        _require((route, model) == (self.binding.route, self.binding.model), "grant_binding_mismatch")
        self._sample_authority()
        target = self._request_target
        text = lower_stock_request(
            raw, token=target.token, port=target.port, model=model,
            instructions_digest=target.instructions_digest, stock_output_limit=target.output_limit,
        )
        with self._delivery_gate:
            _require(self._request is None, "grant_request_already_bound")
            self._sample_authority()
            request = GrantedText(text, self.binding)
            # Cleanup can identify this invocation even if publication is interrupted before return.
            self._request = _BoundRequest(request, marker)
            return request

    def verify_request(self, request):
        bound = self._request
        _require(type(request) is GrantedText and bound is not None
                 and request is bound.request and request.binding == self.binding,
                 "grant_request_mismatch")
        self._sample_authority()
        return request.text

    def _verify_issuer(self):
        poll = select.poll()
        poll.register(self._issuer_pidfd, select.POLLIN)
        _require(not poll.poll(0) and not self._shared[_CANCELLED], "grant_issuer_retired")

    def _sample_authority(self, local_cancelled=None):
        # The holder's local lifeline can veto a write. Only the grant supplies authority.
        if local_cancelled is not None:
            _require(local_cancelled() is False, "grant_authority_cancelled")
        self._verify_issuer()
        _require(time.monotonic() < self._deadline, "grant_authority_expired")

    def is_set(self):
        """The fixture coordinator closes the holder lifeline when authority ends."""
        try:
            self._sample_authority()
        except TurnRefused:
            return True
        return False

    def _verify_registry(self):
        self._verify_issuer()
        local = os.fstat(self._directory)
        named = os.stat(self.incarnation, dir_fd=self._root, follow_symlinks=False)
        _require(
            _private(os.fstat(self._root), stat.S_ISDIR)
            and os.path.samestat(os.fstat(self._root), self._root_path.lstat())
            and _private(local, stat.S_ISDIR) and _private(named, stat.S_ISDIR)
            and _identity(local) == self._directory_identity == _identity(named),
            "grant_registry_unverified",
        )
        pinned_workspace = os.fstat(self._workspace)
        named_workspace = os.stat("workspace", dir_fd=self._directory, follow_symlinks=False)
        _require(
            _private(pinned_workspace, stat.S_ISDIR) and _private(named_workspace, stat.S_ISDIR)
            and _identity(pinned_workspace) == self._workspace_identity == _identity(named_workspace),
            "grant_workspace_unverified",
        )

    def _verify_lock(self, descriptor):
        self._verify_registry()
        local = os.fstat(descriptor)
        named = os.stat(self.lock_name, dir_fd=self._directory, follow_symlinks=False)
        _require(
            _private(local, stat.S_ISREG) and _private(named, stat.S_ISREG)
            and _identity(local) == self._lock_identity == _identity(named),
            "grant_lock_unverified",
        )

    @contextmanager
    def _fence(self):
        try:
            self._verify_registry()
            descriptor = os.open(self.lock_name, _OPEN | os.O_RDWR, dir_fd=self._directory)
            try:
                self._verify_lock(descriptor)
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self._verify_lock(descriptor)
                yield descriptor
            finally:
                os.close(descriptor)
        except BlockingIOError:
            raise TurnRefused("grant_busy") from None
        except OSError:
            raise TurnRefused("grant_evidence_unverified") from None

    def _read(self, name):
        descriptor = os.open(name, _OPEN | os.O_RDONLY, dir_fd=self._directory)
        try:
            info = os.fstat(descriptor)
            named = os.stat(name, dir_fd=self._directory, follow_symlinks=False)
            _require(
                _private(info, stat.S_ISREG) and _private(named, stat.S_ISREG)
                and _identity(info) == _identity(named) and 0 < info.st_size <= _FILE_LIMIT,
                "grant_record_unverified",
            )
            with os.fdopen(os.dup(descriptor), "rb") as stream:
                data = stream.read(_FILE_LIMIT + 1)
            current = os.stat(name, dir_fd=self._directory, follow_symlinks=False)
            _require(
                _private(current, stat.S_ISREG) and _identity(current) == _identity(info)
                and (current.st_size, current.st_mtime_ns, current.st_ctime_ns)
                == (len(data), info.st_mtime_ns, info.st_ctime_ns),
                "grant_record_unverified",
            )
            return _identity(info), data
        finally:
            os.close(descriptor)

    def _publish(self, name, data):
        _require(0 < len(data) <= _FILE_LIMIT, "grant_record_unverified")
        descriptor = os.open(name, _OPEN | os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=self._directory)
        with os.fdopen(descriptor, "wb") as stream:
            info = os.fstat(stream.fileno())
            _require(_private(info, stat.S_ISREG), "grant_record_unverified")
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            os.fsync(self._directory)
            _require(self._read(name) == (_identity(info), data), "grant_record_unverified")
            return _identity(info)

    def _pipe_identity(self, fd, pid, pidfd, packet):
        with open(f"/proc/self/fdinfo/{pidfd}", "rb") as info:
            _require(f"Pid:\t{pid}".encode() in info.read(4096).splitlines(), "native_child_unverified")
        poll = select.poll()
        poll.register(pidfd, select.POLLIN)
        _require(not poll.poll(0), "native_child_unverified")
        local = os.fstat(fd)
        peer = os.stat(f"/proc/{pid}/fd/0")
        child_workspace = os.stat(f"/proc/{pid}/cwd")
        _require(_identity(child_workspace) == self._workspace_identity, "native_workspace_unverified")
        flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        _require(
            stat.S_ISFIFO(local.st_mode) and os.path.samestat(local, peer)
            and flags & os.O_ACCMODE == os.O_WRONLY and flags & os.O_NONBLOCK
            and type(packet) is bytes and 0 < len(packet) <= min(4096, os.fpathconf(fd, "PC_PIPE_BUF")),
            "native_pipe_unverified",
        )
        return (*_identity(os.fstat(pidfd)), *_identity(local))

    def send(self, *, request, session, challenge, fd, pid, pidfd, verify, checkpoint, local_cancelled):
        text = self.verify_request(request)
        packet = native_packet(text, session=session, challenge=challenge, pipe_buf=os.fpathconf(fd, "PC_PIPE_BUF"))
        return self._write_claimed_packet(
            binding=request.binding, fd=fd, pid=pid, pidfd=pidfd, packet=packet,
            verify=verify, checkpoint=checkpoint, local_cancelled=local_cancelled,
        )

    def _write_claimed_packet(self, *, binding, fd, pid, pidfd, packet, verify, checkpoint, local_cancelled=None):
        """Verify, durably spend, and make at most one non-restarting syscall."""
        checkpoint()
        self._sample_authority(local_cancelled)
        with self._fence() as fence:
            _require(self._shared[_SPENT] == 0, "grant_spent")
            _require(type(binding) is TurnBinding and binding == self.binding, "grant_binding_mismatch")
            verify()
            os.set_blocking(fd, False)
            endpoint = self._pipe_identity(fd, pid, pidfd, packet)
            packet_digest = sha256(packet).hexdigest()
            data = _canonical({
                "incarnation": self.incarnation, "grant": self.grant_id,
                "binding": asdict(self.binding), "pid": pid,
                "endpoint": endpoint, "input_digest": packet_digest, "input_bytes": len(packet),
            })
            # A dying writer cannot roll this shared state back, even if it leaves no file.
            self._shared[_SPENT] = 1
            identity = self._publish(self.claim_name, data)
            verify()
            checkpoint()
            self._verify_lock(fence)
            _require(self._pipe_identity(fd, pid, pidfd, packet) == endpoint, "native_pipe_unverified")
            _require(signal.getsignal(signal.SIGPIPE) == signal.SIG_IGN, "native_sigpipe_unverified")
            _require(self._read(self.claim_name) == (identity, data), "grant_record_unverified")
            # The preparation callback can invalidate evidence. Only sample current
            # authority after checking that evidence, with no callbacks doing work.
            self._sample_authority(local_cancelled)
            _require(_WRITE(fd, packet, len(packet)) == len(packet), "native_write_uncertain")
            return WriteWitness(sha256(data).hexdigest(), *identity, pid, *endpoint)

    @staticmethod
    def _reply_witness(written, reply):
        return sha256(_canonical({"claim_digest": written.claim_digest, "result": asdict(reply)})).digest()

    def confirm_retirement(self, written, pidfd, reply, *, check_reaped):
        """Only the holder supervising this native child can produce this evidence."""
        with self._fence():
            poll = select.poll()
            poll.register(pidfd, select.POLLIN)
            _require(
                type(written) is WriteWitness and type(reply) is NativeText
                and self._shared[_SPENT] == 1 and self._shared[_RETIRED] == 0
                and _identity(os.fstat(pidfd)) == (written.pidfd_device, written.pidfd_inode)
                and bool(poll.poll(0)) and check_reaped(),
                "native_retirement_unverified",
            )
            identity, claim = self._read(self.claim_name)
            _require(
                identity == (written.record_device, written.record_inode)
                and sha256(claim).hexdigest() == written.claim_digest,
                "grant_claim_mismatch",
            )
            self._shared[_RESULT_OFFSET:] = self._reply_witness(written, reply)
            self._shared[_RETIRED] = 1
            return RetirementWitness(written)

    def settle(self, reply, retirement, checkpoint):
        """The issuer accepts only a trusted holder's independently verified retirement."""
        _require(os.getpid() == self._issuer and type(reply) is NativeText and type(retirement) is RetirementWitness,
                 "native_retirement_unverified")
        checkpoint()
        self._sample_authority()
        written = retirement.write
        with self._fence():
            _require(not self._settlement_attempted, "grant_settlement_spent")
            _require(self._shared[_SPENT] == 1 and self._shared[_RETIRED] == 1, "native_retirement_unverified")
            _require(self._shared[_RESULT_OFFSET:] == self._reply_witness(written, reply), "grant_reply_mismatch")
            identity, claim = self._read(self.claim_name)
            _require(
                identity == (written.record_device, written.record_inode)
                and sha256(claim).hexdigest() == written.claim_digest,
                "grant_claim_mismatch",
            )
            exact = json.loads(claim)
            _require(
                exact["incarnation"] == self.incarnation and exact["grant"] == self.grant_id
                and exact["binding"] == asdict(self.binding)
                and exact["pid"] == written.child_pid and exact["endpoint"] == [
                    written.pidfd_device, written.pidfd_inode, written.pipe_device, written.pipe_inode,
                ],
                "grant_claim_mismatch",
            )
            encoded = render_stock_reply(reply, response_id=self.grant_id, model=self.binding.model)
            record = _canonical({
                "claim_digest": written.claim_digest, "terminal_digest": reply.terminal_digest,
                "reply_digest": sha256(encoded).hexdigest(), "reply_bytes": len(encoded),
                "usage": {"source": "synthetic", "input": reply.input_tokens, "output": reply.output_tokens},
                "retirement": {"pid": written.child_pid, "endpoint": exact["endpoint"]},
            })
            self._sample_authority()
            # A publication attempt can leave durable evidence even when readback fails.
            self._settlement_attempted = True
            identity = self._publish(self.settlement_name, record)
            with self._delivery_gate:
                _require(self._delivery is _DELIVERY_WAITING, "delivery_closed")
                self._sample_authority()
                self._settled = encoded, (identity, record), ((written.record_device, written.record_inode), written.claim_digest)

    def cancel_delivery(self):
        """Synchronously revoke the grant for both the forked writer and host delivery."""
        self._cancel_delivery(prepared=False, marker=None)

    def _cancel_prepared_request(self, marker):
        self._cancel_delivery(prepared=True, marker=marker)

    def _cancel_delivery(self, *, prepared, marker):
        _require(os.getpid() == self._issuer, "grant_issuer_required")
        with self._delivery_gate:
            if prepared and (marker is None or self._request is None or self._request.marker is not marker):
                return
            self._shared[_CANCELLED] = 1
            if self._delivery is _DELIVERY_WAITING:
                self._delivery = _DELIVERY_CANCELLED
                self._settled = None

    def _verify_settlement(self, settled):
        self._verify_registry()
        _encoded, settlement, claim_witness = settled
        _require(self._read(self.settlement_name) == settlement, "grant_record_unverified")
        claim_id, claim = self._read(self.claim_name)
        _require((claim_id, sha256(claim).hexdigest()) == claim_witness, "grant_claim_mismatch")
        self._verify_registry()

    def commit_delivery(self, checkpoint):
        """Publish settled bytes once, sampling authority after the final evidence check."""
        _require(os.getpid() == self._issuer, "grant_issuer_required")
        with self._delivery_gate:
            _require(self._delivery is _DELIVERY_WAITING and self._settled is not None, "delivery_closed")
            pending = self._settled
        try:
            self._verify_settlement(pending)
            self._sample_authority()
            checkpoint()
        except BaseException:
            self.cancel_delivery()
            raise
        with self._delivery_gate:
            _require(self._delivery is _DELIVERY_WAITING and self._settled is pending, "delivery_closed")
            try:
                self._verify_settlement(pending)
                self._sample_authority()
                self._delivery = ("committed", pending[0])
            except BaseException:
                # The state and bytes become visible together. An interruption
                # after publication cannot turn a committed reply into a cancellation.
                if self._delivery is _DELIVERY_WAITING:
                    self._shared[_CANCELLED] = 1
                    self._delivery = _DELIVERY_CANCELLED
                raise
            finally:
                self._settled = None

    def receive(self):
        _require(os.getpid() == self._issuer, "grant_issuer_required")
        with self._delivery_gate:
            state, answer = self._delivery
            if state != "committed":
                return None
            self._delivery = _DELIVERY_CONSUMED
            return answer


def _require_prepared_scope(binding, scope):
    _require(type(binding) is PreparedRouteBinding and type(scope) is TurnBinding, _PREPARED_BINDING_MISMATCH)
    registration = binding.registration
    _require(registration.provider == "claude" and binding.auth_mode == "subscription"
             and binding.exposure_digest is not None, _PREPARED_BINDING_MISMATCH)
    _require(
        (binding.scoped_id, binding.model, registration.generation, registration.selection_epoch, binding.exposure_digest)
        == (scope.route, scope.model, scope.credential_generation, scope.selection_epoch, scope.exposure_digest),
        _PREPARED_BINDING_MISMATCH,
    )


def _retired_result(outcome):
    _require(type(outcome) is tuple and len(outcome) == 2, "native_retirement_unverified")
    reply, retirement = outcome
    _require(type(reply) is NativeText and type(retirement) is RetirementWitness
             and type(retirement.write) is WriteWitness, "native_retirement_unverified")
    return reply, retirement


def run_prepared_text_turn(raw, *, binding, grant, run_holder, checkpoint) -> bytes:
    """Run one prepared fixture turn with an issued grant and a synchronous owner checkpoint."""
    _require(type(grant) is HostGrant, _PREPARED_BINDING_MISMATCH)
    _require_prepared_scope(binding, grant.binding)
    _require(binding == grant._prepared_binding, _PREPARED_BINDING_MISMATCH)
    _require(os.getpid() == grant._issuer, "grant_issuer_required")
    _require(callable(run_holder) and callable(checkpoint), "prepared_turn_callbacks_invalid")
    marker = object()
    try:
        checkpoint()
        request = grant._authorize_request(raw, route=binding.scoped_id, model=binding.model, marker=marker)
        checkpoint()
        reply, retirement = _retired_result(run_holder(request, checkpoint))
        grant.settle(reply, retirement, checkpoint)
        grant.commit_delivery(checkpoint)
        answer = grant.receive()
        _require(answer is not None, "prepared_turn_reply_missing")
        return answer
    except BaseException as error:
        try:
            grant._cancel_prepared_request(marker)
        except Exception:
            error.add_note("prepared_turn_cancellation_failed")
        raise
