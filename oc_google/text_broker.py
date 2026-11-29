"""Strict synthetic route on the local attended owner, isolated from shared streaming."""

from contextlib import contextmanager
import threading
import time

from oc_openai.connection import ConnectionError
from oc_openai.exposure import ExposureError, ExposureLedger
from oc_openai.session_broker import SessionBroker
from oc_openai.session_protocol import (
    ReasoningVault, RequestRefused, StreamAborted, format_error_response, format_models_response, parse_worker_request,
)

from .text_delivery import LocalAttendedAuthority, receive_worker


class LocalGoogleTextBroker(SessionBroker):
    """Use the standard listener lifecycle with a private original-worker request mode."""

    def __init__(self, *, owner_current, relay_peer, **kwargs):
        super().__init__(**kwargs)
        self._attended = LocalAttendedAuthority(owner_current)
        self._relay_peer = relay_peer
        self._turn_lock = threading.Lock()

    def begin_close(self):
        with self._attended.fence():
            self._stopped.set()

    def close(self):
        self.begin_close()
        super().close()

    def finish_release(self, turn, release):
        with self._attended.fence():
            if not turn.release_permitted() or not self._attended.checkpoint():
                release.deny_release()
                return
            allowed = release.allows_release()
            # The bound predicate can allow a signal to latch a pending stop.
            if not self._attended.checkpoint():
                release.deny_release()
            elif allowed:
                release.record_outcome("removed")
                # A signal can latch without acquiring the fence while the
                # release gate records its outcome. Never expose that outcome
                # as confirmed when the owner stopped before publication.
                if not self._attended.checkpoint():
                    release.deny_release()

    def _trigger_revocation(self, *, exposure=False, exclude_peer=None):
        with self._attended.fence():
            if self._stopped.is_set():
                return
            self._attended.stop()
        super()._trigger_revocation(exposure=exposure, exclude_peer=exclude_peer)

    def _checkpoint(self):
        if self._stopped.is_set() or self._revoked.is_set() or not self._lease.active():
            raise StreamAborted("google_owner_lost")
        self._connection.require_active(self._binding)
        # Authority callbacks can reenter the fence and stop the broker.
        if not self._attended.checkpoint() or self._stopped.is_set() or self._revoked.is_set():
            raise StreamAborted("google_owner_lost")

    @contextmanager
    def _worker_fence(self):
        try:
            ledger = ExposureLedger(self._exposure_dir)
            with (self._lease.fence(), ledger.dispatch_fence(acknowledged_digest=None, wait=0.5),
                  self._attended.fence()):
                yield
        except ExposureError:
            raise StreamAborted("google_exposure_hold") from None

    def _request(self, worker, deadline, fence):
        try:
            raw = worker.read_request(deadline, self._checkpoint)
            request = parse_worker_request(
                raw, expected_token=self._worker_token, allowed_models=self._allowed_models,
                expected_port=self._expected_port, vault=ReasoningVault(),
            )
            if request.route == "models":
                response = format_models_response(self._models)
            elif self._connection.spent or not self._turn_lock.acquire(blocking=False):
                raise RequestRefused(403, "google_slot_closed", "Inference is closed on this Google slot.")
            else:
                try:
                    if self._connection.spent:
                        raise RequestRefused(403, "google_slot_closed", "Inference is closed on this Google slot.")
                    self._respond(worker, request, deadline, fence)
                finally:
                    self._turn_lock.release()
                return
        except RequestRefused as exc:
            response = format_error_response(exc.status, exc.code, exc.message)
        worker.submit(response, deadline=deadline, fence=fence, checkpoint=self._checkpoint)

    def _respond(self, worker, request, deadline, fence):
        turn = self._connection

        def prompt_checkpoint():
            worker.checkpoint()
            self._checkpoint()

        def settlement_checkpoint():
            worker.verify_submitted_socket()
            self._checkpoint()
            if time.monotonic() >= deadline:
                raise StreamAborted("google_worker_deadline")

        try:
            response, usage = turn.response(
                worker, request.raw_body, upstream_fence=fence, deadline=deadline, checkpoint=prompt_checkpoint,
            )
            evidence = worker.submit(response, deadline=deadline, fence=fence, checkpoint=self._checkpoint)
            with fence():
                settlement_checkpoint()
                turn.settle(evidence, usage, settlement_checkpoint)
        except (ConnectionError, StreamAborted, OSError):
            if turn.spent:
                self._trigger_revocation()
            raise

    def _handle_peer(self, control):
        worker = None
        deadline = min(time.monotonic() + 10, self._lease.deadline_ns / 1e9)
        try:
            worker = receive_worker(
                control, relay_peer=self._relay_peer, proof=self._proof, lease=self._lease, port=self._expected_port,
                deadline=deadline, checkpoint=self._checkpoint,
            )
            self._request(worker, deadline, self._worker_fence)
        except (ConnectionError, StreamAborted, OSError, ValueError):
            pass
        finally:
            if worker is not None:
                worker.close()
            control.close()
            with self._lock:
                self._clients.pop(control, None)
                self._client_arrivals.pop(control, None)
