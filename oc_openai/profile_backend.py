"""Select one workstation registration for the fixed attended acceptance."""

from contextlib import contextmanager
from pathlib import Path
import sys

from oc_providers.ordinary_holds import (
    OrdinaryHoldError,
    OrdinaryHoldLockBusyError,
    OrdinaryHoldStore,
    RecoveryPlan,
    derive_openai_account_key,
)
from .cli import ConnectionStatus, Reason, RouteUnavailable, SavedProfile
from .connection import Connection, ConnectionError
from .exposure import ExposureError, ExposureLedger
from .historical_catalog import CatalogCapture, _UNAVAILABLE
from .live import WorkstationBackend, _mapped_connection_error, _mapped_exposure_error
from .profiles import ProfileError, Profiles


# The real account and inference paths require exact review of the integrated route.
_LOCAL_ACCEPTANCE_REVIEWED = True


class ProfileBackend:
    def __init__(self, state, *, connection=Connection, worker=None, reviewed=_LOCAL_ACCEPTANCE_REVIEWED):
        self._state = Path(state)
        self.profiles = Profiles(state)
        self.ledger = ExposureLedger(state)
        self._ordinary_holds = OrdinaryHoldStore(self._state, "openai")
        self._connection = connection
        self._worker = worker
        self._reviewed = reviewed

    def _backend(self, profile):
        return WorkstationBackend(
            self._connection(profile.directory), self.ledger,
            label=profile.label, selection_epoch=profile.epoch, worker=self._worker,
            placement_qualified=self._reviewed,
        )

    def _selected(self):
        profile = self.profiles.selected()
        return self._backend(profile) if profile is not None and not profile.retiring else None

    def _require_selected(self):
        backend = self._selected()
        if backend is None:
            raise RouteUnavailable(Reason.CONNECTION_CHANGED)
        return backend

    def connection(self):
        selected = self._selected()
        return selected.connection() if selected is not None else None

    def active_label(self):
        profile = self.profiles.selected()
        return profile.label if profile is not None else None

    def active_selection(self):
        """Return (label, selection_epoch) for the active non-retiring registration."""
        profile = self.profiles.selected()
        if profile is None or profile.retiring:
            return None
        return profile.label, profile.epoch

    def ordinary_hold_store(self) -> OrdinaryHoldStore:
        return self._ordinary_holds

    def _safe_profile_hold_reason(self, connection, client_id: str | None) -> str | None:
        subject_fn = getattr(connection, "saved_account_subject", None)
        if not callable(subject_fn):
            return None
        try:
            subject = subject_fn(expected_client=client_id)
        except ConnectionError:
            return None
        if not subject:
            return None
        try:
            insp = self._ordinary_holds.inspect_account(derive_openai_account_key(subject))
        except OrdinaryHoldError as error:
            return error.code
        return insp.reason if insp.held else None

    def resolve_saved_account_key(self, label: str) -> tuple[str, tuple[str, ...]]:
        """Resolve a saved/disconnected OpenAI label to its account_key and co-affected labels."""
        view = self.profiles.snapshot()
        all_profiles = (*view.saved, *view.unpublished)
        target = next((p for p in all_profiles if p.label == label), None)
        if target is None:
            raise RouteUnavailable(Reason.PROFILE_NOT_FOUND)
        try:
            subject = self._connection(target.directory).saved_account_subject(expected_client=target.client_id)
        except ConnectionError as error:
            raise _mapped_connection_error(error, label=label) from None
        if not subject:
            raise RouteUnavailable(Reason.CONNECTION_CHANGED)
        account_key = derive_openai_account_key(subject)
        affected: list[str] = []
        for profile in sorted(all_profiles, key=lambda p: p.label):
            try:
                other_sub = self._connection(profile.directory).saved_account_subject(expected_client=profile.client_id)
            except ConnectionError:
                continue
            if other_sub and derive_openai_account_key(other_sub) == account_key:
                affected.append(f"openai/{profile.label}")
        return account_key, tuple(affected) or (f"openai/{label}",)

    def prepare_ordinary_hold_recovery(self, label: str) -> RecoveryPlan | None:
        account_key, affected = self.resolve_saved_account_key(label)
        return self._ordinary_holds.prepare_recovery(account_key, affected_labels=affected)

    def execute_ordinary_hold_recovery(self, plan: RecoveryPlan) -> str:
        return self._ordinary_holds.execute_recovery(plan)

    def status(self):
        view = self.profiles.snapshot()
        current_label = None
        try:
            saved = []
            for profile in (*view.saved, *view.unpublished):
                current_label = profile.label
                connection = self._connection(profile.directory)
                uncertain = connection.revocation_unconfirmed()
                published = profile.client_id is not None
                if published or uncertain or not connection.reclaimable_registration():
                    connected = published and not profile.retiring and connection.status() == "connected"
                    hold_reason = self._safe_profile_hold_reason(connection, profile.client_id)
                    renewed_fn = getattr(connection, "saved_renewed_date", None)
                    last_renewed = renewed_fn() if (connected and callable(renewed_fn)) else None
                    saved.append(
                        SavedProfile(
                            profile.label, connected, uncertain, published,
                            hold_reason=hold_reason, last_renewed_date=last_renewed,
                        )
                    )
        except ConnectionError as error:
            raise _mapped_connection_error(error, label=current_label) from None
        return ConnectionStatus(tuple(sorted(saved, key=lambda profile: profile.label)),
                                view.active.label if view.active is not None else None)

    def _require_all_idle(self, profiles):
        current_label = None
        try:
            for profile in profiles:
                current_label = profile.label
                bound = profile.client_id is not None
                self._connection(profile.directory).require_switchable(
                    expected_client=profile.client_id if bound else None,
                    require_existing=bound,
                )
        except ConnectionError as error:
            raise _mapped_connection_error(error, label=current_label) from None

    def _require_idle(self, previous, target, *, allow_same=True):
        if previous is None or (allow_same and previous.directory == target.directory):
            return
        try:
            bound = previous.client_id is not None
            self._connection(previous.directory).require_switchable(
                expected_client=previous.client_id if bound else None,
                require_existing=bound,
            )
            self.ledger.require_quiescent()
        except ConnectionError as error:
            raise _mapped_connection_error(error, label=previous.label) from None
        except ExposureError as error:
            raise _mapped_exposure_error(error) from None

    def _select_ready(self, previous, target):
        self._require_idle(previous, target, allow_same=False)
        try:
            self._connection(target.directory).binding(expected_client=target.client_id)
        except ConnectionError as error:
            raise _mapped_connection_error(error, label=target.label) from None

    def select(self, label):
        self.profiles.select(label, self._select_ready, all_saved_check=self._require_all_idle)

    def _require_not_held(self, label: str, subject: str) -> None:
        try:
            insp = self._ordinary_holds.inspect_account(derive_openai_account_key(subject))
        except OrdinaryHoldLockBusyError:
            raise RouteUnavailable(Reason.HOLD_LOCK_BUSY, label=label) from None
        except OrdinaryHoldError:
            raise RouteUnavailable(Reason.ORDINARY_HOLD, label=label, recoverable=False) from None
        if insp.held:
            raise RouteUnavailable(Reason.ORDINARY_HOLD, label=label, recoverable=insp.recoverable)

    def _raise_unpublished_error(self, profile) -> None:
        """Raise the exact RouteUnavailable for an unpublished profile without masking holds or scope."""
        conn = self._connection(profile.directory)
        try:
            subject_fn = getattr(conn, "saved_account_subject", None)
            if callable(subject_fn):
                subject = subject_fn(expected_client=None)
                if subject:
                    self._require_not_held(profile.label, subject)
            status = conn.status()
            uncertain = conn.revocation_unconfirmed()
        except ConnectionError as error:
            raise _mapped_connection_error(error, label=profile.label) from None
        if status == "chatgpt_plan_scope_missing":
            raise RouteUnavailable(Reason.ROUTE_SCOPE, label=profile.label)
        if uncertain or status == "disconnecting":
            raise RouteUnavailable(Reason.MANAGED_RETIREMENT, label=profile.label)
        if status == "connected":
            raise RouteUnavailable(Reason.SIGN_IN_EXPIRED, label=profile.label)
        raise RouteUnavailable(Reason.NOT_SIGNED_IN, label=profile.label)

    def verify(self):
        if not self._reviewed:
            raise RouteUnavailable(Reason.QUALIFICATION)
        with self.profiles.foreground(), CatalogCapture() as capture:
            profile = self.profiles.selected()
            if profile is None or profile.retiring:
                raise RouteUnavailable(Reason.CONNECTION_CHANGED)
            if profile.client_id is None:
                self._raise_unpublished_error(profile)
            backend = self._backend(profile)
            result = backend.verify(
                catalog_capture=capture,
                expected_client=profile.client_id,
                check_subject=lambda subject: self._require_not_held(profile.label, subject),
            )
            if capture.completed:
                self._retain_historical_catalog(profile, backend.connection_state, capture)
            return result

    def _retain_historical_catalog(self, profile, conn, capture):
        try:
            with self.profiles.selected_fence(profile.label, profile.epoch, require_settled=True) as current:
                if current == profile:
                    conn.publish_historical_catalog(current, capture)
        except (ConnectionError, ProfileError, OSError):
            # Historical evidence is optional; Verify reports the original provider result.
            return

    def read_historical_catalog(self, label):
        """Read redacted historical evidence for one published named registration."""
        try:
            if not self._reviewed or type(label) is not str:
                raise ConnectionError(_UNAVAILABLE)
            view = self.profiles.snapshot()
            profile = next((item for item in view.saved if item.label == label), None)
            if profile is None or profile.retiring:
                raise ConnectionError(_UNAVAILABLE)
            with self.profiles.profile_fence(
                profile.label, profile.epoch, directory=profile.directory, client_id=profile.client_id,
                require_settled=True,
            ) as current:
                if current != profile:
                    raise ConnectionError(_UNAVAILABLE)
                return self._connection(current.directory).read_historical_catalog(current)
        except (ConnectionError, ProfileError, OSError):
            raise ConnectionError(_UNAVAILABLE) from None

    def active_connection(self):
        """Return (label, selection_epoch, Connection, Binding) for the active registration."""
        if not self._reviewed:
            raise RouteUnavailable(Reason.QUALIFICATION)
        try:
            profile = self.profiles.selected()
        except ProfileError as error:
            if error.code == "profile_storage_busy":
                raise RouteUnavailable(Reason.PROFILE_BUSY) from None
            raise
        if profile is None or profile.retiring or profile.client_id is None:
            raise RouteUnavailable(Reason.CONNECTION_CHANGED)
        conn = self._connection(profile.directory)
        binding_error: ConnectionError | None = None
        binding = None
        try:
            with self.profiles.selected_fence(profile.label, profile.epoch):
                try:
                    binding = conn.binding(expected_client=profile.client_id)
                except ConnectionError as error:
                    binding_error = error
        except ProfileError as error:
            reason = Reason.PROFILE_BUSY if error.code == "profile_storage_busy" else Reason.CONNECTION_CHANGED
            raise RouteUnavailable(reason) from None
        if binding_error is not None:
            raise _mapped_connection_error(binding_error, label=profile.label) from None
        return profile.label, profile.epoch, conn, binding

    def profile_connection(self, label: str):
        """Return (profile, Connection, Binding) for a named published non-retiring registration."""
        if not self._reviewed:
            raise RouteUnavailable(Reason.QUALIFICATION)
        try:
            view = self.profiles.snapshot()
        except ProfileError as error:
            if error.code == "profile_storage_busy":
                raise RouteUnavailable(Reason.PROFILE_BUSY) from None
            raise
        profile = next((item for item in view.saved if item.label == label), None)
        if profile is None:
            unpublished = next((item for item in view.unpublished if item.label == label), None)
            if unpublished is not None and not unpublished.retiring:
                self._raise_unpublished_error(unpublished)
            raise RouteUnavailable(Reason.PROFILE_NOT_FOUND)
        if profile.retiring or profile.client_id is None:
            raise RouteUnavailable(Reason.CONNECTION_CHANGED)
        conn = self._connection(profile.directory)
        binding_error: ConnectionError | None = None
        binding = None
        try:
            with self.profiles.profile_fence(
                profile.label, profile.epoch, directory=profile.directory, client_id=profile.client_id,
            ):
                try:
                    binding = conn.binding(expected_client=profile.client_id)
                except ConnectionError as error:
                    binding_error = error
        except ProfileError as error:
            reason = Reason.PROFILE_BUSY if error.code == "profile_storage_busy" else Reason.CONNECTION_CHANGED
            raise RouteUnavailable(reason) from None
        if binding_error is not None:
            raise _mapped_connection_error(binding_error, label=profile.label) from None
        return profile, conn, binding

    def profile_valid(self, label: str, selection_epoch: str, *, directory: Path, client_id: str) -> bool:
        """Return True iff the named published registration still matches (epoch, directory, client_id)."""
        try:
            with self.profiles.profile_fence(
                label, selection_epoch, directory=directory, client_id=client_id,
            ):
                return True
        except ProfileError as error:
            if error.code == "profile_storage_busy":
                raise
            return False

    def profile_fence(self, label: str, selection_epoch: str, *, directory: Path, client_id: str):
        """Hold profiles/state.lock while the named profile matches (epoch, directory, client_id)."""
        @contextmanager
        def _fence():
            try:
                with self.profiles.profile_fence(
                    label, selection_epoch, directory=directory, client_id=client_id,
                ):
                    yield
            except ProfileError as error:
                if error.code == "profile_storage_busy":
                    raise
                raise RouteUnavailable(Reason.CONNECTION_CHANGED) from None

        return _fence()

    @contextmanager
    def _acquire_session_lease(
        self, acquire_via, binding, job, *, label=None, release_gate=None, on_release_result=None,
    ):
        if not self._reviewed:
            raise RouteUnavailable(Reason.QUALIFICATION)

        lease_label = label

        def acquire(profile):
            nonlocal lease_label
            lease_label = profile.label
            conn = self._connection(profile.directory)
            lease_cm = conn.session_lease(
                binding, job, release_gate=release_gate, on_release_result=on_release_result,
            )
            try:
                return lease_cm, lease_cm.__enter__()
            except ConnectionError as error:
                raise _mapped_connection_error(error, label=profile.label) from None

        try:
            lease_cm, lease = acquire_via(acquire)
        except ProfileError as error:
            reason = Reason.PROFILE_BUSY if error.code == "profile_storage_busy" else Reason.CONNECTION_CHANGED
            raise RouteUnavailable(reason) from None

        exc = (None, None, None)
        try:
            yield lease
        except BaseException:
            exc = sys.exc_info()
            raise
        finally:
            try:
                lease_cm.__exit__(*exc)
            except ConnectionError as error:
                mapped = _mapped_connection_error(error, label=lease_label)
                if exc[0] is None:
                    raise mapped from None
                raise mapped from exc[1]

    def profile_session_lease(
        self, label: str, selection_epoch: str, binding, job, *, directory: Path, client_id: str, release_gate=None,
    ):
        """Acquire a session lease for a named published profile atomically under profiles.lock."""
        return self._acquire_session_lease(
            lambda acquire: self.profiles.with_profile(
                label, selection_epoch, acquire, directory=directory, client_id=client_id,
            ),
            binding,
            job,
            label=label,
            release_gate=release_gate,
        )

    def profile_session_lease_with_result(
        self, profile, binding, job, *, release_gate=None, on_release_result=None,
    ):
        """Acquire a named profile session lease and report its store-locked release outcome."""
        return self._acquire_session_lease(
            lambda acquire: self.profiles.with_profile(
                profile.label,
                profile.epoch,
                acquire,
                directory=profile.directory,
                client_id=profile.client_id,
            ),
            binding,
            job,
            label=profile.label,
            release_gate=release_gate,
            on_release_result=on_release_result,
        )

    def selected_fence(self, label, selection_epoch):
        """Return a context manager holding profiles/state.lock while (label, selection_epoch) is active."""
        @contextmanager
        def _fence():
            try:
                with self.profiles.selected_fence(label, selection_epoch):
                    yield
            except ProfileError as error:
                reason = Reason.PROFILE_BUSY if error.code == "profile_storage_busy" else Reason.CONNECTION_CHANGED
                raise RouteUnavailable(reason) from None

        return _fence()

    def canary_fenced_write(self, label, selection_epoch, conn, binding, action):
        """Execute a final client write under profiles.lock -> store.lock."""
        try:
            return conn.fenced_write(binding, lambda: self.selected_fence(label, selection_epoch), action)
        except ConnectionError as error:
            raise _mapped_connection_error(error, label=label) from None

    def session_lease(self, label, selection_epoch, binding, job):
        """Acquire a concurrent session lease atomically under the profile registry mutex."""
        return self._acquire_session_lease(
            lambda acquire: self.profiles.with_selected(label, selection_epoch, acquire),
            binding,
            job,
            label=label,
        )

    def connect(self, label, *, handoff=None):
        if not self._reviewed:
            raise RouteUnavailable(Reason.QUALIFICATION)
        try:
            self._connection(self._state / "registrations").require_prerequisites()
        except ConnectionError as error:
            raise _mapped_connection_error(error, label=label) from None
        with self.profiles.connect_candidate(
            label, reclaim=lambda profile: self._connection(profile.directory).reclaimable_registration(
                abandoned_attempt=True,
            ),
        ) as candidate:
            self._connect_candidate(candidate, handoff)

    def _connect_candidate(self, candidate, handoff):
        connection = self._connection(candidate.profile.directory)
        try:
            def publish(client_id):
                return self.profiles.publish(
                    candidate, client_id, self._require_idle, all_saved_check=self._require_all_idle,
                )

            saved = connection.saved_registration()
            if saved is None:
                connection.connect(
                    installation_host=candidate.profile.host_id, publication=publish,
                    authorization=lambda: self.profiles.authorize(candidate), handoff=handoff,
                )
            else:
                client_id, binding = saved
                with publish(client_id):
                    connection.require_active(binding)
        except ConnectionError as error:
            raise _mapped_connection_error(error, label=candidate.profile.label) from None

    def _collect_retirement_hosts(self):
        hosts = {}
        view = self.profiles.snapshot()
        for profile in (*view.saved, *view.unpublished):
            try:
                proof = self._connection(profile.directory).physical_host_for_retirement()
            except (ConnectionError, OSError):
                proof = None
            if proof is not None:
                hosts[profile.directory] = proof
        return hosts

    def _begin_disconnect_pass(self, physical_hosts, retired_dirs, retirements, *, label: str | None = None):
        def has_leases(profile):
            if profile.directory in retired_dirs:
                return True
            try:
                bound = profile.client_id is not None
                return self._connection(profile.directory).has_active_leases(
                    expected_client=profile.client_id if bound else None,
                    require_existing=bound,
                )
            except ConnectionError as error:
                raise _mapped_connection_error(error, label=profile.label) from None

        def retire(profile):
            if profile.directory in retired_dirs:
                return None
            connection = self._connection(profile.directory)
            placement = physical_hosts.get(profile.directory)
            try:
                if (label is None and profile.client_id is not None and not profile.selected
                        and connection.status() == "connected"
                        and not connection.has_active_leases(
                            expected_client=profile.client_id, require_existing=True,
                        )):
                    return False
                bound = profile.client_id is not None
                retirement = connection.begin_disconnect(
                    physical_host=placement,
                    expected_client=profile.client_id if bound else None,
                    require_existing=bound,
                )
            except ConnectionError as error:
                raise _mapped_connection_error(error, label=profile.label) from None
            retired_dirs.add(profile.directory)
            retirements.append((profile.label, connection, retirement))

        self.profiles.begin_disconnect(retire, inactive_filter=has_leases, label=label)

    def disconnect(self, label: str | None = None):
        retirements = []
        retired_dirs = set()
        errors = []
        confirmed = True
        try:
            try:
                self._begin_disconnect_pass(self._collect_retirement_hosts(), retired_dirs, retirements, label=label)
            except RouteUnavailable as error:
                if error.reason not in (Reason.MANAGED_RETIREMENT, Reason.WORKSTATION_UNQUALIFIED):
                    raise
                # One retry with fresh host proofs. Directories retired by the first pass stay retired.
                self._begin_disconnect_pass(self._collect_retirement_hosts(), retired_dirs, retirements, label=label)
        finally:
            for retired_label, connection, retirement in retirements:
                try:
                    if not connection.finish_disconnect(retirement):
                        confirmed = False
                except ConnectionError as error:
                    errors.append((retired_label, error))
        if errors:
            err_label, first_error = errors[0]
            raise _mapped_connection_error(first_error, label=err_label) from None
        return confirmed

    def require_acceptance(self, proposal, *, recovery=None):
        if not self._reviewed:
            raise RouteUnavailable(Reason.QUALIFICATION)
        if recovery is not None:
            with self.profiles.foreground():
                return self._require_selected().require_acceptance(proposal, recovery=recovery)
        return self._require_selected().require_acceptance(proposal)

    def propose(self, approval, *, diagnostic=None):
        with self.profiles.foreground():
            return self._require_selected().propose(approval, diagnostic=diagnostic)

    def prove(self, approval):
        with self.profiles.foreground():
            return self._require_selected().prove(approval)

    @contextmanager
    def recovery_proof(self, approval, source, *, worker_only=False, after_retry=False,
                       trace_only=False, after_trace=False, moderation_trace=False):
        if not self._reviewed:
            raise RouteUnavailable(Reason.QUALIFICATION)
        with self.profiles.foreground():
            proof = self._require_selected().recovery_proof(
                approval, source, worker_only=worker_only, after_retry=after_retry,
                trace_only=trace_only, after_trace=after_trace, moderation_trace=moderation_trace,
            )
            try:
                yield proof
            finally:
                proof.ledger.close()
