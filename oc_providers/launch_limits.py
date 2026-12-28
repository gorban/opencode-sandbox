"""Provider-agnostic per-instance and launch request, concurrency, and token limits."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from contextlib import contextmanager, suppress
from dataclasses import dataclass
import math
import secrets
import threading
import time

from .contracts import ProviderIntegrityError

DEFAULT_MAX_REQUESTS_PER_INSTANCE = 1_000
MAX_REQUESTS_PER_INSTANCE_CEILING = 50_000
DEFAULT_MAX_TOTAL_REQUESTS_PER_LAUNCH = 2_000
MAX_TOTAL_REQUESTS_PER_LAUNCH_CEILING = 100_000
DEFAULT_MAX_CONCURRENT_REQUESTS = 4
MAX_CONCURRENT_REQUESTS_CEILING = 8
CLAUDE_MAX_CONCURRENT_REQUESTS = 1
DEFAULT_MAX_USAGE_TOKENS_PER_INSTANCE = 150_000_000
MIN_USAGE_TOKENS_LIMIT = 1_050_000
MAX_USAGE_TOKENS_PER_INSTANCE_CEILING = 2_000_000_000
DEFAULT_MAX_TOTAL_USAGE_TOKENS_PER_LAUNCH = 300_000_000
MAX_TOTAL_USAGE_TOKENS_PER_LAUNCH_CEILING = 4_000_000_000

OPENAI_UPSTREAM_INPUT_LIMIT = 922_000
OPENAI_UPSTREAM_OUTPUT_LIMIT = 128_000
SERVER_OVERHEAD_TOKENS = 16_384
MAX_CONSECUTIVE_MISSING_USAGE = 3
MAX_PREWRITE_BACKOFF_SECONDS = 60
CONCURRENCY_RETRY_AFTER_SECONDS = 2
WARNING_PCTS = (80, 95)

ALLOWED_WARNING_TOKENS = frozenset({
    "instance:80", "instance:95",
    "launch_total:80", "launch_total:95",
    "usage_instance:80", "usage_instance:95",
    "usage_launch_total:80", "usage_launch_total:95",
    "uncertain_charge", "telemetry_missing",
})


def require_int_range(name: str, value: object, minimum: int, maximum: int) -> int:
    """Validate a strict integer (rejecting bool and out-of-range values)."""
    if not isinstance(value, int) or type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be an integer between {minimum} and {maximum}")
    return value


def resolve_effective_instance_limits(launch: object, spec: object) -> tuple[int, int, int]:
    """Return effective (max_requests, max_concurrent, max_usage_tokens) for one admitted instance.

    Shared by pre-launch disclosure and runtime budget construction so notice and enforcement cannot drift.
    """
    base_req = getattr(launch, "max_requests_per_instance", DEFAULT_MAX_REQUESTS_PER_INSTANCE)
    base_conc = getattr(launch, "max_concurrent_requests", DEFAULT_MAX_CONCURRENT_REQUESTS)
    base_tok = getattr(launch, "max_usage_tokens_per_instance", DEFAULT_MAX_USAGE_TOKENS_PER_INSTANCE)
    total_req = getattr(launch, "max_total_requests_per_launch", DEFAULT_MAX_TOTAL_REQUESTS_PER_LAUNCH)
    ovr_req = getattr(spec, "max_requests_per_instance", None)
    ovr_conc = getattr(spec, "max_concurrent_requests", None)
    ovr_tok = getattr(spec, "max_usage_tokens_per_instance", None)
    eff_req = ovr_req if ovr_req is not None else base_req
    eff_conc_raw = ovr_conc if ovr_conc is not None else base_conc
    eff_conc = min(eff_conc_raw, eff_req, total_req)
    if getattr(spec, "kind", None) == "claude":
        eff_conc = min(eff_conc, CLAUDE_MAX_CONCURRENT_REQUESTS)
    eff_tok = ovr_tok if ovr_tok is not None else base_tok
    return eff_req, eff_conc, eff_tok


def has_replayed_reasoning_items(outbound_body: Mapping[str, object]) -> bool:
    """Return True if outbound input contains any replayed reasoning or encrypted_content item."""
    items = outbound_body.get("input")
    if not isinstance(items, (list, tuple)):
        return False
    return any(
        type(item) is dict and (item.get("type") == "reasoning" or "encrypted_content" in item)
        for item in items
    )


def compute_worst_case_turn_tokens(
    final_outbound_utf8_bytes: int,
    *,
    has_replayed_encrypted_reasoning: bool,
    upstream_input_limit: int = OPENAI_UPSTREAM_INPUT_LIMIT,
    upstream_output_limit: int = OPENAI_UPSTREAM_OUTPUT_LIMIT,
    max_delegated_attempts: int = 1,
) -> tuple[int, int, int]:
    """Compute sound (worst_case_input, worst_case_output, worst_case_total) bounds for one turn."""
    require_int_range("final_outbound_utf8_bytes", final_outbound_utf8_bytes, 0, 100_000_000)
    require_int_range("upstream_input_limit", upstream_input_limit, 1, 100_000_000)
    require_int_range("upstream_output_limit", upstream_output_limit, 1, 100_000_000)
    require_int_range("max_delegated_attempts", max_delegated_attempts, 1, 64)
    if has_replayed_encrypted_reasoning:
        wc_in = upstream_input_limit
    else:
        wc_in = min(upstream_input_limit, max(1, final_outbound_utf8_bytes) + SERVER_OVERHEAD_TOKENS)
    wc_out = upstream_output_limit
    return wc_in, wc_out, max_delegated_attempts * (wc_in + wc_out)


class BudgetExceededError(RuntimeError):
    """Fail-closed per-instance or launch limit refusal (never carries host paths or secrets)."""

    def __init__(
        self,
        code: str,
        *,
        http_status: int,
        scope_label: str,
        used: int,
        limit: int,
        retry_after: int | None = None,
        uncertain_charges: int = 0,
    ) -> None:
        super().__init__(code)
        self.code = code
        self.http_status = http_status
        self.scope_label = scope_label
        self.used = used
        self.limit = limit
        self.retry_after = retry_after
        self.uncertain_charges = uncertain_charges

    def user_message(self) -> str:
        """Build a strictly redacted, user-facing refusal message for OpenCode chat."""
        note = f" ({self.uncertain_charges} uncertain charge(s) included)" if self.uncertain_charges > 0 else ""
        switch_hint = (
            "Switch to another enabled provider in the picker, start a new oc-sandbox launch, "
            "or adjust providers.toml."
        )
        launch_hint = "Start a new oc-sandbox launch or adjust providers.toml."
        messages = {
            "instance_request_limit_reached": (
                f"Per-launch request limit reached for {self.scope_label} ({self.used}/{self.limit}){note}. "
                f"{switch_hint}"
            ),
            "launch_total_request_limit_reached": (
                f"Per-launch total request limit reached ({self.used}/{self.limit}). {launch_hint}"
            ),
            "instance_usage_limit_reached": (
                f"Per-launch token usage limit reached for {self.scope_label} ({self.used}/{self.limit}){note}. "
                f"{switch_hint}"
            ),
            "launch_total_usage_limit_reached": (
                f"Per-launch total token usage limit reached ({self.used}/{self.limit}). {launch_hint}"
            ),
            "instance_concurrency_limit_reached": (
                f"Concurrent request limit reached for {self.scope_label} ({self.used}/{self.limit}). "
                "Wait for an active turn or subagent to finish."
            ),
            "instance_prewrite_backoff": (
                f"Temporary pre-write backoff active for {self.scope_label} after repeated interrupted attempts. "
                f"Retry in {self.retry_after or 1}s."
            ),
            "overage_hold": (
                f"{self.scope_label} is closed for the rest of this launch because observed usage exceeded "
                f"the reserved worst-case bound. {switch_hint}"
            ),
            "telemetry_missing_hold": (
                f"{self.scope_label} is closed for the rest of this launch after {MAX_CONSECUTIVE_MISSING_USAGE} "
                f"consecutive completed responses without readable usage. {switch_hint}"
            ),
            "post_run_state_anomaly": (
                f"{self.scope_label} is closed because a post-run safety check detected an unexpected state "
                f"or unconfirmed process exit. {switch_hint}"
            ),
            "previous_run_not_finished": (
                f"{self.scope_label} is closed because a previous run did not finish cleanly. {switch_hint}"
            ),
        }
        return messages.get(self.code, f"Request refused by launch budget ({self.code}). {launch_hint}")


@dataclass(frozen=True)
class BudgetClaim:
    """Immutable pre-write budget snapshot for atomic SSE headers and post-lock settlement."""

    claim_id: str
    scoped_id: str
    used: int
    limit: int
    remaining: int
    total_used: int
    total_limit: int
    worst_case_input: int
    worst_case_output: int
    worst_case_units: int
    warnings: tuple[str, ...]
    reserved_attempts: int = 1


_WARNING_TOKEN_MAP: dict[tuple[str, int], str] = {
    (prefix, pct): f"{prefix}:{pct}"
    for prefix in ("instance", "launch_total", "usage_instance", "usage_launch_total")
    for pct in WARNING_PCTS
}


def _latch_threshold_warnings(
    prefix: str, used: int, limit: int, warned: set[int]
) -> list[str]:
    emitted: list[str] = []
    for pct in WARNING_PCTS:
        mark = (limit * pct) // 100
        if 0 < mark < limit and used >= mark and pct not in warned:
            warned.add(pct)
            emitted.append(_WARNING_TOKEN_MAP[(prefix, pct)])
    return emitted


class LaunchBudgetCoordinator:
    """Single-lock coordinator owning all per-instance budgets and launch totals for one launch."""

    def __init__(
        self,
        *,
        max_total_requests: int = DEFAULT_MAX_TOTAL_REQUESTS_PER_LAUNCH,
        max_total_usage_tokens: int = DEFAULT_MAX_TOTAL_USAGE_TOKENS_PER_LAUNCH,
        clock: Callable[[], float] | None = None,
    ) -> None:
        require_int_range(
            "max_total_requests_per_launch", max_total_requests, 1, MAX_TOTAL_REQUESTS_PER_LAUNCH_CEILING,
        )
        require_int_range(
            "max_total_usage_tokens_per_launch",
            max_total_usage_tokens,
            MIN_USAGE_TOKENS_LIMIT,
            MAX_TOTAL_USAGE_TOKENS_PER_LAUNCH_CEILING,
        )
        self._lock = threading.Lock()
        self._clock: Callable[[], float] = clock if clock is not None else time.monotonic
        self.max_total_requests = max_total_requests
        self.max_total_usage_tokens = max_total_usage_tokens
        self._total_used = 0
        self._total_usage_used = 0
        self._total_warned: set[int] = set()
        self._total_usage_warned: set[int] = set()
        self._instances: dict[str, InstanceRequestBudget] = {}
        self._account_keys: dict[str, str] = {}
        self._held_accounts: dict[str, str] = {}
        self._account_hold_origins: dict[str, str] = {}
        self._account_stop_callbacks: dict[str, dict[object, tuple[str, Callable[[], None]]]] = {}

    def budget_for(
        self,
        scoped_id: str,
        display_name: str,
        *,
        max_requests: int = DEFAULT_MAX_REQUESTS_PER_INSTANCE,
        max_concurrent: int = DEFAULT_MAX_CONCURRENT_REQUESTS,
        max_usage_tokens: int = DEFAULT_MAX_USAGE_TOKENS_PER_INSTANCE,
    ) -> InstanceRequestBudget:
        """Create or return the monotonic per-instance budget for scoped_id in this launch."""
        if type(scoped_id) is not str or not scoped_id:
            raise ValueError("scoped_id must be a non-empty string")
        if type(display_name) is not str or not display_name:
            raise ValueError("display_name must be a non-empty string")
        require_int_range("max_requests_per_instance", max_requests, 1, MAX_REQUESTS_PER_INSTANCE_CEILING)
        conc_ceiling = min(MAX_CONCURRENT_REQUESTS_CEILING, max_requests, self.max_total_requests)
        require_int_range("max_concurrent_requests", max_concurrent, 1, conc_ceiling)
        require_int_range(
            "max_usage_tokens_per_instance",
            max_usage_tokens,
            MIN_USAGE_TOKENS_LIMIT,
            MAX_USAGE_TOKENS_PER_INSTANCE_CEILING,
        )
        limits = (max_requests, max_concurrent, max_usage_tokens)
        with self._lock:
            existing = self._instances.get(scoped_id)
            if existing is not None:
                if existing.display_name != display_name or existing.limits_tuple() != limits:
                    raise ProviderIntegrityError(
                        "budget_limit_mismatch",
                        "Restarted slot identity or budget limits changed within the same launch.",
                    )
                return existing
            budget = InstanceRequestBudget(
                self, scoped_id, display_name, max_requests, max_concurrent, max_usage_tokens,
            )
            self._instances[scoped_id] = budget
            return budget

    def bind_account_key(self, scoped_id: str, account_key: str) -> None:
        """Associate a slot's scoped_id with its durable account_key for cross-slot latching."""
        with self._lock:
            self._account_keys[scoped_id] = account_key
            held_reason = self._held_accounts.get(account_key)
            budget = self._instances.get(scoped_id)
            if held_reason is not None and budget is not None and budget._held_reason is None:
                budget._held_reason = held_reason

    def register_account_stop(
        self, account_key: str, scoped_id: str, callback: Callable[[], None],
    ) -> Callable[[], None]:
        """Register a broker stop, including a broker created after a hold was latched."""
        token = object()
        with self._lock:
            held = account_key in self._held_accounts
            if not held:
                self._account_stop_callbacks.setdefault(account_key, {})[token] = (scoped_id, callback)
        if held:
            self._dispatch_account_stop(callback)

        def unregister() -> None:
            with self._lock:
                callbacks = self._account_stop_callbacks.get(account_key)
                if callbacks is not None:
                    callbacks.pop(token, None)
                    if not callbacks:
                        self._account_stop_callbacks.pop(account_key, None)

        return unregister

    def latch_account_hold(self, account_key: str, reason: str, *, origin: str | None = None) -> None:
        """Latch every linked budget and request peer stops outside the coordinator lock."""
        with self._lock:
            self._held_accounts.setdefault(account_key, reason)
            if origin is not None:
                self._account_hold_origins.setdefault(account_key, origin)
            for sid, key in self._account_keys.items():
                if key == account_key:
                    budget = self._instances.get(sid)
                    if budget is not None and budget._held_reason is None:
                        budget._held_reason = reason
            stops = self._account_stop_callbacks.pop(account_key, {})
        for scoped_id, stop in stops.values():
            if scoped_id != origin:
                self._dispatch_account_stop(stop)

    @staticmethod
    def _dispatch_account_stop(callback: Callable[[], None]) -> None:
        def notify() -> None:
            with suppress(Exception):
                callback()

        with suppress(RuntimeError):
            threading.Thread(target=notify, name="oc-account-stop", daemon=True).start()

    def post_exit_summary_lines(self) -> list[str]:
        """Return concise non-TTY/post-exit summary lines if any notable budget event occurred."""
        lines: list[str] = []
        with self._lock:
            for budget in self._instances.values():
                line = budget._summary_line_unlocked()
                if line is not None:
                    lines.append(line)
            if self._total_warned or self._total_usage_warned:
                lines.append(
                    f"Launch total: {self._total_used}/{self.max_total_requests} requests, "
                    f"{self._total_usage_used:,}/{self.max_total_usage_tokens:,} tokens."
                )
        return lines


class InstanceRequestBudget:
    """Thread-safe per-instance launch budget coordinated with LaunchBudgetCoordinator."""

    def __init__(
        self,
        coordinator: LaunchBudgetCoordinator,
        scoped_id: str,
        display_name: str,
        max_requests: int,
        max_concurrent: int,
        max_usage_tokens: int,
    ) -> None:
        self._coord = coordinator
        self.scoped_id = scoped_id
        self.display_name = display_name
        self.max_requests = max_requests
        self.max_concurrent = max_concurrent
        self.max_usage_tokens = max_usage_tokens
        self._used = 0
        self._inflight = 0
        self._usage_used = 0
        self._uncertain_charges = 0
        self._consecutive_missing_usage = 0
        self._consecutive_prewrite_aborts = 0
        self._prewrite_backoff_until = 0.0
        self._held_reason: str | None = None
        self._refusals = 0
        self._warned: set[int] = set()
        self._usage_warned: set[int] = set()
        self._pending_uncertain_notice = False
        self._pending_telemetry_missing_notice = False
        self._unsettled_claims: dict[str, BudgetClaim] = {}

    def limits_tuple(self) -> tuple[int, int, int]:
        return (self.max_requests, self.max_concurrent, self.max_usage_tokens)

    def require_capacity_for_claim(self, *, worst_case_units: int, attempts: int) -> None:
        """Check configured capacity for one claim before opening a provider slot."""
        for setting, limit, minimum in (
            ("max_requests_per_instance", self.max_requests, attempts),
            ("max_total_requests_per_launch", self._coord.max_total_requests, attempts),
            ("max_usage_tokens_per_instance", self.max_usage_tokens, worst_case_units),
            ("max_total_usage_tokens_per_launch", self._coord.max_total_usage_tokens, worst_case_units),
        ):
            if limit < minimum:
                raise ProviderIntegrityError(
                    "insufficient_claim_capacity", f"{self.display_name} requires {setting} of at least {minimum:,}.",
                )

    @property
    def consecutive_missing_usage(self) -> int:
        with self._coord._lock:
            return self._consecutive_missing_usage

    def bind_account_key(self, account_key: str) -> None:
        self._coord.bind_account_key(self.scoped_id, account_key)

    def latch_hold(self, reason: str, *, account_key: str | None = None) -> None:
        with self._coord._lock:
            target_key = account_key if account_key is not None else self._coord._account_keys.get(self.scoped_id)
            if self._held_reason is None:
                self._held_reason = reason
        if target_key is not None:
            self._coord.latch_account_hold(target_key, reason, origin=self.scoped_id)

    def register_account_stop(self, account_key: str, callback: Callable[[], None]) -> Callable[[], None]:
        return self._coord.register_account_stop(account_key, self.scoped_id, callback)

    def account_stop_latched(self, account_key: str) -> bool:
        with self._coord._lock:
            return account_key in self._coord._held_accounts

    def owns_account_hold_notice(self, account_key: str) -> bool:
        with self._coord._lock:
            return self._coord._account_hold_origins.get(account_key, self.scoped_id) == self.scoped_id

    def _summary_line_unlocked(self) -> str | None:
        notable = bool(
            self._warned or self._usage_warned or self._uncertain_charges
            or self._consecutive_missing_usage or self._held_reason or self._refusals
        )
        if not notable:
            return None
        parts = [
            f"{self.display_name}: {self._used}/{self.max_requests} requests",
            f"{self._usage_used:,}/{self.max_usage_tokens:,} tokens",
        ]
        if self._uncertain_charges:
            parts.append(f"{self._uncertain_charges} uncertain charge(s)")
        if self._held_reason:
            parts.append(f"closed ({self._held_reason})")
        return " | ".join(parts)

    def _refuse_unlocked(
        self,
        code: str,
        *,
        http_status: int,
        scope_label: str,
        used: int,
        limit: int,
        retry_after: int | None = None,
    ) -> None:
        self._refusals += 1
        raise BudgetExceededError(
            code,
            http_status=http_status,
            scope_label=scope_label,
            used=used,
            limit=limit,
            retry_after=retry_after,
            uncertain_charges=self._uncertain_charges,
        )

    def _check_holds_and_caps_unlocked(self, worst_case_units: int, attempts: int) -> None:
        if self._held_reason is not None:
            self._refuse_unlocked(
                self._held_reason,
                http_status=400,
                scope_label=self.display_name,
                used=self._used,
                limit=self.max_requests,
            )
        if self._used + attempts > self.max_requests:
            self._refuse_unlocked(
                "instance_request_limit_reached",
                http_status=400,
                scope_label=self.display_name,
                used=self._used,
                limit=self.max_requests,
            )
        if self._coord._total_used + attempts > self._coord.max_total_requests:
            self._refuse_unlocked(
                "launch_total_request_limit_reached",
                http_status=400,
                scope_label="launch",
                used=self._coord._total_used,
                limit=self._coord.max_total_requests,
            )
        if self._usage_used + worst_case_units > self.max_usage_tokens:
            self._refuse_unlocked(
                "instance_usage_limit_reached",
                http_status=400,
                scope_label=self.display_name,
                used=self._usage_used,
                limit=self.max_usage_tokens,
            )
        if self._coord._total_usage_used + worst_case_units > self._coord.max_total_usage_tokens:
            self._refuse_unlocked(
                "launch_total_usage_limit_reached",
                http_status=400,
                scope_label="launch",
                used=self._coord._total_usage_used,
                limit=self._coord.max_total_usage_tokens,
            )

    def _check_transient_unlocked(self) -> None:
        remaining = self._prewrite_backoff_until - self._coord._clock()
        if remaining > 0.0:
            retry_after = max(1, min(MAX_PREWRITE_BACKOFF_SECONDS, math.ceil(remaining)))
            self._refuse_unlocked(
                "instance_prewrite_backoff",
                http_status=429,
                scope_label=self.display_name,
                used=self._consecutive_prewrite_aborts,
                limit=MAX_PREWRITE_BACKOFF_SECONDS,
                retry_after=retry_after,
            )
        eff_concurrent = 1 if self._consecutive_prewrite_aborts > 0 else self.max_concurrent
        if self._inflight >= eff_concurrent:
            self._refuse_unlocked(
                "instance_concurrency_limit_reached",
                http_status=429,
                scope_label=self.display_name,
                used=self._inflight,
                limit=eff_concurrent,
                retry_after=CONCURRENCY_RETRY_AFTER_SECONDS,
            )

    @contextmanager
    def attempt(self, *, worst_case_units: int, attempts: int = 1):
        """Reserve inflight BEFORE refresh/models/TLS; release on every path; apply non-blocking backoff."""
        require_int_range("worst_case_units", worst_case_units, 1, MAX_TOTAL_USAGE_TOKENS_PER_LAUNCH_CEILING)
        require_int_range("attempts", attempts, 1, 64)
        state: dict[str, object] = {"claimed": False, "claim": None}
        with self._coord._lock:
            self._check_holds_and_caps_unlocked(worst_case_units, attempts)
            self._check_transient_unlocked()
            self._inflight += 1
        budget_refused = False
        try:
            yield state
        except BudgetExceededError:
            budget_refused = True
            raise
        finally:
            with self._coord._lock:
                self._inflight -= 1
                if not state["claimed"] and not budget_refused and not state.get("skip_backoff"):
                    self._consecutive_prewrite_aborts += 1
                    delay = min(MAX_PREWRITE_BACKOFF_SECONDS, 1 << min(self._consecutive_prewrite_aborts - 1, 6))
                    now = self._coord._clock()
                    self._prewrite_backoff_until = max(self._prewrite_backoff_until, now + delay)

    def check_claimable(self, *, worst_case_units: int, attempts: int = 1) -> None:
        """Read-only pre-write check before mutating proof latch or possible-send tracking."""
        require_int_range("worst_case_units", worst_case_units, 1, MAX_TOTAL_USAGE_TOKENS_PER_LAUNCH_CEILING)
        require_int_range("attempts", attempts, 1, 64)
        with self._coord._lock:
            self._check_holds_and_caps_unlocked(worst_case_units, attempts)

    def recheck_reserved_claim(self, claim: BudgetClaim) -> None:
        """Check admission for a write already covered by an existing reservation."""
        with self._coord._lock:
            if self._unsettled_claims.get(claim.claim_id) is not claim:
                raise ProviderIntegrityError("unknown_budget_claim", "The active reservation could not be verified.")
            self._check_holds_and_caps_unlocked(0, 0)

    def _collect_warnings_unlocked(self) -> tuple[str, ...]:
        warnings: list[str] = []
        warnings.extend(_latch_threshold_warnings("instance", self._used, self.max_requests, self._warned))
        warnings.extend(
            _latch_threshold_warnings(
                "launch_total", self._coord._total_used, self._coord.max_total_requests, self._coord._total_warned,
            )
        )
        warnings.extend(
            _latch_threshold_warnings("usage_instance", self._usage_used, self.max_usage_tokens, self._usage_warned)
        )
        warnings.extend(
            _latch_threshold_warnings(
                "usage_launch_total",
                self._coord._total_usage_used,
                self._coord.max_total_usage_tokens,
                self._coord._total_usage_warned,
            )
        )
        if self._pending_uncertain_notice:
            self._pending_uncertain_notice = False
            warnings.append("uncertain_charge")
        if self._pending_telemetry_missing_notice:
            self._pending_telemetry_missing_notice = False
            warnings.append("telemetry_missing")
        return tuple(warnings)

    def claim_before_write(
        self,
        state: dict[str, object],
        *,
        worst_case_input: int,
        worst_case_output: int,
        attempts: int = 1,
        claim_id: str | None = None,
        replacing: tuple[BudgetClaim, int, int] | None = None,
    ) -> BudgetClaim:
        """Pure in-memory atomic debit strictly before first upstream byte; zero I/O."""
        require_int_range("worst_case_input", worst_case_input, 1, 100_000_000)
        require_int_range("worst_case_output", worst_case_output, 1, 100_000_000)
        require_int_range("attempts", attempts, 1, 64)
        resolved_id = claim_id if claim_id is not None else ("clm_" + secrets.token_hex(12))
        wc_total = attempts * (worst_case_input + worst_case_output)
        with self._coord._lock:
            extra_units, extra_requests = wc_total, attempts
            if replacing is not None:
                old, charged_units, charged_requests = replacing
                if self._unsettled_claims.get(old.claim_id) is not old:
                    raise ProviderIntegrityError("unknown_budget_claim", "The active reservation could not be verified.")
                extra_units += charged_units - old.worst_case_units
                extra_requests += charged_requests - old.reserved_attempts
            self._check_holds_and_caps_unlocked(extra_units, extra_requests)
            self._used += attempts
            self._coord._total_used += attempts
            self._usage_used += wc_total
            self._coord._total_usage_used += wc_total
            # Keep both reservations until the durable handoff succeeds.
            warnings = self._collect_warnings_unlocked() if replacing is None else ()
            claim = BudgetClaim(
                claim_id=resolved_id,
                scoped_id=self.scoped_id,
                used=self._used,
                limit=self.max_requests,
                remaining=max(0, self.max_requests - self._used),
                total_used=self._coord._total_used,
                total_limit=self._coord.max_total_requests,
                worst_case_input=attempts * worst_case_input,
                worst_case_output=attempts * worst_case_output,
                worst_case_units=wc_total,
                warnings=warnings,
                reserved_attempts=attempts,
            )
            self._unsettled_claims[claim.claim_id] = claim
            state["claimed"] = True
            state["claim"] = claim
            state["attempts"] = attempts
            return claim

    def abort_unwritten_claim(self, state: dict[str, object], claim: BudgetClaim) -> None:
        """Pure in-memory rollback when durable pre-write journaling fails BEFORE any upstream byte."""
        attempts = int(state.get("attempts", 1))
        with self._coord._lock:
            if self._unsettled_claims.pop(claim.claim_id, None) is not None:
                self._used -= attempts
                self._coord._total_used -= attempts
                self._usage_used -= claim.worst_case_units
                self._coord._total_usage_used -= claim.worst_case_units
            state["claimed"] = False
            state["claim"] = None

    def _reset_backoff_unlocked(self) -> None:
        self._consecutive_prewrite_aborts = 0
        self._prewrite_backoff_until = 0.0

    def _settle_verified_usage_unlocked(
        self, claim: BudgetClaim, in_tok: int, out_tok: int, observed_attempts: int | None,
    ) -> str:
        if type(in_tok) is not int or type(out_tok) is not int or in_tok < 0 or out_tok < 0:
            raise ProviderIntegrityError("invalid_usage_tuple", "Usage counts must be non-negative integers.")
        self._consecutive_missing_usage = 0
        self._reset_backoff_unlocked()
        total = in_tok + out_tok
        component_over = in_tok > claim.worst_case_input or out_tok > claim.worst_case_output
        attempt_delta = 0 if observed_attempts is None else observed_attempts - claim.reserved_attempts
        self._used += attempt_delta
        self._coord._total_used += attempt_delta
        if component_over or total > claim.worst_case_units or attempt_delta > 0:
            if total > claim.worst_case_units:
                delta = total - claim.worst_case_units
                self._usage_used += delta
                self._coord._total_usage_used += delta
            self._held_reason = "overage_hold"
            return "overage_hold"
        refund = claim.worst_case_units - total
        self._usage_used -= refund
        self._coord._total_usage_used -= refund
        return "ok"

    def record_completed_usage(
        self,
        claim: BudgetClaim,
        *,
        actual_usage: tuple[int, int] | None,
        upstream_completed: bool,
        observed_attempts: int | None = None,
        free_requests: int = 0,
    ) -> str:
        """One-shot settlement called in finally: whenever attempt_state['claimed'] is True."""
        with self._coord._lock:
            if observed_attempts is not None and (type(observed_attempts) is not int or observed_attempts < 0):
                raise ProviderIntegrityError("invalid_observed_attempts", "Observed attempts must be a non-negative integer.")
            require_int_range("free_requests", free_requests, 0, 32)
            if self._unsettled_claims.pop(claim.claim_id, None) is None:
                raise ProviderIntegrityError(
                    "duplicate_or_unknown_budget_settlement",
                    "Budget claim was already settled or unknown.",
                )
            if actual_usage is not None:
                if type(actual_usage) is not tuple or len(actual_usage) != 2:
                    raise ProviderIntegrityError(
                        "invalid_usage_tuple",
                        "Verified usage values must be a 2-tuple of non-negative integers.",
                    )
                outcome = self._settle_verified_usage_unlocked(claim, actual_usage[0], actual_usage[1], observed_attempts)
                self._used += free_requests
                self._coord._total_used += free_requests
                return outcome
            self._used += free_requests
            self._coord._total_used += free_requests
            if upstream_completed:
                self._reset_backoff_unlocked()
                self._consecutive_missing_usage += 1
                if self._consecutive_missing_usage >= MAX_CONSECUTIVE_MISSING_USAGE:
                    self._held_reason = "telemetry_missing_hold"
                    return "telemetry_missing_hold"
                self._pending_telemetry_missing_notice = True
                return "telemetry_missing_warn"
            self._uncertain_charges += 1
            self._pending_uncertain_notice = True
            return "uncertain_charged"

    def record_settled_output_correction(self, extra_tokens: int) -> None:
        """Charge additional settled output tokens reconciled at turn end for earlier placeholder steps."""
        if type(extra_tokens) is not int or extra_tokens < 0:
            raise ProviderIntegrityError(
                "invalid_usage_tuple",
                "Usage correction must be a non-negative integer.",
            )
        if extra_tokens == 0:
            return
        with self._coord._lock:
            self._usage_used += extra_tokens
            self._coord._total_usage_used += extra_tokens

    def record_unreserved_free_request(self) -> None:
        with self._coord._lock:
            self._used += 1
            self._coord._total_used += 1

    def record_retirement_charge(self, *, tokens: int, attempts: int) -> None:
        """Record usage that may already have occurred and cannot be refused retroactively."""
        require_int_range("tokens", tokens, 1, MAX_TOTAL_USAGE_TOKENS_PER_LAUNCH_CEILING)
        require_int_range("attempts", attempts, 1, 64)
        with self._coord._lock:
            self._used += attempts
            self._coord._total_used += attempts
            self._usage_used += tokens
            self._coord._total_usage_used += tokens
            self._uncertain_charges += 1
            self._pending_uncertain_notice = True
