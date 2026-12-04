"""Private projection and entry point for the inert Claude text adapter."""

from dataclasses import dataclass, field

from oc_providers.contracts import (
    ActiveBinding, ExposureHoldSummary, InstancePreflight, ProviderInstanceSpec, ProviderIntegrityError,
    RELAY_PORT_MAX, RELAY_PORT_MIN, ReadinessState, is_valid_instance_label, is_valid_model_slug, scoped_provider_id,
)
from oc_providers.prepared_route import PreparedRouteBinding

from .text_turn import HostGrant


def _prepared_config_refused():
    return ProviderIntegrityError("claude_prepared_config_refused")


def _same_text(observed, expected):
    return type(observed) is str and observed == expected


def _matches_registration(handle, expected):
    return (
        type(handle) is ActiveBinding
        and _same_text(handle.provider, expected.provider)
        and _same_text(handle.label, expected.label)
        and _same_text(handle.registration_id, expected.registration_id)
        and _same_text(handle.generation, expected.generation)
        and _same_text(handle.selection_epoch, expected.selection_epoch)
    )


def _matches_exposure(hold, digest):
    if hold is None:
        return digest is None
    return type(hold) is ExposureHoldSummary and _same_text(hold.digest, digest)


@dataclass(frozen=True)
class ClaudeTextAdapter:
    """The caller supplies the holder. The adapter has no launcher registration."""

    label: str
    model: str
    prepared_binding: PreparedRouteBinding | None = field(default=None, kw_only=True, repr=False)

    def __post_init__(self):
        if not is_valid_instance_label(self.label) or not is_valid_model_slug(self.model):
            raise ValueError("Invalid Claude text route")
        binding = self.prepared_binding
        if binding is not None and (
            type(binding) is not PreparedRouteBinding
            or binding.registration.provider != "claude"
            or binding.registration.label != self.label
            or binding.auth_mode != "subscription"
            or binding.model != self.model
        ):
            raise _prepared_config_refused()

    @property
    def scoped_id(self):
        return scoped_provider_id("claude", self.label)

    def provider_entry(self, *, port, worker_token):
        if (type(port) is not int or not RELAY_PORT_MIN <= port <= RELAY_PORT_MAX
                or type(worker_token) is not str or not worker_token or not worker_token.isascii()):
            raise ValueError("Invalid Claude fixture relay metadata")
        return {
            "name": f"Claude Subscription ({self.label})",
            "package": "@opencode/ai/providers/openai-compatible/responses",
            "settings": {
                "baseURL": f"http://127.0.0.1:{port}/v1", "apiKey": worker_token,
                "store": False, "include": ["reasoning.encrypted_content"],
            },
            "models": {
                self.model: {
                    "name": f"{self.model} - {self.label}",
                    "capabilities": {"tools": False, "input": ["text"], "output": ["text"]},
                    "limit": {"context": 65536, "output": 1024},
                },
            },
        }

    def provider_config_entry(
        self,
        preflight: InstancePreflight,
        *,
        port: int,
        worker_token: str,
        display_label: str | None = None,
    ) -> dict:
        """Render only the prepared row supplied by the host route owner."""
        binding = self.prepared_binding
        if binding is None or type(preflight) is not InstancePreflight:
            raise _prepared_config_refused()
        spec = preflight.spec
        if (
            type(spec) is not ProviderInstanceSpec
            or not _same_text(spec.kind, "claude")
            or not _same_text(spec.auth_mode, binding.auth_mode)
            or not _same_text(spec.label, self.label)
            or spec.enabled is not True
            or preflight.readiness is not ReadinessState.READY
        ):
            raise _prepared_config_refused()
        models = preflight.models
        if (
            type(models) is not tuple or len(models) != 1 or not _same_text(models[0], self.model)
            or not _same_text(preflight.route_policy, binding.route_policy)
            or not _matches_registration(preflight.handle, binding.registration)
            or not _matches_exposure(preflight.exposure_hold, binding.exposure_digest)
            or (display_label is not None and not _same_text(display_label, self.label))
        ):
            raise _prepared_config_refused()
        return self.provider_entry(port=port, worker_token=worker_token)

    def issue_grant(self, root, *, credential_generation, selection_epoch, exposure_digest,
                    deadline, request_target):
        """Create a fresh inert job. The adapter has no recovery or reissue path."""
        return HostGrant(
            root, route=self.scoped_id, model=self.model, credential_generation=credential_generation,
            selection_epoch=selection_epoch, exposure_digest=exposure_digest, deadline=deadline,
            request_target=request_target, prepared_binding=self.prepared_binding,
        )

    def lower_request(self, raw, *, grant):
        return grant.authorize_request(raw, route=self.scoped_id, model=self.model)
