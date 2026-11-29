"""Private projection and entry point for the inert Claude text adapter."""

from dataclasses import dataclass

from oc_providers.contracts import (
    RELAY_PORT_MAX, RELAY_PORT_MIN, is_valid_instance_label, is_valid_model_slug, scoped_provider_id,
)

from .text_turn import HostGrant


@dataclass(frozen=True)
class ClaudeTextAdapter:
    """The caller supplies the holder. The adapter has no launcher registration."""

    label: str
    model: str

    def __post_init__(self):
        if not is_valid_instance_label(self.label) or not is_valid_model_slug(self.model):
            raise ValueError("Invalid Claude text route")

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

    def issue_grant(self, root, *, credential_generation, selection_epoch, exposure_digest,
                    deadline, request_target):
        """Create a fresh inert job. The adapter has no recovery or reissue path."""
        return HostGrant(
            root, route=self.scoped_id, model=self.model, credential_generation=credential_generation,
            selection_epoch=selection_epoch, exposure_digest=exposure_digest, deadline=deadline,
            request_target=request_target,
        )

    def lower_request(self, raw, *, grant):
        return grant.authorize_request(raw, route=self.scoped_id, model=self.model)
