"""Verify the measured cold-reopen model catalog without granting inference."""

from dataclasses import dataclass, field
import json
import re

from oc_providers.contracts import is_valid_model_slug

from .account_binding import AccountBindingError, MetadataOperation
from .enrollment import EnrollmentMetadataError, _bounded_object, _exchange_observed, _valid_identifier
from .metadata_destination import MetadataRoute
from .token_diagnostic import PostTokenStage, observe_post_token


_CATALOG_REQUIRED_FIELDS = frozenset({"models", "defaultAgentModelId", "agentModelSorts"})
_MODEL_REQUIRED_FIELDS = frozenset(
    {"displayName", "model", "modelProvider", "apiProvider", "maxTokens", "maxOutputTokens"}
)
_CATALOG_LIMIT = MetadataRoute.FETCH_AVAILABLE_MODELS.value[-1]
_MAX_CATALOG_MODELS = 128
_MAX_PICKER_MODELS = 64
_MAX_MODEL_KEYS = 32
_MAX_JSON_DEPTH = 8
_MAX_LIST_ITEMS = 128
_MAX_SCALAR_BYTES = 1024
_MAX_OUTPUT_TOKENS = 65_535
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")


@dataclass(frozen=True, slots=True)
class CatalogModelSpec:
    """Host-normalized, zero-raw-text model capability record from cold observation."""

    id: str
    tools: bool = True
    context_limit: int = 65_536
    output_limit: int = _MAX_OUTPUT_TOKENS

    def to_record_dict(self) -> dict[str, object]:
        return {
            "context_limit": self.context_limit,
            "id": self.id,
            "output_limit": self.output_limit,
            "tools": self.tools,
        }


@dataclass(frozen=True, slots=True)
class VerifiedColdCatalog:
    body: bytes = field(repr=False)
    gemini_models: tuple[str, ...]
    model_specs: tuple[CatalogModelSpec, ...] = ()
    truncated: bool = False

    def __reduce_ex__(self, _protocol):
        raise TypeError("Google native catalog reply must remain in memory")


def _label(value):
    return type(value) is str and 0 < len(value) <= 256 and value.isprintable()


def _max_tokens(value):
    return type(value) is int and 0 < value < (1 << 31)


def _check_json_structure(value, depth: int = 0) -> bool:
    if depth > _MAX_JSON_DEPTH:
        return False
    if value is None or type(value) in (bool, int, float):
        return True
    if type(value) is str:
        return (
            _SURROGATE_RE.search(value) is None
            and len(value.encode("utf-8")) <= _MAX_SCALAR_BYTES
        )
    if type(value) is list:
        return len(value) <= _MAX_LIST_ITEMS and all(
            _check_json_structure(item, depth + 1) for item in value
        )
    if type(value) is dict:
        if depth >= 2 and len(value) > _MAX_MODEL_KEYS:
            return False
        return all(
            type(k) is str
            and _SURROGATE_RE.search(k) is None
            and len(k.encode("utf-8")) <= 128
            and _check_json_structure(v, depth + 1)
            for k, v in value.items()
        )
    return False


def _optional_bool(model: dict, key: str) -> bool | None:
    if key not in model:
        return None
    val = model[key]
    if type(val) is not bool:
        raise EnrollmentMetadataError("Unexpected Google cold catalog boolean capability flag")
    return val


def _model(value):
    if (
        type(value) is not dict
        or not _MODEL_REQUIRED_FIELDS.issubset(value)
        or len(value) > _MAX_MODEL_KEYS
        or not _label(value["displayName"])
        or not all(_valid_identifier(value[key]) for key in ("model", "modelProvider", "apiProvider"))
        or not all(_max_tokens(value[key]) for key in ("maxTokens", "maxOutputTokens"))
    ):
        return False
    return _check_json_structure(value, depth=2)


def _group(value, models):
    return (
        type(value) is dict
        and {"displayName", "modelIds"}.issubset(value)
        and len(value) <= _MAX_MODEL_KEYS
        and _label(value["displayName"])
        and type(value["modelIds"]) is list
        and len(value["modelIds"]) <= len(models)
        and all(type(model) is str and model in models for model in value["modelIds"])
    )


def _section(value, models):
    return (
        type(value) is dict
        and {"displayName", "groups"}.issubset(value)
        and len(value) <= _MAX_MODEL_KEYS
        and _label(value["displayName"])
        and type(value["groups"]) is list
        and len(value["groups"]) <= 32
        and all(_group(group, models) for group in value["groups"])
    )


def _is_eligible_gemini_model(name: str, model: dict) -> CatalogModelSpec | None:
    if (
        model["modelProvider"] != "MODEL_PROVIDER_GOOGLE"
        or model["apiProvider"] != "API_PROVIDER_GOOGLE_GEMINI"
        or not is_valid_model_slug(name)
    ):
        return None
    if _optional_bool(model, "isInternal") is True or _optional_bool(model, "deprecated") is True:
        return None
    if _optional_bool(model, "supportsText") is False:
        return None
    tools_flag = _optional_bool(model, "supportsTools")
    fn_flag = _optional_bool(model, "supportsFunctionCalling")
    supports_tools = (tools_flag is not False) and (fn_flag is not False)
    return CatalogModelSpec(
        id=name,
        tools=supports_tools,
        context_limit=int(model["maxTokens"]),
        output_limit=min(int(model["maxOutputTokens"]), _MAX_OUTPUT_TOKENS),
    )


def _order_and_cap_specs(
    eligible: dict[str, CatalogModelSpec],
    *,
    default_id: str,
    sorts: list,
) -> tuple[tuple[CatalogModelSpec, ...], bool]:
    ordered_ids: list[str] = []
    seen: set[str] = set()

    def _add(model_id: str) -> None:
        if model_id in eligible and model_id not in seen:
            seen.add(model_id)
            ordered_ids.append(model_id)

    _add(default_id)
    for section in sorts:
        for group in section["groups"]:
            for model_id in group["modelIds"]:
                _add(model_id)
    for model_id in sorted(eligible):
        _add(model_id)

    truncated = len(ordered_ids) > _MAX_PICKER_MODELS
    capped = tuple(eligible[mid] for mid in ordered_ids[:_MAX_PICKER_MODELS])
    return capped, truncated


def _observe_catalog_details(body) -> tuple[tuple[str, ...], tuple[CatalogModelSpec, ...], bool]:
    fields = _bounded_object(body, _CATALOG_LIMIT)
    if not _CATALOG_REQUIRED_FIELDS.issubset(fields) or len(fields) > _MAX_MODEL_KEYS:
        raise EnrollmentMetadataError("Unexpected Google cold catalog envelope")
    models, default, sorts = (fields[key] for key in ("models", "defaultAgentModelId", "agentModelSorts"))
    if (
        type(models) is not dict
        or not 1 <= len(models) <= _MAX_CATALOG_MODELS
        or type(default) is not str
        or default not in models
        or any(not _valid_identifier(name) or not _model(model) for name, model in models.items())
        or type(sorts) is not list
        or len(sorts) > 32
        or any(not _section(section, models) for section in sorts)
        or not _check_json_structure(fields, depth=0)
    ):
        raise EnrollmentMetadataError("Unexpected Google cold catalog metadata")
    eligible: dict[str, CatalogModelSpec] = {}
    for name, model in models.items():
        spec = _is_eligible_gemini_model(name, model)
        if spec is not None:
            eligible[name] = spec
    specs, truncated = _order_and_cap_specs(eligible, default_id=default, sorts=sorts)
    return tuple(spec.id for spec in specs), specs, truncated


def _observe_catalog(body):
    models, _specs, _truncated = _observe_catalog_details(body)
    return models


def verify_cold_catalog(*, proof, load_reply, authorization, body, deadline, spend, destination, post_diagnostic=None):
    """Verify the catalog on the same bearer and project as the preceding load call."""
    with observe_post_token(post_diagnostic, PostTokenStage.COLD_CATALOG, EnrollmentMetadataError, AccountBindingError):
        if type(authorization) is not bytes or not authorization.startswith(b"Bearer "):
            raise EnrollmentMetadataError("Invalid Google cold catalog authorization")
        proof.require_metadata_bearer(MetadataOperation.FETCH_AVAILABLE_MODELS, authorization[7:])
        project = _bounded_object(load_reply.body, 4096).get("cloudaicompanionProject")
        request = _bounded_object(body, 1024)
        if not _valid_identifier(project) or request != {"project": project}:
            raise EnrollmentMetadataError("Google cold catalog project does not match the verified load reply")
    route = MetadataRoute.FETCH_AVAILABLE_MODELS
    response, observed = _exchange_observed(
        route, authorization=authorization, body=json.dumps(request).encode("ascii"), deadline=deadline,
        spend=spend, destination=destination, post_diagnostic=post_diagnostic,
    )
    with observe_post_token(post_diagnostic if observed else None, PostTokenStage.COLD_CATALOG,
                            EnrollmentMetadataError):
        models, specs, truncated = _observe_catalog_details(response)
        return VerifiedColdCatalog(response, models, specs, truncated)
