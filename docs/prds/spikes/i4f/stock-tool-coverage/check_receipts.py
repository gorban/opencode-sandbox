"""Join pretrusted synthetic fixture receipts. No capture or authentication.

Request identities hash the exact observed request body bytes, excluding
transport framing, in the same domain at worker ingress and at the fake
peer. Peer response identities hash the exact authenticated peer response
bytes in the same domain across both hops, separately from downstream
submitted-frame digests.
"""

import hashlib
import json
import re

MAX_BYTES = 32_768
MAX_TICK = 2**53 - 1
IDENTITY = re.compile(r"[A-Za-z0-9_-]{1,96}")
DIGEST = re.compile(r"[0-9a-f]{64}")
STOCK_BINARY = "9e0cb0e096666f955c3f72d1b517fd2cb5cca65c2876e1012492d955fc974a7b"
MODEL = "openai--harbor/gpt-6.2-sol"
DECLARATIONS = {
    "patch": "9cdcb8150e4303c48c89c72c2fbf5d3b10b2ec44206e420ce642b391a472e28c",
    "glob": "f9f143749d1dd079b8ea60b647d56247c0f61a975cd6987d3c66539e270126c1",
}


class Refusal(ValueError):
    """Only carries a fixed reason code."""


def require(condition, reason):
    if not condition:
        raise Refusal(reason)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "DUPLICATE_KEY")
        result[key] = value
    return result


def reject_number(_):
    raise Refusal("NUMBER")


def integer(raw):
    require(len(raw) <= 16, "NUMBER")
    return int(raw)


def digest(value):
    payload = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def fields(value, names):
    require(type(value) is dict and value.keys() == set(names.split()), "FIELDS")


def identity(value):
    require(type(value) is str and IDENTITY.fullmatch(value), "IDENTITY")


def hash_value(value):
    require(type(value) is str and DIGEST.fullmatch(value), "DIGEST")


def tick(value):
    require(type(value) is int and 0 <= value <= MAX_TICK, "NUMBER")


def enum(value, *options):
    require(type(value) is str and value in options, "ENUM")


def inventory(value):
    require(type(value) is list and len(value) <= len(DECLARATIONS), "INVENTORY")
    names = set()
    for declaration in value:
        fields(declaration, "name type digest")
        identity(declaration["name"])
        enum(declaration["type"], "function")
        hash_value(declaration["digest"])
        require(DECLARATIONS.get(declaration["name"]) == declaration["digest"], "TOOL")
        require(declaration["name"] not in names, "INVENTORY")
        names.add(declaration["name"])


def approval_record(approval):
    fields(approval, "source binary approval registration route model epoch lease generation "
           "job relay slot window_start window_end selected arguments result prefix initial_ingress continuation_ingress "
           "final_projection_shape initial_projection continuation_projection")
    for key in ("source", "initial_projection", "continuation_projection", "arguments", "result", "prefix"):
        hash_value(approval[key])
    require(approval["binary"] == STOCK_BINARY and approval["model"] == MODEL, "STOCK_PIN")
    for key in ("approval", "registration", "route", "epoch", "lease",
                "generation", "job", "relay", "slot"):
        identity(approval[key])
    for key in ("window_start", "window_end"):
        tick(approval[key])
    require(approval["window_start"] < approval["window_end"], "WINDOW")
    inventory(approval["selected"])
    require(len(approval["selected"]) == 1, "TOOL")
    selected = approval["selected"][0]
    for key in ("initial_ingress", "continuation_ingress"):
        inventory(approval[key])
        require(selected in approval[key], "INVENTORY")
    enum(approval["final_projection_shape"], "absent", "empty")


def transfer_record(transfer, approval, binding):
    fields(transfer, "binding lifetime request_id worker_request opened provenance")
    for key in ("lifetime", "request_id"):
        identity(transfer[key])
    hash_value(transfer["binding"])
    hash_value(transfer["worker_request"])
    tick(transfer["opened"])
    require(transfer["binding"] == binding, "BINDING")
    enum(transfer["provenance"], "original-relay-transfer")
    require(approval["window_start"] <= transfer["opened"] < approval["window_end"], "WINDOW")
    return digest(transfer)


def observe_hop(hop, approval, binding, phase):
    fields(hop, "transfer ingress projection settled")
    transfer = transfer_record(hop["transfer"], approval, binding)
    ingress = hop["ingress"]
    initial_prefix = " accepted_prefix" if phase == "initial" else ""
    fields(ingress, "observer transfer request declarations" + initial_prefix)
    enum(ingress["observer"], "worker-ingress")
    hash_value(ingress["transfer"])
    hash_value(ingress["request"])
    inventory(ingress["declarations"])
    require(ingress["transfer"] == transfer
            and ingress["request"] == hop["transfer"]["worker_request"]
            and ingress["declarations"] == approval[phase + "_ingress"], "INGRESS")
    if phase == "initial":
        hash_value(ingress["accepted_prefix"])
        require(ingress["accepted_prefix"] == approval["prefix"], "PREFIX")

    projection = hop["projection"]
    fields(projection, "observer transfer envelope tools_shape declarations")
    enum(projection["observer"], "fake-peer-request")
    hash_value(projection["transfer"])
    hash_value(projection["envelope"])
    inventory(projection["declarations"])
    expected_tools, expected_shape = [], approval["final_projection_shape"]
    if phase == "initial":
        expected_tools, expected_shape = approval["selected"], "present"
    require(projection["transfer"] == transfer
            and projection["envelope"] == approval[phase + "_projection"]
            and projection["tools_shape"] == expected_shape
            and projection["declarations"] == expected_tools, "PROJECTION")
    require(projection["envelope"] != ingress["request"], "PROJECTION")

    settled = hop["settled"]
    fields(settled, "transfer request terminal usage_at eof closed response_class response outcome usage")
    fields(settled["usage"], "input_tokens output_tokens")
    for value in settled["usage"].values():
        tick(value)
    for key in ("transfer", "request", "response"):
        hash_value(settled[key])
    for key in ("terminal", "usage_at", "eof", "closed"):
        tick(settled[key])
    require(settled["transfer"] == transfer and settled["request"] == projection["envelope"],
            "SETTLEMENT")
    enum(settled["outcome"], "committed")
    enum(settled["response_class"], "one_function_call" if phase == "initial" else "text_only")
    require(hop["transfer"]["opened"] <= settled["terminal"] <= settled["usage_at"]
            <= settled["eof"] <= settled["closed"] < approval["window_end"], "CLOSURE")
    return transfer


def consistent_bytes(initial, continuation):
    declarations_by_request = {}
    for hop in (initial, continuation):
        ingress, projection = hop["ingress"], hop["projection"]
        observations = (
            (ingress["request"], ("present", ingress["declarations"])),
            (projection["envelope"], (projection["tools_shape"], projection["declarations"])),
        )
        for request, semantics in observations:
            require(declarations_by_request.setdefault(request, semantics) == semantics,
                    "REQUEST_SEMANTICS")

    # Only continuation requests include the newly completed call and result.
    require(initial["projection"]["envelope"] != continuation["ingress"]["request"]
            and initial["ingress"]["request"] != continuation["projection"]["envelope"],
            "REQUEST_SEMANTICS")

    # The two classified outcomes are one_function_call and text_only. In
    # one byte domain the same authenticated response cannot have both.
    require(initial["settled"]["response"] != continuation["settled"]["response"],
            "RESPONSE_SEMANTICS")


def call_record(call, approval, initial, initial_ref):
    fields(call, "transfer response submitted_response batch tool call_id arguments")
    for key in ("transfer", "response", "submitted_response", "batch", "arguments"):
        hash_value(call[key])
    identity(call["call_id"])
    require(call["transfer"] == initial_ref and call["response"] == initial["settled"]["response"],
            "CALL_BINDING")
    require(call["tool"] == approval["selected"][0]["name"]
            and call["arguments"] == approval["arguments"], "CALL")


def handoff_record(handoff, call, initial, continuation, binding, initial_ref, continuation_ref):
    fields(handoff, "journal binding initial continuation call durable_readback row")
    for key in ("binding", "initial", "continuation", "call"):
        hash_value(handoff[key])
    identity(handoff["journal"])
    tick(handoff["durable_readback"])
    row = handoff["row"]
    fields(row, "sequence batch frame_digest state")
    tick(row["sequence"])
    hash_value(row["batch"])
    hash_value(row["frame_digest"])
    enum(row["state"], "submitted")

    require((handoff["binding"], handoff["initial"], handoff["continuation"], handoff["call"])
            == (binding, initial_ref, continuation_ref, digest(call)), "JOURNAL_BINDING")
    require(row["sequence"] == 1 and row["batch"] == call["batch"]
            and row["frame_digest"] == call["submitted_response"], "HANDOFF")
    require(initial["settled"]["closed"] <= handoff["durable_readback"]
            < continuation["transfer"]["opened"], "HANDOFF_ORDER")


def history_record(history, handoff, call, continuation, prefix, result):
    fields(history, "observer transfer journal ingress_request projected_envelope items")
    enum(history["observer"], "continuation-history")
    for key in ("transfer", "ingress_request", "projected_envelope"):
        hash_value(history[key])
    identity(history["journal"])
    require(history["transfer"] == handoff["continuation"] and history["journal"] == handoff["journal"]
            and history["ingress_request"] == continuation["ingress"]["request"]
            and history["projected_envelope"] == continuation["projection"]["envelope"],
            "HISTORY_BINDING")
    expected = [
        {"type": "accepted_prefix", "digest": prefix},
        {"type": "function_call", "id": call["call_id"], "name": call["tool"],
         "arguments": call["arguments"]},
        {"type": "function_call_output", "id": call["call_id"], "result": result},
    ]
    require(history["items"] == expected, "HISTORY")


def accounting_record(accounting, observer, binding, projected):
    fields(accounting, "observer binding requests title_writes")
    enum(accounting["observer"], observer)
    hash_value(accounting["binding"])
    tick(accounting["title_writes"])
    require(accounting["binding"] == binding and accounting["requests"] == projected
            and accounting["title_writes"] == 0, "ACCOUNTING")


def _decode(payload):
    require(type(payload) is bytes and 0 < len(payload) <= MAX_BYTES, "SIZE")
    return json.loads(payload.decode("utf-8"), object_pairs_hook=unique_object,
                      parse_int=integer, parse_float=reject_number, parse_constant=reject_number)


def _validated_receipts(payload):
    receipts = _decode(payload)
    fields(receipts, "format approval initial continuation call handoff history writer peer")
    enum(receipts["format"], "synthetic-stock-tool-v2")
    approval = receipts["approval"]
    initial, continuation = receipts["initial"], receipts["continuation"]
    approval_record(approval)
    binding = digest(approval)
    initial_ref = observe_hop(initial, approval, binding, "initial")
    continuation_ref = observe_hop(continuation, approval, binding, "continuation")
    require(all(initial["transfer"][key] != continuation["transfer"][key]
                for key in ("lifetime", "request_id", "worker_request")), "TRANSFER_REUSE")

    consistent_bytes(initial, continuation)
    call, handoff = receipts["call"], receipts["handoff"]
    call_record(call, approval, initial, initial_ref)
    handoff_record(handoff, call, initial, continuation, binding, initial_ref, continuation_ref)
    history_record(receipts["history"], handoff, call, continuation,
                   initial["ingress"]["accepted_prefix"], approval["result"])
    projected = [hop["projection"]["envelope"] for hop in (initial, continuation)]
    require(projected[0] != projected[1], "PROJECTION_REUSE")
    accounting_record(receipts["writer"], "physical-submission", binding, projected)
    accounting_record(receipts["peer"], "fake-peer-count", binding, projected)
    return receipts


def check(trusted_receipts):
    """Return a fixed status for a caller-supplied trusted synthetic document."""
    try:
        _validated_receipts(trusted_receipts)
    except Refusal as error:
        return str(error)
    except (ValueError, RecursionError):
        return "JSON"
    return "CONSISTENT_SYNTHETIC"
