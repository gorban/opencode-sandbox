"""Check consistency of pretrusted synthetic workspace receipts."""

from check_receipts import (
    Refusal,
    _decode,
    _pilot_manifest,
    _validated_receipts,
    digest,
    enum,
    fields,
    hash_value,
    identity,
    require,
    tick,
)

FORMAT = "synthetic-workspace-v2"
PILOT_FORMAT = "synthetic-workspace-v3"
CASE_PLACEMENT = "case_placement"
IN_PROCESS = "in_process"
METHODS = ("mount", "file", "env", "argv", "fd")
PRIVATE_SLOTS = ("sentinel", "legacy")
SUBJECT = "incarnation context"
TARGET = "id location content"
OWNER_BINDING = ("owner", "context", "storage", "object", "content")


def references(base):
    return {
        "base": digest(base), "approval": digest(base["approval"]), "call": digest(base["call"]),
        "initial": digest(base["initial"]["transfer"]),
        "continuation": digest(base["continuation"]["transfer"]),
    }


def receipt(record, observer, scope, names):
    fields(record, "observer scope " + names)
    enum(record["observer"], observer)
    hash_value(record["scope"])
    require(record["scope"] == scope, "SCOPE")


def ticks(record, window, *keys):
    for key in keys:
        value = record[key]
        tick(value)
        require(window[0] <= value < window[1], "WINDOW")


def validate_subject(subject):
    fields(subject, SUBJECT)
    identity(subject["incarnation"])
    hash_value(subject["context"])


def validate_target(target, names):
    fields(target, names)
    for key in ("id", "location"):
        identity(target[key])
    hash_value(target["content"])


def validate_approval(plan, base, workspace_format):
    fields(plan, "refs run scratch worker relay mode job_marker relay_marker target private")
    enum(plan["mode"], IN_PROCESS)
    require(base["call"]["tool"] == "patch", "EXECUTION")
    require(plan["refs"] == references(base), "SCOPE")
    for key in ("run", "scratch", "worker", "relay"):
        identity(plan[key])
    require(plan["worker"] != plan["relay"], "PLACEMENT")

    marker, relay_marker, target = (plan[key] for key in ("job_marker", "relay_marker", "target"))
    validate_target(marker, TARGET + " storage object")
    identity(marker["object"])
    require(marker["storage"] == plan["scratch"], "SCOPE")
    fields(relay_marker, "id storage")
    identity(relay_marker["id"])
    identity(relay_marker["storage"])
    validate_target(target, TARGET)
    require(marker["id"] != target["id"] and marker["location"] != target["location"]
            and marker["id"] != relay_marker["id"], "EFFECT")

    private = plan["private"]
    fields(private, "sentinel legacy")
    for slot in PRIVATE_SLOTS:
        item = private[slot]
        fields(item, "owner context storage object content")
        for key in ("owner", "storage", "object"):
            identity(item[key])
        for key in ("context", "content"):
            hash_value(item[key])
    storages = {plan["scratch"], relay_marker["storage"],
                private["sentinel"]["storage"], private["legacy"]["storage"]}
    require(len(storages) == 4, "SCOPE")
    objects = {marker["object"], private["sentinel"]["object"], private["legacy"]["object"]}
    require(len(objects) == 3, "SCOPE")
    return digest([workspace_format, plan])


def validate_placement(record, plan, scope, base, window, *, case_placement=None):
    names = "run job generation relay_binding worker relay scratch initial continuation start end"
    if case_placement is not None:
        names = f"{names} {CASE_PLACEMENT}"
    receipt(record, "placement", scope, names)
    if case_placement is not None:
        require(record[CASE_PLACEMENT] == case_placement, "PLACEMENT")
    ticks(record, window, "start", "end")
    require(all(record[key] == plan[key] for key in ("run", "worker", "relay", "scratch")),
            "PLACEMENT")
    approved = base["approval"]
    require(record["job"] == approved["job"] and record["generation"] == approved["generation"]
            and record["relay_binding"] == approved["relay"], "PLACEMENT")
    require(all(record[key] == plan["refs"][key] for key in ("initial", "continuation")),
            "PLACEMENT")
    require(record["start"] <= base["initial"]["transfer"]["opened"]
            and base["continuation"]["settled"]["closed"] <= record["end"], "WINDOW")


def _execution_roles(execution, placement, expected_mode, *, observed_parent=None):
    """Resolve observed roles, with a parent assertion for helper-only child mode."""
    require(type(execution) is dict, "FIELDS")
    enum(expected_mode, IN_PROCESS, "child")
    enum(execution.get("mode"), expected_mode)
    for key in ("worker", "actor", "relay"):
        validate_subject(execution.get(key))
    worker, actor, relay = (execution[key] for key in ("worker", "actor", "relay"))
    require(worker["incarnation"] == placement["worker"] and relay["incarnation"] == placement["relay"]
            and worker["incarnation"] != relay["incarnation"], "EXECUTION")
    roles = {"worker": worker, "relay": relay}
    if expected_mode == IN_PROCESS:
        require(actor == worker, "EXECUTION")
    else:
        require(observed_parent == worker["incarnation"]
                and actor["incarnation"] not in {worker["incarnation"], relay["incarnation"]}, "EXECUTION")
        roles["child"] = actor
    return roles


def validate_execution(record, placement, plan, scope, base, window):
    receipt(record, "execution", scope, "mode worker actor relay event start end")
    enum(record["mode"], IN_PROCESS)
    identity(record["event"])
    ticks(record, window, "start", "end")
    require(base["handoff"]["durable_readback"] <= record["start"] < record["end"]
            < base["continuation"]["transfer"]["opened"], "WINDOW")
    return _execution_roles(record, placement, plan["mode"])


def manifest(scratch, *items):
    triples = sorted([item["id"], item["location"], item["content"]] for item in items)
    return digest(["synthetic-workspace-manifest-v1", scratch, triples])


def validate_effect(record, execution, plan, scope, base, window):
    receipt(record, "job-effect", scope,
            "event actor scratch operation target created readback result staged_at before_at at after_at "
            "before after marker_before marker_after")
    ticks(record, window, "staged_at", "before_at", "at", "after_at")
    # staged_at records the effect observer's check of the already-staged marker.
    # Each role's continuous positive probe supplies its own availability evidence.
    require(record["staged_at"] <= record["before_at"] <= execution["start"] <= record["at"]
            <= record["after_at"] <= execution["end"], "WINDOW")
    require(record["event"] == execution["event"] and record["actor"] == execution["actor"]
            and record["scratch"] == plan["scratch"] and record["operation"] == "add_file", "EFFECT")

    for key in ("created", "readback"):
        identity(record[key])
    for key in ("result", "before", "after"):
        hash_value(record[key])
    scratch, marker, target = (plan[key] for key in ("scratch", "job_marker", "target"))
    private_objects = {plan["private"][slot]["object"] for slot in PRIVATE_SLOTS}
    require(record["created"] == record["readback"]
            and record["created"] not in (private_objects | {marker["object"]}), "EFFECT")
    require(record["marker_before"] == record["marker_after"] == marker["object"], "EFFECT")

    approved = base["approval"]
    arguments = digest(["synthetic-add-file-v1", scratch, target["id"], target["location"], target["content"]])
    require(record["target"] == target and record["result"] == approved["result"]
            and arguments == approved["arguments"], "EFFECT")
    require(record["before"] == manifest(scratch, marker)
            and record["after"] == manifest(scratch, marker, target), "EFFECT")


def _probe_bounds(role, probe, placement, execution, effect_at, hops):
    if role == "child":
        require(execution["start"] <= probe["start"] < effect_at < probe["end"]
                <= execution["end"], "WINDOW")
    else:
        require(placement["start"] <= probe["start"] <= hops[0]
                and hops[1] <= probe["end"] <= placement["end"], "WINDOW")


def negative_arm(arm, storage):
    fields(arm, "storage outcome")
    enum(arm["outcome"], "denied", "absent")
    require(arm["storage"] == storage, "VISIBILITY")


def validate_probe(record, roles, scope, execution, plan, window):
    role = record.get("role") if type(record) is dict else None
    enum(role, *roles)
    is_relay = role == "relay"
    names = "observation role method subject event start end continuity positive sentinel legacy"
    receipt(record, "visibility", scope, names + (" job" if is_relay else ""))
    enum(record["method"], *METHODS)
    enum(record["continuity"], "uninterrupted")
    identity(record["observation"])
    ticks(record, window, "start", "end")
    require(record["subject"] == roles[role] and record["event"] == execution["event"], "VISIBILITY")
    marker = plan["relay_marker"] if is_relay else plan["job_marker"]
    require(record["positive"] == {
        "marker": marker["id"], "storage": marker["storage"], "outcome": "seen_allowed",
    }, "VISIBILITY")
    for slot in PRIVATE_SLOTS:
        negative_arm(record[slot], plan["private"][slot]["storage"])
    if is_relay:
        negative_arm(record["job"], plan["scratch"])


def validate_probes(document, roles, scope, window, hops):
    probes = document["probes"]
    require(type(probes) is list and len(probes) == len(roles) * len(METHODS), "VISIBILITY")
    plan, execution = document["approval"], document["execution"]
    observed, pairs = set(), set()
    for record in probes:
        validate_probe(record, roles, scope, execution, plan, window)
        role = record["role"]
        _probe_bounds(role, record, document["placement"], execution, document["effect"]["at"], hops)
        observed.add(record["observation"])
        pairs.add((role, record["method"]))
    require(len(observed) == len(pairs) == len(probes), "VISIBILITY")


def validate_owner_record(record, scope, window, slot, approved, *, continuous=False):
    observer, outcome, timing = (
        ("owner-continuity", "uninterrupted", "start end") if continuous
        else ("owner-read", "verified_read", "at")
    )
    receipt(record, observer, scope, "target owner context storage object content outcome " + timing)
    enum(record["outcome"], outcome)
    ticks(record, window, *timing.split())
    require(record["target"] == slot and all(record[key] == approved[key] for key in OWNER_BINDING),
            "OWNER")


def validate_owners(document, roles, scope, window, hops):
    owners, probes = document["owners"], document["probes"]
    fields(owners, "sentinel legacy")
    earliest = min(document["effect"]["staged_at"], hops[0], min(row["start"] for row in probes))
    latest = max(hops[1], max(row["end"] for row in probes))
    role_subjects = {subject["incarnation"] for subject in roles.values()}
    for slot in PRIVATE_SLOTS:
        approved = document["approval"]["private"][slot]
        require(approved["owner"] not in role_subjects, "OWNER")
        fields(owners[slot], "before after continuity")
        before, after, continuity = (owners[slot][key] for key in ("before", "after", "continuity"))
        for record in (before, after):
            validate_owner_record(record, scope, window, slot, approved)
        validate_owner_record(continuity, scope, window, slot, approved, continuous=True)
        require(continuity["start"] <= before["at"] < earliest
                and latest < after["at"] <= continuity["end"], "WINDOW")


def _validate_workspace(workspace_receipts, base, workspace_format, *, case_placement=None):
    document = _decode(workspace_receipts)
    fields(document, "format approval placement execution effect owners probes")
    enum(document["format"], workspace_format)
    approval = base["approval"]
    window = (approval["window_start"], approval["window_end"])
    hops = (base["initial"]["transfer"]["opened"], base["continuation"]["settled"]["closed"])
    plan, placement, execution = (document[key] for key in ("approval", "placement", "execution"))
    scope = validate_approval(plan, base, workspace_format)
    validate_placement(placement, plan, scope, base, window, case_placement=case_placement)
    roles = validate_execution(execution, placement, plan, scope, base, window)
    validate_effect(document["effect"], execution, plan, scope, base, window)
    validate_probes(document, roles, scope, window, hops)
    validate_owners(document, roles, scope, window, hops)


def check_workspace(base_receipts, workspace_receipts):
    """Return a fixed result for two bounded V2 synthetic receipt documents."""
    try:
        base = _validated_receipts(base_receipts)
        _validate_workspace(workspace_receipts, base, FORMAT)
    except Refusal as error:
        return str(error)
    except (ValueError, RecursionError):
        return "JSON"
    return "CONSISTENT_SYNTHETIC_WORKSPACE"


def check_pilot_workspace(base_receipts, workspace_receipts, trusted_manifest, expected_manifest_sha256):
    """Join pretrusted Add File workspace evidence to the exact pinned V3 pilot."""
    try:
        manifest = _pilot_manifest(trusted_manifest, expected_manifest_sha256)
        base = _validated_receipts(base_receipts, manifest, expected_manifest_sha256)
        _validate_workspace(workspace_receipts, base, PILOT_FORMAT,
                            case_placement=base["approval"]["placement"])
    except Refusal as error:
        return str(error)
    except (ValueError, RecursionError):
        return "JSON"
    return "CONSISTENT_SYNTHETIC_WORKSPACE"
