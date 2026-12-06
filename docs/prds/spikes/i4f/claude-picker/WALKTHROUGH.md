# Synthetic Claude and OpenAI in the stock Full picker

Parent [I4f staged acceptance](../../../prd_i4f.md). Gate 1 cleared the synthetic
picker slice. The current fixture is based on the merged mixed-launch PR #120 at
`edc6be84390c475ee8ed5b40c80d494f4e153068`.

The disposable operator confirms `claude--personal/opal-v2` with the normal
`oc-sandbox` command. Stock Full OpenCode displays Claude and OpenAI rows for the
same model ID and name. The exercise opens and dismisses the empty `/connect`
dialog, searches for the shared display name, cancels the search, and selects
each named row. For slash commands the driver waits for the stock command
suggestion before sending Enter through the Podman attachment. The composer identifies the selected provider. An explicit
text request after selecting the other row receives the refusal from that exact
slot. The guest checks a bounded host journal for zero parsed, authorized
Responses requests before submission. It waits for one ordinary and one title
refusal on the alternate slot before exiting. After retirement it requires both
brokers' completion records and reconciles the counts with the journal. An audit
append failure poisons that slot's completion record. A marker file is synced
before publication. If the containing directory sync fails, the broker removes
the marker and its supervisor reports failure. The journal covers requests
accepted by the local parser and authorization checks for the Responses endpoint.

The runner projects a verified archive into a private workstation directory.
It replaces only the adapter registry composition and adds a no-tools overlay to
the generated OpenCode config. The existing hardened validator checks that
overlay. The adapter projection uses the public launcher's normal confirmation,
configuration drift checks, admission, worker, relay, and cleanup. Both slots
use the reviewed synthetic lifecycle and have independent route capabilities.
Neither is eligible to send inference. A stubbed prepared-launch regression exercises both actual job readiness logs before
the normal CREATED callback. The portable boundary test checks
authenticated discovery, refusal of ordinary and synthetic title requests with
both local bearers, zero downstream records, and slot socket retirement.

The worker reads a known job file. The worker and both relays must lack the
known-present host credential sentinel, OpenCode auth store, and Claude credential file. The runner checks
that the host source and sentinel are outside their mounts. The worker must
disable native Claude integration and have no Anthropic or OpenAI credentials in
its environment. There is no native Claude child in the composition. The
production Claude registry stays unqualified.

## Portable checks

```sh
python3 -B -m unittest discover -s tests -p 'test_claude_picker_fixture.py'
```

The local loopback check ran the digest-verified stock Full OpenCode binary
against both actual synthetic slot brokers. Startup, browsing, and selecting
rows made zero local requests. Submitting the text on the other row caused an
ordinary and a title request on that route. Both returned 403 and neither
broker recorded a downstream write. The loopback check used a local TCP-to-UDS
forwarder and did not run the public launcher or Podman.

## Disposable guest qualification

Use a fresh unprivileged `oc-claude-picker` account on a disposable Fedora guest
with devbox, SELinux enforcing, rootless Podman, and a working guest session bus.
Give the guest no workstation mounts, secrets, or provider egress. Preload the
pinned images including stock OpenCode 2.3.0. Stage the pinned oh-my-zsh tree
and plugin with their launcher's build receipt for this account. Install the
reviewed Chromium SELinux module on the guest and stage the matching
`~/.local/share/oc-sandbox/policy/installed` receipt before disabling egress.
Do the image builds and setup in the disposable guest with no workstation data.
Use a guest-owned 0700 disk-backed runtime directory if tmpfs is too small.

Start with no fixture pods, volumes, secrets, or containers. A dedicated devbox
that uses the same rootless engine can remain running. Record its full container
ID on the guest and pass it as `--devbox-id FULL_ID`. The driver accepts only
that exact, running `devbox` as the engine baseline. Omit the option when devbox
runs in a separate engine.

Generate a tar with `git archive --format=tar REVIEWED_TREE` and pass its
independently recorded SHA-256 into the guest. Verify the archive as guest root
before extracting the driver. Place the archive and driver in a guest-controlled,
read-only directory whose ancestors the fixture account cannot write. Run from
the dedicated account in devbox with the archive and driver visible there.

```sh
python3 -IBS /path/to/claude_picker_guest.py /path/to/source.tar REVIEWED_SHA256
```

This command applies to the archived #127 single-case driver. Use the case plan
in the named-instance runbook below with the current driver.

The driver confirms the exact initial route, verifies the picker and refusal,
quits through OpenCode's `/exit` command, and requires launcher exit status 0
before checking retirement by the exact worker and relay IDs. Save the archive digest, terminal evidence, `requests.jsonl`, and both
slot audit completion files under `~/.oc-claude-picker`.
The guest controller owns the retained pod, Chromium, volumes, and any failed
resources. Examine the evidence and reset the dedicated engine or discard the
guest from outside it on success or failure. Guest acceptance is open until
those checks and teardown have been observed.

The positive owner-armed text turn remains open. PR #120's owner-challenged
cutover belongs to its separate synthetic proof entry point. PR #112's inert
native child uses a different host-side fixture boundary. A follow-up can qualify
one physical upstream write when that fixture can be attached through the public
launch contract. Mini, live subscription custody, and Claude tool continuations
have separate gates.

## Named Claude instance qualification

The named-instance design in PR #173 uses one independent sealed clone for each
of the following cases. This supersedes the single-case launch command above
for the named fixture.

| Case | Initial composer | Selected refusal target |
| --- | --- | --- |
| `claude-work` | `claude/personal` | `claude/work` |
| `claude-personal` | `claude/work` | `claude/personal` |
| `openai-personal` | `claude/personal` | `openai/personal` |

For each clone, the outside controller verifies the no-mount baseline, closed
egress and SELinux Enforcing before launch. Freeze the reviewed source archive,
stock v2.3.0 ELF and worker, relay and Chromium image IDs. Record the seal in
`guest-seal.json`. Stage the driver, archive and case plan under a root-owned
path with no group or other write access from the filesystem root down. Use a
different plan, run ID, clone ID, boot ID and private bundle directory for each
case. The controller plan is a JSON object containing:

- `case`, `run_id` (32 lowercase hex characters), `clone_id` (64 lowercase hex
  characters identifying the externally attested clone) and `boot_id` (the
  exact physical guest boot UUID).
- `archive_sha256`, `stock_sha256` and `seal_sha256` for the reviewed source tar,
  pinned ELF and original controller seal bytes.
- `config_digest` from the design's managed-config digest column for this case.
- `images` with exact lower-case 64-hex image IDs under `worker`, `relay` and
  `chromium`. Strip the `sha256:` prefix.
- `devbox_id`, which is either null or the full ID of the permitted same-engine
  devbox. Set `baseline` to an object with empty arrays under `pods`, `volumes` and
  `secrets`. Its `containers` array is empty or contains only that devbox ID.

From the dedicated devbox account in that sealed clone, run:

```sh
python3 -IBS /opt/oc-picker/claude_picker_guest.py /opt/oc-picker/source.tar \
  REVIEWED_SHA256 --case-plan /opt/oc-picker/case-plan.json
```

Copy the case's `~/.oc-claude-picker` evidence files to the controller without the
private marker or projected source. Verify the exact retained identities and
inventory. The normal managed launch retires the four worker and relay roles
and retains its verified pod, infra and Chromium with `oc-chrome` and
`oc-openai-home`. The unused `oc-home` volume must be absent. The outside
controller performs the final cleanup, then verifies the stopped or discarded
clone. Do not resume or reuse any clone after the case starts. On failure retain
the evidence and start again with fresh identifiers and a new clone.

After cleanup, independently write `outer-receipt.json` for each bundle. It
records `case`, `run_id`, `clone_id`, `boot_id`, `seal_sha256`,
`plan_sha256` for the independently staged plan bytes and `result_sha256` for
the copied in-guest result. Set `verified_cleanup` and `stopped_or_discarded` to
true only after the corresponding controller checks succeed and the guest
driver exited normally. Keep the original `guest-seal.json` with each bundle.

Verify all three bundles outside the guest:

```sh
python3 -IBS tests/claude_picker_guest.py --verify-matrix WORK_BUNDLE PERSONAL_BUNDLE OPENAI_BUNDLE
```

This reconciles copies and case bindings against the controller's receipts,
then checks the frozen plan, role and inventory identities, retired slot audits
and stock terminal frames against each case's expected selection and refusal.
The outside controller remains responsible for proving the guest egress seal,
cleanup and stop. Portable tests cover closed local dispatch, admission and
case records. Sealed stock acceptance remains open until the three guest
runs produce complete evidence.
