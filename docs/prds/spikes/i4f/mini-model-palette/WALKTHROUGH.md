# I4f Gate 1 · Open the stock Mini model palette with Ctrl-P

Parent [I4f](../../../prd_i4f.md) · [I4d Mini and model picker](../../../prd_i4d.md#default-multi-provider-launch-and---mini-ui-mode)

Review base is main at `ddb54bde1fcb23ffb6bfbcaedbc57edf328edb12`. Security and general
design review are open.

The [sealed picker proof at f88b1e9](https://github.com/gorban/opencode-sandbox/blob/f88b1e91321d254b9216be480cc8beae6e377f6a/docs/prds/spikes/i4f/google-picker/WALKTHROUGH.md)
observed that Podman's default Ctrl-P, Ctrl-Q detach sequence withholds a lone Ctrl-P from
stock OpenCode Mini. The fixture sends Ctrl-A afterward to flush the pending key. The
ordinary Mini launch should open the Commands palette on Ctrl-P alone, then allow the
operator to choose **Switch model**. Apply the change to the supervised managed worker
attach for explicit `oc-sandbox --mini` and bare `oc-sandbox` when trusted launch config
selects Mini. The [Podman start](https://docs.podman.io/en/stable/markdown/podman-start.1.html)
and [Podman attach](https://docs.podman.io/en/stable/markdown/podman-attach.1.html)
manuals document the empty detach sequence.

## Attach behavior

Use the resolved `plan.ui_mode` that selects the stock frontend command. Thread it from
`_run_multi_slot_session` through `_attach_session_worker` to `_launch_agent_tty`. The
only new Podman operand is the fixed literal `--detach-keys=`, placed after `start -ai`
and before the existing selector for Mini. This disables Podman's keyboard detach on
that supervised attach. Mini's existing exit and the supervisor's cancellation stay
available. The Full argv, including its existing detach settings, stays byte-for-byte
identical. The legacy shell attach and injected proof runners follow their existing paths.

```text
create and verify the worker for the resolved managed launch plan
if using prepared custody, verify the worker receipt and release the creation guard
    before invoking the real attach
for Mini, choose a one-element argv suffix containing "--detach-keys="
for Full, choose an empty suffix
execute the existing fixed host bridge and local Podman argv:
    <existing Podman options> start -ai <suffix> <existing exact selector>
observe normal exit or follow the existing exact-worker stop and transport reap
on successful prepared attach, verify the existing positive exact-ID event
run the existing supervisor teardown and report the resulting status
```

The host-resolved frontend mode is the only input to the choice. The worker, terminal
bytes, picker state, environment and arbitrary TOML strings cannot supply a Podman
argument. Preserve the fixed host bridge, scrubbed environment, prepared selector,
positive attach evidence, launch guard ordering, cancellation and cleanup. The change
carries no provider authority. Keep the registry, approved routes, model eligibility,
billing, exposure, credentials, mounts, egress, and relay and provider transports on
their existing paths. A palette action continues to have only the authority of the
existing route. [I3a worker credential isolation](../../../prd_i3a.md) and the
[public text Gate 1](https://github.com/gorban/opencode-sandbox/pull/145) still govern
credential custody and synthetic public inference. The proposed code uses the attach
path already on main. [#125](https://github.com/gorban/opencode-sandbox/pull/125)
and [#133](https://github.com/gorban/opencode-sandbox/pull/133) affect nearby launch
seams, so verify attach and cleanup again on the exact merge candidate after either lands.

### Unsupported Podman

Check the installed Podman with a disposable real attach in acceptance. If it rejects
the empty argument, that launch attempt fails through the existing nonzero-status and
cleanup path. Never retry a prepared worker with another attach or change global
`containers.conf`. Preserve recovery evidence if cleanup is uncertain. A supported version that rejects the argument blocks release
of this candidate for that version. Its operational fallback is to keep the existing
launcher and use Ctrl-P then Ctrl-A at the Mini prompt. Record the affected version
and independently verify the fallback. Review any alternate detach chord or automatic
compatibility path at Gate 1 before implementing it.

## Implementation checks

Keep the production change in `oc_openai/session_broker.py`. Extend
`tests/test_openai_session_admission.py` with mocked host process and Podman control
calls. Use a scratch home and state. Capture the full argv and scrubbed environment.
Assert the exact Mini suffix after `start -ai`, with no other argv change, including
prepared attach options and the verified full worker ID selector. Cover both prepared
and unprepared real attach paths and preserve the injected proof runner path. Resolve
Mini once through explicit `--mini` and once through the trusted launch configuration.
Check exact existing argv in Full, including `--no-mini` overriding a Mini default.
For prepared positive attach keep the same evidence verification, and for option
rejection and cancellation require the existing nonzero or cancellation outcome,
verified stop and reap as applicable, normal cleanup, and no second start. Run the new
argv regression against previous main in a scratch copy with Podman stubbed and record
its failure before verifying the candidate passes.

## Attended Podman proof

Use the exact archived candidate and pinned stock OpenCode in a disposable rootless
Fedora guest with SELinux Enforcing, a dedicated fixture account and private Podman
store, and no workstation credential store or provider egress. Record the archive,
OpenCode and Podman versions, tool-free synthetic composition, and guest inventory.
Reuse the synthetic discovery arrangement from [#128](https://github.com/gorban/opencode-sandbox/pull/128)
as fixture evidence only. Keep all routes closed to inference and independently count
upstream writes. The test enters through the ordinary `oc-sandbox` launcher and the
real supervised attach, with the stock frontend and a PTY. A private direct call to
the frontend cannot qualify the change.

| Case | Required evidence |
|---|---|
| Mini, explicit flag and trusted config default | In fresh launches send a single Ctrl-P at the idle prompt. Observe **Commands** before any further input and open **Switch model**. Verify the intended scoped synthetic row. Navigate and close the palette with zero upstream writes. Capture the actual Mini attach argv without secret values. |
| Full parity | Launch Full on the same synthetic config with `--no-mini`. Verify the existing Full picker opens, its scoped row is visible, and the Full attach argv has its previous form. |
| Normal exit and cancellation | Exit one attached Mini normally. Cancel a separate Mini with the workstation launcher still supervising it. Verify the attach transport is reaped, the worker and relays are retired by exact IDs, and the retained set matches the existing pod and sidecar contract. Retire the disposable guest resources by verified ownership and record final inventory. |
| Previous source | In a separate fresh case on previous main with default Podman detach settings, lone Ctrl-P does not open Commands within the bounded wait. Ctrl-A flushes the key and the palette appears, confirming that the UI itself is responsive. |

Record the relevant [repository gates](../../../../../AGENTS.md#gates-before-a-commit-and-before-asking-for-review):
`git diff --check`, `bash -n` for changed scripts, and the pass/fail count from real Podman
`tests/security.sh`. The implementation touches managed instance attach. Run real
`tests/parallel.sh` through the isolated runner for that implementation. Run pinned quality,
the focused regression and the guest proof on the exact implementation candidate. Obtain
security and general review of this walkthrough before coding, then security and general
review of the actual implementation and evidence before the maintainer merges. Keep the
top-level Human review checkbox open.
