# Synthetic named Google routes in the public picker

The first slice exercises a tool-free text turn through the public launcher and pinned stock Full
and Mini OpenCode. The walkthrough cleared security and general design review for synthetic use.
The staged fixture starts from main at `edc6be84390c475ee8ed5b40c80d494f4e153068`, which includes #120.
The [isolated guest results](#isolated-guest-results) record Full and Mini on the earlier
prerequisite head `7fcf4f03d095dad939da418867c99c82777181d4`. The
[merged-main results](#merged-main-picker-qualification) record the first requalification.
The [sealed terminal-delivery results](#sealed-terminal-delivery-qualification) record the
final Full and Mini runs, the real Podman security gate, and disposable store cleanup.

## Walkthrough

```text
guest owner verifies the reviewed tracked source archive SHA-256
root stages the archive read-only, with a static synthetic composition at the copied launch seam
guest driver verifies exact projected files and a fresh dedicated workstation account
start host-bridge calls from `/` so a container-only entry cwd is never forwarded
fixed host bridge attests physical root ownership, file types, modes and whole-tree hashes
guest driver compares every visible byte and builds a private owner-UID launch mirror
resolve the account home, create a fresh default workspace without following links, and seed only job data
launcher captures one synthetic TOML snapshot and digest for openai/personal, google/personal, and google/work
launcher displays subscription and the exact scoped default model before foreground confirmation
after confirmation, compare the returned resolved plan to that same snapshot before granting a turn
real managed supervisor prepares three real relay slots for the stock OpenCode worker
for each slot, project both model rows with independent slot ports and local tokens
validate the sealed fixture's no-tool OpenCode configuration before mounting it in the worker
all routes provide discovery, and only the workstation-confirmed tuple receives a turn grant
driver opens the stock picker and observes all six rows and the search field
verify the echoed search query and the exact qualified row as the first selectable result
retain later fuzzy results as evidence without changing the approved model
select the exact row and reopen the picker to confirm the full current-model marker before typing
real broker checks relay proof, worker token, selected model, active lease and exposure fence
synthetic slot checks the exact user turn, bound job and current host authority
recheck the entire launch mirror against the pinned physical manifest immediately before dispatch
under the first-write fence, permanently claim the grant and write one Unix datagram
independent peer checks the request tuple, records actual receipt and returns fresh bounded text
broker validates and delivers the peer response through the real worker protocol
driver matches the visible reply to the sole peer receipt and the broker's terminal-delivery witness
verify the exact completed assistant reply and successful idle marker in the stock session export
exit the stock frontend and verify worker and relay retirement by their exact container IDs
verify the stock Chromium creation receipt; stop and remove only its exact container ID
record the retained pod, infra container and volumes for disposable-engine teardown
```

The temporary source projection replaces adapter composition and attaches the fixture's confirmation
hook in the sealed admission copy. The normal attended admission reads one config snapshot, uses the
production plan resolver and provider-neutral session lock root, and makes the grant eligible only
after confirming the returned plan and digest. Stock drift verification, the ADMITTED and CREATED
handoffs, and the worker, request parser, dispatch and relay source retain their behavior. Before
the worker config is written, the sealed broker copy removes its generated MCP entry, disables
built-in tool plugins and snapshots, and denies all OpenCode tool permissions. The existing
hardened-config validator checks the resulting configuration, including the scoped provider rows,
assigned relay ports and local tokens. Stock OpenCode 2.3.0 sent built-in tool declarations with
only the model's `tools: false` capability set. The temporary overlay yields a zero-tool request
and the synthetic broker still requires the exact user prompt. Configured names and routes are
synthetic. The installed production registry still excludes Google. The fixture never opens
provider logins, starts native processes or connects to provider endpoints.
Its worker-visible bearer only permits that job's local route. The fixture gives the worker known
synthetic job data and uses a known-present host-only sentinel to test the separation of job data
from provider resources. The driver verifies that the original sentinel exists on the physical host
when probing. The worker can read the synthetic job file, and neither the sentinel nor its ancestor
can be mounted at any destination of the worker or relay. When Distrobox displays physical
root-owned source as UID 65534, the fixture stages the identical bytes in a fresh private 0700
attempt with 0500 directories/executable and 0400 regular files. The normal launcher and source
ownership guards then run through the mirror. This trusts the dedicated workstation account and
does not give the worker or relay a mirror mount. The driver browses and searches the stock picker, then reselects the
same preconfirmed default. Each desired route gets a fresh launch. This proof covers picker
presentation and attribution of a preselected route and leaves picker-driven authorization and
same-launch switching out of scope. In Full, the stock picker marks the exact current-model row
and may truncate its display in the composer. To open Mini's command palette through Podman attach,
the driver follows Ctrl-P with Ctrl-A to resolve the partial detach sequence. It verifies the
palette and the exact Switch model result before pressing Enter. Mini shows the current model
beside its row and can scroll some options out of view. The driver records the opening viewport
and uses End to capture any remaining rows before entering the search. Mini can list Google rows after the exact ChatGPT
match when both labels contain `personal`. The fixture records unfiltered, filtered and current-model
screens. The independent peer receipt
confirms the exact model ID and configured provider instance under the search result. [OpenCode Full picker](https://github.com/anomalyco/opencode/blob/v2.3.0/packages/tui/src/ui/dialog-select.tsx), [OpenCode Mini picker](https://github.com/anomalyco/opencode/blob/v2.3.0/packages/tui/src/mini/footer.command.tsx).

The stock Mini export may record the explicit picker selection before the user message. The
driver verifies that this event names the same confirmed provider instance and model before
checking the completed turn.

Declining foreground confirmation, advancing an unrelated slot with its own valid token, attempted
background or history-bearing work, a different model, stale config, or loss of the slot grant
produces zero peer writes. Races contend for the one-use grant and a claimed attempt stays closed
after transport errors. An incomplete stream gives no accepted reply. A failed or ambiguous run
retains bounded fixture evidence. Inspect exact containers, pods and storage in the dedicated
account before clearing the run. Preserve the host evidence if retirement cannot be verified.

## Checks and evidence

Run the portable fixture with `python3 -B -m unittest discover -s tests -p 'test_google_picker_fixture.py'`.
It covers the projected catalog, source substitution and digest checks, wrong credentials and
targets, unsupported requests, simultaneous duplicates, stale host authority and one actual
peer packet. The dedicated guest gate uses rootless Podman and SELinux enforcing, devbox and
pinned preloaded OpenCode images. The driver sets Chromium to headless explicitly. Keep the guest
detached from workstation storage, credentials
and services, with provider egress denied. Run the real security and affected parallel gates
before committing the feature.

After foreground confirmation, allow up to ten minutes for cold image builds and OpenCode startup.
The driver announces that wait and includes the current pane if startup fails. Later picker and
prompt interactions retain their 30-second deadlines.

The portable runner needs a trusted checkout and scratch-directory ancestry. The inherited
Workflow store checks require `/tmp` to be root-owned and sticky, or private to the test UID.
On the workstation mount, `/tmp` appeared owned by UID 65534 and those checks rejected it.
The OpenAI proof harness accepts sticky `/tmp` as a checkout ancestor. A checkout inside
world-writable `/var/tmp` failed its separate source-ancestry check. Run portable CI from a
trusted checkout with a private scratch mount when needed. The bridge stubs fetch pinned public
shell-plugin revisions as part of setup, so run those tests separately from the egress-denied
picker cases.

Stage a reviewed `git archive --format=tar` under root's control and verify its SHA-256 against
the reviewed source digest. Extract `tests/google_picker_guest.py` from that exact verified archive
into a private guest controller directory. As guest root, run the extracted installer with
`python3 -IBS tests/google_picker_guest.py install ARCHIVE SHA256`. Before launching, compare the
installed `/home/.oc-gemini-picker-source/google-picker-manifest.json` SHA-256 against the
independently pinned projection manifest digest for the reviewed archive.
The installer requires an absent root-owned projection path. To replace a revision, have the guest
controller archive the earlier projection and evidence outside the new case, then install the reviewed
archive into the empty `/home/.oc-gemini-picker-source` path. Keep the projection owned by guest root.
From the dedicated `oc-gemini-picker` devbox account, run the following with the reviewed archive
digest and a clean default-instance inventory for each launch. Use a working host-spawn bridge and
the guest fixture user's session bus. The driver starts its host bridge calls from `/` and verifies
the expected devbox and host placement before touching the sandbox workspace. Preserve unrelated resources
and any pre-existing shared `oc-home`. Restore a clean disposable guest snapshot before each case,
or provision a fresh dedicated fixture account and private Podman engine for each case. A fresh
engine alone cannot reset a prior worker-writable workspace. The driver refuses a second case in
the same account and refuses a pre-existing default workspace. It records the running Chromium's full ID,
pod ID and stock `oc.cfg` label. Cleanup uses the full container ID for Chromium and records the
retained fixture pod, infra container and volumes in `retained-resources.json`. The membership
check is diagnostic. A late member cannot become a target of the fixture's container commands.
The guest controller keeps the evidence, verifies no foreign work used the disposable engine and
discards it from outside the engine before running another case. A driver exit alone does not
establish disposable-engine teardown.

Run each command in its own fresh snapshot or account and engine pair.

```bash
python3 -IBS /home/.oc-gemini-picker-source/tests/google_picker_guest.py run full google/personal SHA256
python3 -IBS /home/.oc-gemini-picker-source/tests/google_picker_guest.py run mini google/personal SHA256
```

## Isolated guest results

Both fresh Fedora QEMU cases used the earlier #120 head
`7fcf4f03d095dad939da418867c99c82777181d4` and ran stock OpenCode 2.3.0 through the public
launcher with SELinux enforcing and rootless Podman. Each verified all six picker rows, exact
search and current-model attribution for `google/personal` and `shared-text-model`, and the single
synthetic peer reply.
Both exited with status 0. The driver verified that the worker and three relays retired and
removed the exact Chromium container. The guest controller preserved the evidence and reset
both dedicated Podman stores.
The real Podman security suite on the R13 archive for that prerequisite passed 460 checks
with zero failures.

- Full case `full-google--personal`, R11 tree `3bf395f40778fb020440481dd674210d4ae1b22d`.
  - Source archive SHA-256 `626b887ecff16552697af1a6fff68ce734cb6c574eaed151cffd1d24f9ac7622`
  - Installed projection manifest SHA-256 `d6d35fc5f63cc6111b4e08a98bf15e896c64d688787b3fe42d48dec26c26ceb0`
  - `google--personal.json` SHA-256 `339c1eb614193bc3789485fba6d0107f1ecda1496ab50ec559c71aa3e30e6198`
  - `reply.txt` SHA-256 `4ad6e8ef738ff55ca6073db0544cd026701def8307ef22090e326840e3dbb21f`
- Mini case `mini-google--personal`, R13 tree `d2bf9a5dbab333f88464892796dabee04c15de94`.
  - Source archive SHA-256 `f9f24d7e0fe6f9de3bd7d97600178963a74b213a7e2831d20352a843567d96c7`
  - Installed projection manifest SHA-256 `1ba9c23571bdba8b30a9d3616db5c279dec7afc2fdc179ad3d565e51da4fb1d9`
  - `google--personal.json` SHA-256 `8949a0943ff5dbb25567641f925700bacc4e5ad199ca01d2063ac1b8d4efaee0`
  - `reply.txt` SHA-256 `d753a22dc27d53ca4425e76b06ea6182b822856374a2f272299ab4261659ad6d`

The reviewed Full and Mini sources use the same broker and admission projection. The local
loopback-only matrix also exercised all three routes in both stock frontends with the real session
broker and relay forwarding, using simulated launch confirmation and container checks.
The remaining four real-Podman launch cases cover `google/work` and `openai/personal` in both
frontends. Keep live subscription authorization, real Google credential custody and stock tool
continuations open for separate review and acceptance.

### Intermediate prerequisite check

At #120 head `f07ec557958ca97af4d0891ac78f3c09199cc9cf`, Full passed on tree
`9245f5fc5e633934bd275b045fc78bee5cac3c0f` using the same synthetic route. Mini displayed the
matching peer reply before the driver reported a tmux exit-status race. Both environments denied
non-loopback egress for the dedicated account and its rootless container. The guest controller
preserved receipts and verified empty Podman stores after cleanup.

- Full installed projection SHA-256 `732d9aec70f2f3306eab9ae0ade716f0dd8af7399ec0954fd0534c9cbe5ca092`
- Full peer receipt SHA-256 `0ea86b60123fbcbbfd08ba0e0077b05f8ab6876df104ac99e9688b28114e1b51`
- Mini installed projection SHA-256 `3784ad6762dc695c23c76819d1d8a9581db12b6882e2cc8d60e73590e3c76241`
- Mini peer receipt SHA-256 `963eb1d27aa9f16b685e531a6f5cca42837cf3b687c6f01344e94e7c0694594b`

The driver now samples pane status before testing the expected condition so a normal teardown
reported by tmux counts as a successful exit. Merged-main acceptance includes a fresh Full and
Mini run with that fix.

### Merged-main picker qualification

The Full and Mini runs on `edc6be84390c475ee8ed5b40c80d494f4e153068` used fixture tree
`ada5abfcbb3a4dbf93be59a87279cb71ebf03672`, with source archive SHA-256
`ea833377beb130287e7d2164761e4d90c8fd49652e863b5e7a87b2df9d2327ab`. Each guest installation
changed only the fixture account and projection path literals. The controller executed the
installer from its respective verified archive and compared the installed manifest. Before
launch, measured probes confirmed egress denial for both the guest account and a rootless
container on its network backend.

Both runs verified the six rows, exact search and current-model marker, and a single peer reply
for `google/personal` and `shared-text-model`. Each exited with status 0. The driver verified
retirement of the worker and three relays and removed the exact Chromium container.
The [terminal-delivery runs](#sealed-terminal-delivery-qualification) repeated both cases with
the broker receipt and successful stock session export checks.
The guest controller preserved both sets of evidence and verified empty Podman stores before
removing their per-account egress filters. The same unadapted archive passed all 460 checks in
`tests/security.sh` in a separate rootless Podman account, including sandbox relabelling and
owned-image cleanup. The security account's Podman store was empty after cleanup.

- Full tree `b3da67cc74816d3f7a8715091e8e9befcb02c871`.
  - Guest archive SHA-256 `1c3f67cfada6bab24e49e32703fe8941c2ec9af328c581e1451de8922d28043e`
  - Installed manifest SHA-256 `8c9b00c4a40d2d386b6e74b6ef9d40b1fd444ede948935282143212cfaf986d1`
  - `google--personal.json` SHA-256 `3650dd13cace5ee858ca14345c16c0969feaa75c29efe25d324d0a37d7276863`
  - `reply.txt` SHA-256 `906789610459b0c75cdffd04dda9f50044a219e758d6745bad436a1927a1f564`
  - `retained-resources.json` SHA-256 `8665f8220bb11dfece580e35f140f029e411d91505fc5b7ef2ac9d7b4184e2d8`
- Mini tree `7fb78560c19cd56e5fcec4c50a024f5866ce4766`.
  - Guest archive SHA-256 `f69b189509e44c90bf9df993dfcbf489748b8178cc252b33f69a3f9ef2494cc4`
  - Installed manifest SHA-256 `f822b86c827605c4547050e24fa026109d1d723e1a73888d94fd99e42a0441f8`
  - `google--personal.json` SHA-256 `7a68292c0004c09bdf738268ef5beda9417e35b0e6afb3f3c3938f12666f53a6`
  - `reply.txt` SHA-256 `f33a730ae506db313a82d3458ad76e8a48cc040f07baab2ffa93655b23689747`
  - `retained-resources.json` SHA-256 `d7eea9703b518acf235a863a691425e6aa6e0c52182ee9f28e6141ee6d967b80`

### Sealed terminal-delivery qualification

The reviewed source tree `7ce5080761918e6e15bb3d8cb9a24ae263fb99f2` used archive SHA-256
`5a55fa8e1dd902961b635a84c3f3d4e09c53ddaf6438bfeb84ed852ac2d0acf1`. Each fresh guest
account used its archive's verified installer with only the account and projection path
literals adapted. Both cases ran with SELinux Enforcing and rootless Podman. The guest
checked the account-scoped outbound filter with probes from the host account and a rootless
container before each launch.

The driver verified all six configured rows and the exact `google/personal` selection in each
stock picker. Each frontend completed one tool-free synthetic text turn using
`shared-text-model`. The peer receipt matched the broker's terminal-delivery witness
byte-for-byte. A read-only export from the exact stock worker confirmed the same
prompt, model, assistant reply, and successful terminal outcome before the driver exited.
Both guest cases exited successfully, retired their worker, relays, and Chromium, and had
their disposable stores emptied after evidence capture and before filter removal.

The unadapted archive passed `tests/security.sh` with **460 passed, 0 failed** in
a separate rootless account whose store was also emptied. The portable runner completed
72 suites in a private checkout. The publication is based on main at
`ddb54bde1fcb23ffb6bfbcaedbc57edf328edb12`. The tested projection's 66 files match the
published projection byte-for-byte.

- Full tree `f973c121a9d3d9a1746281b5ddd5940b5d86a0d6`.
  - Guest archive SHA-256 `1aef67b5f52da5f9628c2d9727939fa4cfeac4b5e04c0d5475146b3c63363d25`
  - Installed manifest SHA-256 `6121b2a6a11453fa3363b4b6cfdc6f19c2db0370b5774a2dcad7047446cde1ed`
  - `google--personal.json` and `broker-delivery` SHA-256 `67b347aa6bd84be6930ecdc80db233286fe3135c28e3ca4d0e8983c353dc65cb`
  - `stock-session.txt` SHA-256 `16d2145e20776c3e1229dc77732378729bf44bdeee6f215a5c505911d948f121`
  - `reply.txt` SHA-256 `0bf0a04b4c8d48662a9a66e2b8522ef141e1f667997e0e0bdfc4170b6e2868d5`
  - `retained-resources.json` SHA-256 `40c8a923671611f52587d337b4c4c09087f545ffe67fbbe47fb330cc90adef99`

- Mini tree `8e6ad7215802eec1f32388dcfd40d3bde773c39c`.
  - Guest archive SHA-256 `f550e0857208e4478c53fc94f9b190c6a29a4de7896fd1f1c3e4307df74952d9`
  - Installed manifest SHA-256 `844e5ec312a6eb2764ea9df4ad7aaf9903e257e9feff929b76807fe00bab489c`
  - `google--personal.json` and `broker-delivery` SHA-256 `94edb3f94ebd70d32ccf6e44a08666c1fdc7f6f18d76f0d8b297b8e64f98b2f6`
  - `stock-session.txt` SHA-256 `1305450bcdbcc0c7bebc36960203b349355e0fe736a334a78e01e619c1bf87b0`
  - `reply.txt` SHA-256 `d13210be8917b2becfff49a3f42d56eba04a1ae79095b37cff1680b68b93fe28`
  - `retained-resources.json` SHA-256 `8b619b9be5fb80de302b946221a6d838e0919b3ec28f95c37eed9a5eb1cddff0`
