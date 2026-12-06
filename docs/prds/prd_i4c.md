# I4c: Verify initial Google Antigravity sign-in

Parent: [I4](prd_i4.md) · related: [provider setup contract](prd_i4d.md),
[worker credential isolation](prd_i3a.md)

Owner: **Codex**, within **Outside-in integrations**. Scope is the native Google account
sign-in for Antigravity ACP and reuse from a fresh dedicated workstation process. The existing
devbox login supported ACP v1 session creation with `agy` 1.5.13. An offline empty profile
negotiated ACP and asked for authentication. Dedicated profile enrollment remains open.

Prefer a rootless workstation supervisor for normal installation and use. Treat the workstation
operator and any same-UID devbox with unrestricted host command access as trusted in this
placement. Keep native provider state, keyring and ACP stdio outside the worker and relay. A
separate service UID is an optional hardened placement for operators who need to deny the
same-UID devbox access to the login. It requires deliberate one-time admin provisioning and a
qualified control interface. Routine provider actions run without sudo in either placement.

The offline workstation proof under dedicated UID 958 reopened a synthetic keyring credential
and returned the signed-out ACP verdict using `agy` 1.5.15. A separate rootless OpenCode and relay
test completed a synthetic text turn while both containers lacked access to a synthetic private
workstation file and socket. Enrollment and the brokered native route still need qualification.

The [synthetic ACP readiness probe](spikes/i4c/acp_readiness.py) exercises only `initialize` and
`session/new` with a bundled fake peer. It requires Linux with
`PIDFD_SIGNAL_PROCESS_GROUP` (upstream 6.9 or later). From the repository root, run
`python3 -B -m unittest discover -s docs/prds/spikes/i4c -v`. The test enrollment writes a private
credential record and a separate verifier record for the exact generation. The verifier binds the
issued synthetic credential and its expiry to that generation. Substituting another enrollment's
credential fails even when the profile still names the expected generation. The launcher and fresh
peer both check that the synthetic enrollment handle has closed. This models enrollment authority
with a file lock.
The peer reads the separate credential record. A missing record returns `DISCONNECTED`, synthetic
expiry returns `NEEDS_VERIFY`, and a mismatched or untrusted record gives an integrity error.
Readiness publishes only after the fresh peer retires and the new journal state is synced.
Unconfirmed retirement retains the private scratch and journal receipt with
`REVOCATION_UNCONFIRMED`, which blocks further probes and enrollment in that scratch. If a
crash restores a receipt whose eviction did not sync, it still blocks reuse. Malformed ACP
responses give protocol errors. The fixture uses a caller-created private scratch directory
beneath a trusted path. Actual native egress restrictions, private keyring restart, isolation of
the ordinary workstation login, and worker and relay denial require separate qualification.
Live text also requires build-specific evidence that native and provider-side tools are disabled
and that attempted calls are observable.

The [offline text proxy spike](spikes/i4c/text-proxy.md) extends the synthetic transcript through one
`session/prompt` from a pinned OpenCode orchestrator worker. It keeps ACP on the workstation and
holds text through terminal completion, evidence from the bundled peer and verified retirement.
The Gate 1 walkthrough cleared both reviews at SHA-256
`83f1d8bc608d496905382a47f4f63c788c0eae080bc27e29da5348a2bae5d839`.
The readiness-only check and production launch commands retain their existing scope.

## Harness-interface design

The Google route runs the unmodified pinned `agy acp` as a harness on the workstation. oc-sandbox is
its interface: the harness keeps its own agent loop, its credential sits in a separate keyring
principal and is unreachable to anything its model can trigger, and all of its traffic leaves through
the named `llm-egress` proxy. The first qualification is text-only. The tool path, where OpenCode's tools
reach the harness as one MCP server and run in the sandbox, is off behind a single switch until the
separately authorized I4f tools step. The
[harness writer design](spikes/i4f/ordinary-dual-provider/GOOGLE_HARNESS_WRITER.md) replaces the
text-only ACP handoff as the product route. The text-only items below remain as offline evidence. Items
that depend on that handoff are marked superseded. The pinned binary, private profile, keyring, bounded
ACP channel and egress items are reused with the revised boundary. A host-brokered Gemini API key route
stays as a technical fallback with its own billing rule (section 13 of that design).

- [ ] (operator confirmation needed before the harness writer design is merged) The operator confirms that
  inspecting the pinned build, and publishing the generic design facts derived from it, is permitted.
- [ ] Gate 1 security and general review of the
  [harness writer design](spikes/i4f/ordinary-dual-provider/GOOGLE_HARNESS_WRITER.md). Google stays
  closed until it passes. Inspection of the pinned archive (decision (0), done) changed the design. The
  findings are recorded privately, keyed to member digest `f4fd2a6b…`, and the design states only the
  requirements and defences: a credential-store fallback that the defences must make impossible, no
  verifiable account identifier, built-in tools that cannot be removed by a supported switch, and a
  network client that ignores the proxy settings. Requirement 7 is not met with this build as it stands
  and the route stays closed pending decision (h). Requirements 2, 3, 4 and 5 are partly met.
  Measurement can close only requirement 3, through gate G0. Requirements 4, 5 and 7 cannot be closed by
  any measurement under passthrough TLS and need decision (a) below. The design
  needs a root-administered deployment (or the isolated VM); the rootless placement is for fixtures only.
  Estimate on top of the shared baseline: about 8 to 11 weeks for text-only plus 4 to 6 for the tools
  step. Its measurement spike (credential backend and fallback files, deny rules, built-in tool set and
  denial signals, proxy handling, remote configuration, mention and slash handling, updater, request
  kind in the pinned OpenCode) and its blocking gates (no credential in the holder's view, an
  independent per-window usage record) run before implementation.
The next eight decisions block Gate 1. Each relaxes a reviewed rule or leaves a requirement open, and only
the operator can accept it. One reviewed rule is kept and needs no decision: the pinned scopes.

- [x] Decided (0): the measurement spike. Authorized by the operator on 2026-12-02 (reported by the
  integrator): offline inspection of the verified pinned archive, and sealed-guest runs only against a
  fake upstream with no account or credential. The inspection is done and nothing was executed. The
  sealed-guest captures remain.
- [ ] (decision needed) (a) Gate 1 residual for requirements 4, 5 and 7: accept it, or terminate TLS at
  the proxy. The residual is unverified request content, including calls to other Google APIs that share
  an allowed host, and meter (4), a request count that is not bounded, with only a byte limit, time, rounds and usage
  evidenced (5), and server-side tools, declared tools and native attempts held as build-level properties with tripwires
  (7). Options: (1) accept it with passthrough TLS (recommended; the harness and its trust store stay
  unmodified, the service never holds the access token or sees the harness's own system prompt and tool
  declarations; it is the less verifiable option, and the
  workstation already handles prompt and reply text either way; about 2 to 3 weeks of proxy work already
  in the estimate); (2) terminate TLS at the proxy with a staged certificate authority (closes the gaps
  and can count requests, but the service also handles the access token and the harness's system prompt
  and tool declarations, it covers only the main client, and it adds a 4 to 6 week
  verifier); (3) no live use until a provider-side per-request record exists (no date). Recommended: (1)
  with text-only first.
- [ ] (decision needed) (b) Measured keyring writes, which narrow the I4c native-holder stop rule. A
  refresh write-back is ordinary in a long session. Options: (1) allow only the measured writes through
  a mediator, with the keyring owned by a separate principal and a stop if more is needed (recommended;
  the route works for long sessions, at the cost of a mediator of about 1 week that must be reviewed);
  (2) keep the stop rule with a read-only bus (no deviation, but the route stops, because every refresh
  writes the item). Recommended: (1). The writes are certain for the pinned build.
- [ ] (decision needed) (c) A per-prompt billing check instead of the I4fa per-request rule. Options:
  (1) check once per prompt and require an independent per-window usage record, gate B1 (recommended,
  only if B1 is met; a request-level overage between checks is seen only afterward); (2) keep the
  per-request rule, which needs TLS termination or a provider per-request record, so the route stays
  closed otherwise. Recommended: (1), conditioned on B1.
- [ ] (decision needed) (d) Causal binding of ordinary replies. The reviewed rule requires the fresh
  response challenge in the first text event. It is kept for the fixed canary and qualification runs.
  Options: (1) replace it for ordinary prompts with prompt-frame digest, session and request ID binding,
  one prompt in flight and window attribution (recommended; the user's text is unaltered, but an unrelated
  reply is not detected by content); (2) require an echoed challenge on every prompt, checked and stripped
  by the supervisor (keeps the proof, but alters the typed prompt, depends on a free-form model complying,
  and about 1 week). Recommended: (1).
- [ ] (decision needed) (e) Human-submit attestation. The baseline's trusted submission is a workstation
  composer that attests one actual human submit. Options: (1) plugin gate, durable per-account dispatch
  caps and text-only first, with a composer-attested submit for the first fixed canary (recommended; a
  compromised pod can then originate prompts up to the caps); (2) a composer attests every submit (3 to 5
  days; human-only is attested, but it leaves the stock text box and breaks continuous use). Recommended:
  (1).
- [ ] (decision needed) (f) Revoke-first relaxed. oc-sandbox code must never present the credential to any
  endpoint, and the harness's own sign-out is not a revocation, so nothing can revoke at the provider's
  endpoint. Options: (1) an attended revocation at the account, with the store sealed and the instance
  held until the operator confirms; the confirmation is the operator's attestation, and revoking the
  vendor client's access also ends the operator's other sessions with it (recommended; no oc-sandbox
  component outside the keyring principal handles the credential, none presents or transmits it, and the
  keyring unit has no network; revocation time becomes a
  person's, so a leaked full-cloud-scope grant stays live until the operator acts; about 2 to 3 days);
  (2) a no-output revocation call from the keyring principal through a one-destination egress window
  (not recommended; machine-speed revocation after a leak, but oc-sandbox code presents the token once,
  contradicting the invariant; about 1 week). Recommended: (1).
- [ ] (decision needed) (g) The pinned build stores no verifiable account identifier. Its only identity is
  one field that the harness writes, unsigned, so the earlier stop rule stops the route unless decided.
  Options: (1) accept lineage from that field, with the address shown once on the attended terminal and
  confirmed at enrollment, any change treated as a lineage change, and gate B1 attribution as the
  after-the-fact check (recommended; weaker, because a compromised harness could keep the field and
  store another account's tokens, and safe only because B1 blocks live admission); (2) stop; (3) another
  identity source, none of which is visible under passthrough TLS, so it depends on decision (a) option
  2. The signature, audience and issuer check is dropped. Recommended: (1).
- [ ] (decision needed) (h) The pinned build's built-in tools cannot be removed by any supported switch,
  so the model may attempt them and the zero-native-attempt count cannot be met; requirement 7 is not
  met and the route stays closed until this is decided. Options: (1) measure a supervisor-owned custom
  agent definition that excludes the default components, with the tool-enabling experiment flags
  switched on in the capture, and consider it only if exact build-level qualification establishes
  absence of native declarations and of any native dispatch path, including undeclared names
  (recommended first step; about 1 to 2 weeks for the candidate measurement, outside the 8 to 11
  week estimate); (2) if it does
  not, consider denied attempts only after a separately reviewed independent instrument proves
  complete coverage, including internally denied attempts invisible to ACP and logs, and fails
  closed on loss. Only then can an operator-approved counted ceiling be enforced; requirement 7
  remains not met as written, and the model may waste rounds on denied tools. Without that proof,
  option 2 leaves the route held. (3) wait for a different pinned build with a structural switch
  (no date); (4) stop. Recommended: measure (1), then (3) or (4) unless (2) is accepted and qualified.

These two are needed before implementation and do not block Gate 1.

- [ ] (decision needed) Choose how pinned OpenCode loads the harness provider. Recommended: an external
  plugin, 3 to 4 weeks. It can see the request kind and parent session, which a plain provider package
  cannot, and it can disable OpenCode's retry loop. The alternative is a patched OpenCode, 6 to 9 weeks.
- [ ] (decision needed) Which Google account holds the subscription for this route. The grant's scope
  is fixed by the vendor client and carries full cloud authority, and the telemetry opt-out the holder
  uses persists a setting on the operator's account. A dedicated account is recommended.
- [ ] Switch the tool path on, as a separately reviewed and authorized step (I4f milestone 3).

- [x] Demonstrate one text-only OpenCode turn through the bundled ACP peer
  (`codex/antigravity-acp-text-proxy`). The pinned worker returned exact `ok` in devbox.
  The peer counted one prompt, replay was refused, and cleanup was verified. Offline controls
  observed zero prompts when revocation won before admission and zero answer bytes when
  the peer emitted early text or a callback.
- [x] Qualify the finite, private fake ACP subprocess and request client
  (`codex/google-acp-offline`, reviewed tree `6a6e25f8`). Sixteen focused cases include a
  challenge-bound prompt, strict frame and deadline checks, a failed setup that never starts
  the child, and verified namespace retirement. Real Podman security passed 460 checks.
  The [Gate 1 design](https://github.com/gorban/opencode-sandbox/pull/134) and this fixture
  provide no live profile, public provider route, or subscription inference authority.
- [ ] Qualify the pinned `agy` binary, rootless private provider home and keyring, bounded ACP
  channel, and separately scoped enrollment and execution egress. Verify the provider cannot
  access ordinary workstation credentials. Verify that the worker and relay get only the approved
  broker route and cannot read or invoke private provider resources.
- [x] Record the [offline native CLI artifact verifier walkthrough](spikes/i4c/native-cli-pin/WALKTHROUGH.md)
  and the measured public 1.5.20 release receipt. This is a plan for a synthetic verifier;
  the native admission and live route remain unqualified (`codex/google-native-cli-pin`).
- [ ] Before rootless enrollment, use the actual rootless launcher to reopen a synthetic keyring
  item after both bus and daemon restart, reach signed-out ACP with pinned `agy`, and check worker
  and relay denial with known-present workstation fixtures. Qualify same-UID devbox denial and
  sudo-free routine launches separately before offering the optional stronger placement.
- [ ] In the qualified placement, guide the operator through documented `agy acp --login`
  for personal Google OAuth. Use the native terminal or browser handoff without sharing browser
  state, codes or credential material with agents. Test unavailable binary, cancellation,
  expiration and denial of non-subscription fallback. Preserve the ordinary Antigravity login.
- [ ] From a fresh process in the same qualified placement, negotiate ACP and open a session
  in an empty scratch directory with no MCP servers. Verify only `initialize` and `session/new`
  were sent, zero tool grants, bounded redacted output and cleanup. A signed-out profile must
  request authentication. Keep identity, plan tier and billing unknown where unsupported.
- [ ] Record sign-in and reuse evidence. Review the exact route, host tool boundary, provider
  scope and first live prompt separately before enabling Antigravity in a managed worker.
- [x] Add the offline synthetic CLI artifact verifier and its malformed-bundle controls
  (`codex/google-native-artifact-verifier`, `0122094`). Its native admission path refuses
  before inspecting a supplied artifact; pinned vendor execution remains open.

## Earlier attended Gemini inference proof

- [x] Select the named `gemini-4-hydrogen` row in stock OpenCode through the experimental
  `oc-sandbox` launcher and receive exactly `ok` using the workstation's cached Antigravity
  login. [PR #92](https://github.com/gorban/opencode-sandbox/pull/92) records the fixed-prompt,
  tool-free trial and retirement of the owned containers and run directory at
  [`694c207`](https://github.com/gorban/opencode-sandbox/commit/694c2071dccbccb929f931a16a584d73fdba0e3d).
  The trial did not verify the Google account subject or qualify ordinary prompts, combined
  provider admission, or tools.
- [ ] Port the trial's public-launch assertion to the shared launcher once the guarded native
  holder below is qualified. In an opt-in live test, select the configured Google profile and
  require exact text, zero tool calls, and verified cleanup. In a separate synthetic test of that
  same delivery path, return valid-looking text followed by a nonzero native exit, trailing
  output, or unconfirmed retirement. Require zero worker response bytes and retention of
  private evidence where retirement is unconfirmed. The existing
  [offline ACP tests](../../tests/test_google_offline_acp.py) cover process refusal and the
  [synthetic broker tests](../../tests/test_google_text_adapter.py) cover worker delivery.
  Keep the live route and combined picker gates in [I4f](prd_i4f.md) open.
  **Reframed** by the [harness writer design](spikes/i4f/ordinary-dual-provider/GOOGLE_HARNESS_WRITER.md): the fixed text canary with zero tool calls is the switch-off configuration of the first qualification, and the harness's own settings and counts apply.

## First native holder with synthetic credentials

The [Gate 1 native holder walkthrough](spikes/i4c/native-holder/WALKTHROUGH.md) extends the
offline ACP child with one pinned `agy acp` process and isolated fake upstream. I4c owns this
provider-local proof. I4f/I4fa retain real-account readiness and inference authorization,
prepared public admission, and picker rollout.

- [x] Clear general and security Gate 1 review of the private synthetic holder and its exact
      qualification boundaries before implementation. The reviewed walkthrough is SHA-256
      `2d37db8e5661c3bd843e7f716304400eccbc529a952cdd7355b9c98ecc453874`.
- [x] Test the private offline owner, evidence, and result-slot reference without a native
      provider process (candidate tree `fe1fd70514ac99d9ad2ce618edb00a589294eb9a`). The
      one-use and stop regressions passed 26 focused tests, 67 existing I4c tests, and 460
      real-Podman security checks. Native custody and text qualification remain open below.
- [ ] Pin the real CLI, prove the private profile/keyring lineage and synthetic credential
      presentation. Verify holder-generation isolation and worker/relay denial with readable
      job-data controls under a continuously enforced guest attachment policy.
- [ ] Show a causally bound native ACP turn through the bounded fake upstream. Require the
      complete fresh response challenge in the first text event, loss-free terminal tool
      accounting, one owner-written inference attempt, verified retirement and a one-use
      host result slot that honors stop through final release. Record the negative controls,
      exact candidate and evidence reviewed at Gate 2.
  **Reframed** by the [harness writer design](spikes/i4f/ordinary-dual-provider/GOOGLE_HARNESS_WRITER.md): the five restated counts, per-prompt ceilings and retirement tests replace the single-attempt text proof, and the response challenge is kept for the fixed canary and qualification runs and replaced for ordinary prompts (decision (d)).

[Antigravity ACP authentication](https://antigravity.google/docs/ide/extensions/acp/#authentication)

## Offline cold-catalog guest fixture

The fixture exercises metadata enrollment and cold reopen with synthetic identities and the
exact standalone editor ACP 1.5.2 pair. The ordinary launcher remains unchanged. The recorded
runs establish guest-side behavior; they do not establish that the host passed no additional
devices, backing stores, filesystems, or service channels into the guest.

The offline registration journal accepts only an exact one-byte ready marker after the record,
directory, and final authority checks. The marker is a synchronous final publication write; no
rejecting authority check follows it. A failed or interrupted marker write remains uncertain,
whereas a lost reply after a completed write can be reconciled from the durable record. Empty
locks from earlier synthetic runs are not a legacy ready state: inspect and regenerate those
fixtures rather than reopening or silently migrating them.

- [x] Retain the [allowlisted historical catalog](../../oc_google/registration.py) in the exact
  native cold-retirement publication (`codex/google-historical-catalog-receipt`). The metadata-only
  readback samples the pinned journal without opening credentials. Existing v1 registrations still
  report status, and only a verified v2 record provides catalog evidence. Synthetic tests cover
  retirement, interrupted publication, and the historical receipt that can remain after a later
  runtime cleanup failure. Current account and live launch qualification remain open.
- [x] Record the guest-side catalog fixture from source tree
  `b29cb18440b3481338262133ebaaabde18d23968`. Verify three named catalogs, two Flash candidates,
  zero prompts, six native retirements, and an empty scoped native inventory. A separate root
  observer verified that all 65,966 ordinary-home metadata entries matched. The paired result
  SHA-256 is `e3e6b463d2d5877b05536e7b91a9ca601bceed324e227aa5173a75a9ef72c6e2`.
- [x] Repeat the guest-side catalog fixture at `4a4c4b8ee54c89a7eeaf303ff914a57c14f477c8`
  with the protected allocator handoff and bounded PTY retirement. The controller verified all
  three catalogs, two Flash candidates, zero inference prompts, six retired native runtimes,
  and an unchanged dedicated home across 66,264 metadata entries. The synthetic result SHA-256
  is `c1a828a2b19b198d179745e696b994067bf59e258fab2359578176625bb9220b`.
- [ ] Qualify the host-to-guest boundary before calling the fixture sealed. Record and enforce a
  host-owned allowlist of the QEMU launch, devices, disk backing, filesystem shares, and service
  channels throughout the run. Bind that inventory and its no-drift result to the guest boot ID,
  exact reviewed source tree, and native fixture receipt. Then rerun the native fixture at that
  source and verify both host and guest evidence together. The two completed runs above remain
  guest-side evidence until this gate passes.
- [ ] Before enabling live Google sign-in, implement a disconnect operation that revokes the
  `cloud-platform` refresh token at Google's OAuth revocation endpoint first and then removes
  the local workstation profile (verified in that order), and invoke that revocation path when
  an enrollment fails after a grant was issued.
  **Relaxed; decision (f).** oc-sandbox code never presents the credential and the harness's sign-out is
  not a revocation, so disconnect, a failed enrollment that issued a grant, and a leak hit seal the
  store and wait for an attended revocation at the account, with the instance held until the operator
  confirms ([custody and retirement](spikes/i4f/ordinary-dual-provider/GOOGLE_HARNESS_WRITER.md#5-custody-fencing-and-retirement-across-the-loop)).
- [ ] Before live use, add an attended recovery operation for interrupted registration states
  (a crash after registration directory creation and before the first ready marker) so operators
  can inspect and reconcile without manual state deletion.

Prepare a disposable QEMU/KVM Fedora guest with SELinux enforcing, a dedicated
`oc-gemini-proof` account with no provider state, its working user systemd manager,
and the qualified guest Distrobox with `/usr/bin/host-spawn`, shared host PID and
network namespaces, and a shared owner-only `/run/user/UID`. Provide protected `/usr/bin/xdg-open` on the guest from the distro's
`xdg-utils` package. Allow space for at least three copies of the pinned artifact pair
and account for any retained failed fixtures. Pass no workstation filesystems or
services through to the guest. Restrict guest egress with this root-owned nftables table.

```nft
table inet oc_gemini_fixture {
    chain output {
        type filter hook output priority 0; policy drop;
        oifname "lo" accept
        ct direction reply tcp sport 22 ct state established accept
    }
    chain forward {
        type filter hook forward priority 0; policy drop;
    }
}
```

Grant the disposable account read-only inspection of that exact table. Validate the
sudoers entry using `visudo -cf`.

```sudoers
oc-gemini-proof ALL=(root) NOPASSWD: /usr/sbin/nft -j list table inet oc_gemini_fixture
```

Transfer the exact reviewed `source` archive and controller pair into the protected
guest capsule `/home/.oc-gemini-cold-proof`. Extract only the source inventory under
`source/`, and place the two controller files `google_home_controller.py` and
`controller-manifest.json` alongside it. Set all files to root ownership and 0444.
Use root-owned directories without group or other write access. Place both pinned
vendor artifacts at the reviewed `vendor/` paths as root-owned 0444 files. Require
canonical capsule paths and make the same protected projection visible to the devbox.
The capsule, including its source inventory, must be fresh.
During trusted guest provisioning, prepare a root-owned, 0444
`capsule-binding.json` in the capsule. Its version 1 fields are `capsule` (a fresh
32-character lowercase hexadecimal ID), `boot` (the actual Linux boot ID),
`tree` and `manifest_sha256` (the reviewed source pins), and `capsule_id` (the
protected capsule directory's device and inode). Keep the binding digest
independently of the capsule. The same boot needs a root-owned, 0700
`/run/oc-gemini-fixture-leases` directory on the ordinary `/run` tmpfs.
Do not recreate or empty the lease directory during the boot.

Before running any fixture code as root, verify the protected controller file against the
independently reviewed controller hash. Use the separate reviewed manifest hash when
starting the controller. Both pins come from source review.

```sh
printf '%s  %s\n' REVIEWED_CONTROLLER_SHA256 /home/.oc-gemini-cold-proof/google_home_controller.py \
  | /usr/bin/sha256sum --strict --check - &&
  /usr/bin/python3 -IBS /home/.oc-gemini-cold-proof/google_home_controller.py \
    REVIEWED_MANIFEST_SHA256 PROVISIONED_BINDING_SHA256
```

The controller verifies its protected bytes and every fixed source against that
reviewed manifest before loading driver code. It verifies the independent
binding and consumes its one-use boot lease before syncing the exclusive
allocation marker. A lost marker cannot renew the lease. A different boot
requires a freshly prepared capsule. It starts a
fixed, isolated allocator with the dedicated fixture UID and primary GID, no supplementary
groups and a bounded result channel. The attempt binds the exact root controller,
boot, source, deployment pins and account to a one-use allocation digest. The
allocator consumes and closes the anonymous startup descriptor before checking
the protected attempt and the live immediate root parent through procfs and a
pidfd. The unprivileged allocator creates and pins the
three case homes. Root independently verifies their exact anchored identities before and
after preparing the protected config projections, then publishes the new seal. Root only
reads the dedicated user's runtime tree. Seal, config and evidence files begin at 0600
and reach 0444 only after writing and syncing the complete bytes. A final file or parent
sync failure withholds acceptance and requires a fresh capsule. The controller checks
the named running rootless `oc-proof-devbox` container for the dedicated account,
starts one fixed interactive exec with the measured unprivileged supervisor in that
exact container. The supervisor waits at the first barrier while root records the
whole ordinary-home baseline with a digest of a fresh 32-byte start value.
Root stages the record privately, syncs it and verifies the published bytes
before sending the single bounded start frame. The supervisor validates the
frame and runs exactly one dedicated child with anonymous stdin carrying only
that start value:
`/usr/bin/python3 -IBS /home/.oc-gemini-cold-proof/source/tests/google-connect-fixture.py --bound-catalog`.
The controller binds the dedicated UID and HOME and bounds the held session to
900 seconds. The supervisor waits for the actual child, caps captured output at
4 KiB, verifies no descendants or scoped native runtime remain, and then holds the
exec at the second barrier with the typed outcome.

The unprivileged fixture consumes and closes the start descriptor and verifies
the measured supervisor, guest policy, boot, UID, source and root baseline
before enrollment. The before record also commits separate derived values for
the three fixed labels. Each case child consumes its unique value from an
anonymous descriptor before opening its case. The original value stays in the
catalog child. Both types of descriptor are closed before native startup.
The fixture verifies child retirement on failure within a bounded cleanup window
and retains uncertain case evidence for inspection.
The fixture checks the three ordinary provider paths are absent and uses a
separately sealed synthetic HOME for config, artifacts and enrollment. The controller
independently checks the exact positive output for all three named catalogs, two Flash
bindings, zero prompts, six retired native runtimes and an empty scoped native inventory.
Root repeats the whole-home metadata snapshot at that second barrier, before releasing
the exec. This puts Podman exec creation and release outside the observed interval,
which still includes the full persistent graphroot. The snapshot covers up to
131,072 entries and 64 levels without opening file contents or changing permissions.
Keep other account workloads stopped throughout. Root releases the exec only after
capturing the in-window snapshot, then requires the exact retirement acknowledgement,
end-of-stream and successful local client wait before persisting the paired result.
A local client timeout or exit alone establishes no guest retirement.

Keep the root-owned `home-before.json`, `native-result.json` and `home-result.json`
as one acceptance record. Acceptance requires the matching digests, exact positive
child evidence, exact transport retirement and equal before/after home fingerprints.
An ambiguous or incomplete run records after evidence as unavailable, distinct from a
checked mismatch. Either condition withholds acceptance. Preserve remaining private case paths for inspection and verify
native retirement before reprovisioning. A new run requires a fresh guest capsule
and case roots.

The native gate here covers the three named cases. The earlier native OIDC and LOAD
variant runners remain with their separately measured source trees. The portable
suites still cover OIDC, LOAD projection and their rejection paths.

## Native CLI launch placement

- [x] Define and adversarially review the [inert native launch walkthrough](spikes/i4c/native-cli-launch/WALKTHROUGH.md)
  (`codex/google-native-launch-next`). It specifies a guarded guest scope, executable-memory
  closure, an authenticated stop path, and synthetic acceptance in a private fixture. Acceptance
  through the ordinary launcher remains pending.
- [x] Capture the [inert ELF inventory](spikes/i4c/native-cli-launch/capture_runnable_elf.py)
  from a trusted directory descriptor. Verify file identities, retained bytes and dependency
  closure offline. The sealed image and runtime must still prove those bytes are the ones used
  in the guest.
- [x] Check the [inert projection manifest](spikes/i4c/native-cli-launch/VERIFIED_PROJECTION_GATE1.md)
  against retained ELF bytes and synthetic image and readback evidence
  (`codex/gemini-projection-manifest`). Independent sealed guest readback remains open.
- [ ] Obtain external security and general review of the exact walkthrough before implementing
  its guest launcher or enabling any vendor execution.
- [ ] Implement and qualify the inert synthetic launch, then separately qualify the pinned native
  binary, provider permissions, and the live subscription route. The walkthrough and offline
  artifact verifier alone do not admit native execution.
