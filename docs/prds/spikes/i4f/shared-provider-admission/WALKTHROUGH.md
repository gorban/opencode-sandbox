# Shared named-provider admission · Gate 1 draft

Parent: [I4f](../../../prd_i4f.md) · related: [I4fa](../../../prd_i4fa.md),
[I4d](../../../prd_i4d.md), [I3a](../../../prd_i3a.md), [M1](../../../prd_m1.md)

This walkthrough stages the production seam for qualified OpenAI, Claude, and Google subscription
instances in one ordinary managed OpenCode launch. The first slice admits exactly one executable
route selected on the workstation; other rows remain host-only discovery. The final product adds
same-session switching among the qualified routes through a trusted workstation selection
transaction. A worker-side picker event alone never authorizes a switch. Neither slice activates
a real provider by this document. The current production registry qualifies only OpenAI; Claude
and Google are explicit refusals. Their independent kernels and synthetic picker tests are inputs
to this integration, not evidence that their live holders are qualified.

## Source and ownership

- Start from the latest merged `main`. Integrate reviewed provider-private kernels by exact commit,
  then change the shared admission/registry/broker code on one reviewable feature branch. AGY owns
  the existing OpenAI registry and launch path; coordinate before editing overlapping files.
- Keep `oc_providers/registry.py` as the only production adapter factory. A provider enters the
  factory only after its exact auth mode, workstation holder, credential lineage, outbound network
  policy, native tool behavior, model catalog, and teardown have been qualified. Do not turn an
  unqualified placeholder into a permissive adapter to make a picker test pass.
- `oc_openai/session_admission.py` is the workstation owner of the launch plan and terminal
  lifetime. `oc_openai/session_broker.py` owns pod/relay lifecycle. Provider adapters own their
  respective request parsing, upstream transport, receipts, and holder retirement. No worker
  receives a provider login, API key, refresh token, keyring, native provider process, or host
  account home.

## Named routes and picker

1. Read `providers.toml` through the existing trusted loader. Validate the entire configured
   catalog before any pod, relay, holder, or worker effect. An integrity failure in any row aborts
   the launch. Positively identified disabled, disconnected, held, or unqualified rows may be
   reported as exclusions without a relay.
2. Bind each admitted row to the exact `kind/label`, auth mode, credential lineage, model set,
   policy, config digest, launch incarnation, and assigned loopback relay port/token. Display text
   is derived only from that binding. Two instances of one provider kind and overlapping model
   names must remain separate routes; a display-name collision cannot redirect dispatch.
3. In the first production slice, project only the workstation-selected route into the worker
   config. Show other qualified models as host-only discovery metadata with no relay, worker token,
   URL, or grant; switching requires exit and a fresh attended launch. In the later same-session
   slice, the trusted workstation control surface changes a durable selection epoch under the
   shared authority fence, revokes the prior route grant, and issues one bounded grant for the
   exact new route/model/turn. The worker picker may request a change but cannot authorize it.
   If the measured stock build cannot distinguish inactive rows safely, leave them host-only.
   Before designing the later in-session switch, measure whether the pinned stock build refreshes
   its model rows after a trusted config change. If it does not, qualify a trusted host-controlled
   OpenCode restart within the same outer launch, with exact session/workspace handling, or an
   equivalent host-owned picker. Do not claim same-session selection until the measured mechanism
   exposes B then A without giving an inactive route an executable relay or token. Retire and
   settle the previous turn and grant before changing the epoch; an uncertain turn blocks switch.
   Check the requested model against the active route's exact catalog on every request and
   continuation. A stale or unavailable route fails closed; it never falls back to another
   account or provider merely because the model name matches.
4. The first production phase is text only for Claude and Google. Give those models
   `capabilities.tools=false` and reject tool calls on both the worker protocol and native
   provider path. Keep the existing OpenAI tool-capable path separate until its physical delivery
   and continuation authority are requalified. Later, independently enable tools per route after
   a stock patch/read/shell continuation and broader built-in tool tests pass.

## Admission and delivery

- A trusted launch approval or valid standing approval binds one active route/model/turn, the
  permitted discovery set, placement, source digest, credential generations, selection epoch,
  exposure authority, and foreground owner. Approval of an eligible set does not authorize
  spending on every member. The current session-wide prompt is not a substitute for per-route
  standing authority. Keep live Google and Claude dispatch disabled until their respective
  approval and holder gates are reviewed. Synthetic routes can exercise the topology without
  credentials.
- Prepare only the already validated routes. The shared broker must not treat a proof-only
  discovery slot as a normal send-capable slot, and must not pass `proof_options=None` when a
  provider requires a prepared grant. A prepared grant is one-use, belongs to one route and
  worker incarnation, and is rechecked before native startup and each physical upstream write.
  Sibling routes cannot borrow it.
- The original attended OpenCode worker connection is the response destination. A relay write to
  an intermediate UDS is not proof that the worker received bytes. For local attended mode, the
  exact relay accepts a connection but does not read from it, then passes exactly one
  accepted TCP `SOCK_STREAM` descriptor via `SCM_RIGHTS` over a per-slot private UDS bound under
  the host-owned 0700 session root. Only that socket path is mounted into the relay with a
  dedicated SELinux label; no provider store or host home is mounted. `SO_PEERCRED` pins the UDS
  peer to the recorded relay process, and a one-use authenticated frame binds relay incarnation,
  worker incarnation, route, listening port, and accepted peer. The owner assigns the turn only
  after parsing the transferred request and matching its host-issued grant. The receiver rejects
  `MSG_CTRUNC`, ancillary extras, wrong descriptor type/address, stale frame, and mismatched
  peer evidence. The exclusive workstation owner then reads, bounds, and parses exactly one
  request from that descriptor, authenticates its worker bearer and route/model/turn, rejects
  malformed framing or pipelined bytes, and computes the request digest from the bytes it actually
  consumed. It must not trust a request digest asserted by the relay. This is a one-request
  connection: the owner sends a stock-compatible `Connection: close` indication in its bounded
  response or refusal, then closes the transferred socket. A later second request on that socket
  cannot create another upstream attempt; a new request requires a new accepted connection and
  a fresh host grant.
  `SO_PEERCRED` alone is not proof of the TCP worker. The relay closes
  every writable duplicate after transfer, without `shutdown`, and its threads lose write
  capability. The host owner becomes the sole writer. Verify the exact rootless Podman user
  namespace, bind mount, and SELinux path in an enforcing guest before production use.
- The owner verifies the bound worker, launch/turn/route, bounded response digest and length,
  current foreground lifetime, and sticky stop under the same revocation fence before each
  nonblocking write. The signal handler latches the pending-stop bit before waking any
  cancellation worker; every fenced send and settlement reads it. Every attended software
  stop/close/revoke commits under that fence. Hub-governed delivery stays disabled until its
  commits use the same fence. After the last bit check, a concurrent signal may race one syscall;
  that attempt remains spent and held without retry or release. No second writer retains the
  socket.
- Persist a possibly-sent claim before an upstream write. Authenticate and durably settle the
  exact terminal result, then read back that settlement before releasing any worker bytes.
  Confirm physical worker submission and exact receipt before releasing the slot. A short write,
  uncertain outcome, deadline, lost owner, failed fsync/readback, or ambiguous cleanup retains
  the claim and blocks replay, provider switching for that turn, and grant reuse.
- Revocation, disconnect, owner loss, and ordinary exit fence all route slots, close streams,
  retire exact holder/relay/worker resources, and retain unresolved receipts. Launch cleanup
  belongs to the existing lifecycle owner; provider adapters cannot remove another instance.

## Checks before live activation

- In the first sealed synthetic Full and Mini launch, configure at least one named instance of
  each provider and a second instance with an overlapping model name. Confirm the active stock
  row and host-only inactive discovery, then send `Reply with exactly: ok` through each route in
  separate fresh launches. Verify the exact visible response, original-worker bytes, one
  corresponding fake upstream request, zero requests to every other provider, zero tools, and
  complete cleanup. A stale or crossed bearer against the active relay must fail while sibling
  routes have no relay or bearer. Test an inactive sibling's own valid token only in a later
  topology that intentionally provisions one.
- Before claiming the final same-session multi-profile UX, measure the pinned stock build's model
  refresh or host-controlled restart path, then exercise trusted A→B→A selection
  transactions in one stock Full and Mini session, including overlapping model names, simultaneous
  requests, and a sibling using its own valid token. Verify durable selection epoch changes,
  prior-turn safe disposition and grant retirement, exactly one authorized route/model/turn at
  each step, no replay, and zero cross-route upstream requests. Worker picker events without the
  workstation transaction must produce zero sends. An uncertain prior turn blocks the switch.
- Refuse a crossed bearer, port, model, label, request binding, credential generation, or launch
  incarnation before any native write. Refuse a provider whose readiness changes after the
  catalog was displayed. Test signal/revoke/owner loss immediately before upstream and worker
  writes, including partial writes and broker-to-relay handoff failure. Send a second request
  after the first response's close indication and verify zero additional upstream writes on
  that socket.
- Run the portable quality and unit suites, `tests/security.sh` with real rootless Podman, and
  `tests/parallel.sh` because pod, port, relay, and sidecar code changes. Repeat the stock tests
  in an isolated enforcing guest. Every review fix gets an old-red/new-green regression.
- Obtain dedicated Sol High adversarial review of each provider-private implementation, then
  security/general review of this integrated exact tree from `oc-sandbox reviewer`. Hosted CI,
  CodeQL, and SonarCloud must be green at the PR head. Human review remains unchecked. A separate
  attended live test is required for each subscription and placement before calling it usable.

## Open decisions for Gate 1

- Implement a host-issued stable one-use `PreparedRouteGrant` reference, bound to worker
  incarnation, exact route/model/turn, selection epoch and exposure. Pass only the reference
  through `ProviderSessionAdapter.open_slot`, which returns a `SlotHandle`; the broker checks the
  host record. Provider adapters cannot
  mint, broaden or revive it. The current `ProviderSessionAdapter` protocol needs this addition.
- The normal-launch UDS topology above must be measured on the exact pinned build and rootless
  Podman host. If identity or sole-writer transfer cannot be proven, keep production activation
  closed even if the canary precedent passes.
- Measure the stock picker. Only an active row with a host grant may receive a relay route. If
  a display-only row with its own valid token can dispatch, omit it from worker config and use
  host-only discovery until trusted selection changes.
- The bounded, durable standing approval in I4fb supplies the no-routine-prompt path. It must
  bind exact route, billing, credential lineage, exposure hold, source and selection epoch. A
  session-wide confirmation or worker picker event cannot broaden that authority.
