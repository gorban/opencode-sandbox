# Prepared admission and original worker transport

Parent [I4f](../../../prd_i4f.md) · reviewed [Gate 1 walkthrough](WALKTHROUGH.md)

The private admission owner can accept a trusted in-process prepared-route factory. It validates
the approved catalog and independently checks the grant's config digest before broker setup.
The grant retires if its verifier fails. The broker projects one route and one model into the
worker config and allocates one relay port and bearer. It rechecks route availability and
exposure before passing an opaque one-use grant reference to the selected adapter.
The reference stays on the workstation. The worker config disables tools,
MCP, and snapshots for this one-turn path. The default registry and public launch behavior are
unchanged. The portable fixture supplies the factory and mocks Podman placement and lifecycle.

The separate local transport fixture pins the historical relay base image, digest
`6d43704` (Python 3.12.13). Its evidence applies to that digest. The managed
launcher now pins `c5ba3de` (Python 3.12.16), which needs its own runtime evidence.
It starts two containers in a disposable rootless Podman pod with no external network, distinct
SELinux labels, and a single read-only relay socket mount. It checks the relay's inspected command,
PID and effective labels, then passes an accepted TCP descriptor from the relay to the workstation.
The fixture sends fixed bytes to the original worker and checks that the worker receives the exact
response and close. It uses no provider credentials or external upstream service. Run it on an
enforcing rootless Podman host with the pinned image available.

```sh
python3 -B tests/e2e/prepared_route_descriptor.py --run
```

## Public launcher follow-up

- Make the ordinary local attended launcher create and own the prepared route factory. Bind the
  exact validated config digest, foreground owner, placement, worker and relay incarnations,
  selected account and model, selection epoch, exposure authority, and the single approved turn.
  Validate the holder and route again before any native startup and physical write. A live
  provider registration is not merged or released until its independent holder and egress
  qualification passes.
- Add a socket-only relay layout to the verified creation and cleanup flow. Verify the relay's
  exact image, command, mount inode, SELinux contexts, and process lifetime before accepting its
  authenticated handoff. Keep the relay closed until the workstation has approved its startup.
  Wire the transferred stream to one bounded request parser. Authenticate the worker bearer,
  reject unsupported framing and queued pipelined input, and hash the exact bytes consumed.
  Close after the first response or refusal, including a stock-compatible `Connection: close`.
- Add the durable provider settlement path. Record a possibly-sent claim before spending the
  one-use authority. Require authenticated durable terminal settlement and read it back before
  any original-worker write. Check the exact request, response and owner under the attended
  revocation fence before each physical write. Keep uncertain claims held through failure and
  teardown. Confirm exact original-worker submission before releasing the slot.
- Qualify the complete ordinary Full and Mini launch with synthetic OpenAI, Google, and Claude
  routes and an overlapping-model sibling. Check the selected stock row, zero sibling relays
  and upstream writes, refusal of stale/crossed bearers, one text turn through the original
  worker connection, one-request close, and complete teardown. Add actual tool handling only
  after the separate built-in OpenCode tools and continuation gates pass for each provider.
- For subsequent same-session switching, qualify a dedicated read-only worker config directory.
  The host stages and labels a replacement config inode under a verified private directory and
  publishes it under the selection fence; the worker reads the child from an explicit reserved
  config path. Test atomic replacement with pinned stock Full and Mini and trusted A→B→A epochs.
  Keep relay capabilities, grant records, and settlement files out of the config directory.
