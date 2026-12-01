# Google peer calibration image acquisition

The peer identity fixture needs a pinned Linux/amd64 image and evidence tying the exported
bytes to the digest requested from the registry. This spike prepares the acquisition
components for an isolated Fedora guest.

- `peer_acquisition_plan.py` verifies the plan hash before parsing its closed schema.
  One immutable origin map supplies both the CONNECT policy and the firewall destination
  list. The plan derives `HTTPS_PROXY` from its exact loopback listener.
- `peer_acquisition_firewall.py` renders a dedicated, default deny output policy for
  the acquisition and proxy UIDs. The guest supervisor must establish these identities,
  verify the installed policy in the kernel, and retain it until their sockets are gone.
- `peer_origin_proxy.py` admits only the planned CONNECT authorities and dials their
  pinned numeric TCP/443 endpoints. The pinned Podman client verifies the upstream TLS
  identity and image digest.
- `peer_origin_server.py` bounds the loopback service lifetime and accounts for every
  accepted connection after its workers are reaped. The guest supervisor must use
  separate generations for deliberate denial checks and the actual acquisition.
- `peer_acquisition_commands.py` builds the digest-qualified pull, image inspect,
  and OCI export commands. The pull uses the planned proxy and the private auth
  file. Inspect and export use a full image configuration ID.
- `peer_acquisition_exec.py` executes those commands with bounded output and
  retains child custody when a signal or reap cannot be verified.
- `peer_image_inspect.py` projects complete bounded Podman inspect output to the
  receipt fields without changing their values or retaining unrelated metadata.
- `peer_image_receipt.py` binds the pull ID to the image inspected by Podman and preserves
  the ordered root filesystem diff IDs in the calibration source receipt.
- `peer_image_archive.py` verifies the closed OCI archive graph and the exported
  configuration and diff IDs against that receipt. The source receipt records Podman's
  attribution. The independently verified archive binds the exported bytes to its
  configuration and filesystem contents.
- `peer_acquisition_stage.py` publishes both receipts exclusively after checking
  the held archive and directory identities. The guest supervisor takes custody
  from the acquisition UID through those same descriptors after role retirement.
  A failed publication leaves the stage available for quarantine.
- `peer_acquisition_transaction.py` sequences the separate deny probe, pull and
  proxy retirement, local inspect and export, and stage verification. The
  supervisor verifies that all owned command processes have exited before the
  transaction interprets their output.
- `peer_acquisition_quiescence.py` reads an already held cgroup v2 directory
  after admission has closed. It brackets an empty process census with two
  recursive population checks. The supervisor owns the cgroup binding and
  prevents migration or reuse.
- `peer_guest_held_role.py` places a supervisor-owned held child in its fresh
  cgroup and confirms exact membership before the supervisor may release it.
- `peer_acquisition_job.py` and `peer_proxy_entry.py` run as distinct guest UIDs.
  Both read the exact plan from private stdin and check the Linux filesystem UID
  and capability fields. The command job returns bounded stdout. The proxy
  reports readiness and a terminal outcome that `peer_proxy_records.py` checks
  against the exact plan and process generation.
- `peer_guest_bundle.py` verifies every member of the exact source-only archive
  before materializing it in the supervisor's private directory. The supervisor
  publishes the directory for execution only after verification succeeds.
- `peer_guest_spawn.py` keeps the child held until its exact cgroup membership
  and the supervisor's release checks pass. The supervisor retains custody of
  a child after an uncertain release and rechecks cancellation before sending
  the plan.
- `peer_guest_role_io.py` sends the hash-pinned plan over private stdin and
  collects bounded output. Proxy frames, command stdout, and pipe EOF are
  checked independently of exact child exit and cgroup closure.
- `peer_guest_supervisor.py` requires the actual listener to be independently
  observed before each dependent probe or pull. It waits for exact child exit
  and cgroup quiescence and hands every launched role to terminal retirement.
  A failed plan send can still reach the role as complete bytes followed by
  EOF. The supervisor force-retires its custody and refuses a retry.
- `peer_guest_retire.py` verifies the exact waitable child and held cgroup
  before and after reap. Forced retirement is restricted to that child's
  pidfd and the exclusive role cgroup. Any unresolved custody prevents
  successful retirement.
- `peer_guest_listener.py` ties the listening socket to the exact proxy
  child through held guest procfs, cgroup and network-namespace evidence.
  Its readback establishes a bounded observation of the current listener.
- `peer_deny_entry.py` observes a direct connection denial and an off-list
  CONNECT using two guest loopback endpoints. The supervisor correlates these
  observations with a reachable control listener, the installed firewall and
  the exact proxy worker's denial receipt.
- `peer_guest_firewall.py` installs the exact policy in one exclusive
  transaction, checks the kernel's ordered policy and object handles, and
  removes the owned table only after verifying its current identity.
- `peer_guest_nft.py` runs the fixed nft commands with a pinned binary and
  namespace, bounded output and sealed installation input. A separate cleanup
  deadline permits policy readback and removal after cancellation.
- `peer_guest_session.py` composes the six roles, verifies the supervisor's
  current network namespace at each effect boundary, and requires closed
  role custody and confirmed firewall removal before returning a receipt.

Run the offline tests from the repository root.

```sh
python3 -B -Werror::ResourceWarning -m unittest discover \
  -s docs/prds/spikes/i4f/google-peer-image-acquisition -p 'test_*.py'
```

The guest supervisor invokes the two process entrypoints with the pinned
`/usr/bin/python3 -EBsS`, absolute script paths, a closed environment and `/` as
working directory. Its root-owned source inventory covers all imported sibling
modules and excludes unmanifested files, including bytecode caches.

Before acquisition, the executable guest package must pin the Podman binary and effective
registry configuration, enforce the reviewed firewall and account lifetime, confirm the
client's output shapes, and verify owned-resource cleanup. The calibration uses the
[separate peer identity fixture](https://github.com/gorban/opencode-sandbox/pull/212) only after it verifies
the exact image archive and source receipt.

The guest check also verifies rootless Podman helper lifetime. Podman can retain a
namespace pause process, including when namespace file handles are unavailable.
The package has to demonstrate empty role cgroups on the pinned guest kernel and
Podman build before using their output.

The [data-only preflight](DATA_ONLY_PREFLIGHT.md) measures the isolated guest
and hashes its tool files before any of those tools are invoked. Its mocked
tests are included in the offline command above.
