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
  the held archive and directory identities. A failed publication leaves the
  stage available for quarantine.
- `peer_acquisition_transaction.py` sequences the separate deny probe, pull and
  proxy retirement, local inspect and export, and stage verification. The
  supervisor verifies that all owned command processes have exited before the
  transaction interprets their output.
- `peer_acquisition_quiescence.py` reads an already held cgroup v2 directory
  after admission has closed. It brackets an empty process census with two
  recursive population checks. The supervisor owns the cgroup binding and
  prevents migration or reuse.

Run the offline tests from the repository root.

```sh
python3 -B -Werror::ResourceWarning -m unittest discover \
  -s docs/prds/spikes/i4f/google-peer-image-acquisition -p 'test_*.py'
```

Before acquisition, the executable guest package must pin the Podman binary and effective
registry configuration, enforce the reviewed firewall and account lifetime, confirm the
client's output shapes, and verify owned-resource cleanup. The calibration uses the
[separate peer identity fixture](https://github.com/gorban/opencode-sandbox/pull/212) only after it verifies
the exact image archive and source receipt.
