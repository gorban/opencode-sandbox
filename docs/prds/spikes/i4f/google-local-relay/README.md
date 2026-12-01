# Synthetic Google relay peer-identity calibration

This spike measures receiver-local Linux peer metadata on a disposable,
credential-free AF_UNIX connection. It uses a socket bound before container
creation so Podman can apply its ordinary private SELinux relabel. The reviewed
production startup design uses a different absent-then-late-bound endpoint
sequence. Calibration output always says
`endpoint_sequence=prebound_identity_control`,
`production_held_start_qualified=false`, and
`production_verdict=UNQUALIFIED`. It emits no direct-identity or custody
verdict. The full negative-control matrix and the later held-start mechanism
remain open.

The runtime code is split between the guest controller
(`peer_identity_calibrate.py` and `peer_identity_guest.py`), the one-shot
container helper (`peer_identity_helper.py`), and bounded diagnostic
primitives (`peer_identity_control.py`). The helper has no provider imports,
credentials, route or inference. Its only output is one synthetic observation
after the controller sends a random nonce. The host listener's kernel socket
identity and the visible pathname's VFS identity are recorded separately.

Offline checks:

```sh
python3 -B -m unittest discover -s docs/prds/spikes/i4f/google-local-relay -p 'test_*.py' -v
```

There is no workstation launch command for this probe. A separate exact
preboot package must pin the source archive, OCI image archive, guest, kernel,
SELinux policy, Podman and runtime, manifest, argv, mounts, evidence limits,
and cleanup before any physical run. Both security reviewers must clear that
package; a clean isolated guest must then be reserved. Do not use a
provider-configured workstation account or treat the result as authority for
the public launcher.
