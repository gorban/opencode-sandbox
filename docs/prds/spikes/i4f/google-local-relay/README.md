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

The calibration manifest selects one image provenance format. The existing
`google-peer-calibration-manifest-v1` requires a pull receipt and emits
`origin_kind=registry-pull`. A historical base using a retained OCI export
requires `google-peer-calibration-retained-manifest-v1` and a
`google-peer-retained-source-image-v1` receipt. Its manifest also pins
`image_archive_size` and `image_archive_manifest_digest`. The receipt records
the independently attested registry index and Linux/amd64 manifest, the
distinct serialized OCI manifest, archive hash and size, config and ordered
layer diff IDs, and `raw_registry_manifests_retained=false`. Its result emits
`origin_kind=retained-oci`. Before importing retained bytes, the separately
reviewed preboot package must independently rehash and verify the closed OCI
graph from the private archive copy. The guest checks the imported image ID,
OS, architecture and ordered layer diff IDs before and after the cases.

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
