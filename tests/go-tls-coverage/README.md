# Archived Go TLS client statement coverage

Run on a Linux amd64 host as a non-root user with rootless Podman:

```sh
python3 -IB tests/go-tls-coverage/prove.py
```

From the devbox distrobox, run the command on the host:

```sh
distrobox-host-exec /usr/bin/python3 -IB tests/go-tls-coverage/prove.py
```

The proof anonymously pulls an exact Go 1.27.4 image into a private Podman store.
Each test run uses a fresh network-disabled container. The test creates synthetic
certificates and listens only on container loopback. It checks successful TLS
verification with the trusted root and the exact unknown-authority error with a
valid, unrelated root. It runs the archived client without changing the source.

| Fresh run | Expected native coverage |
| --- | --- |
| No selected tests | 0 of 15 statements across five compiler blocks |
| Both trust outcomes | 15 of 15 statements |
| Trusted root only | 14 of 15 statements, missing the failure block at 27.4–28.1 |
| Unrelated root only | 14 of 15 statements, missing the success block at 29.4–30.1 |

The proof uses the native Go statement metric. Go reports no branch metric here.
This standalone command is outside the portable CI suites and Sonar coverage
registration.

The image is the Linux amd64 leaf created and pushed on 2026-11-24.
[Docker Hub image metadata](https://hub.docker.com/v2/repositories/library/golang/tags/1.27.4)
