# Dashboard fixture generator coverage

Run from a trusted checkout on Linux amd64 with rootless Podman.

```sh
python3 -IB tests/js-generator-coverage/prove.py
```

From devbox, run it on the host.

```sh
distrobox-host-exec /usr/bin/python3 -IB tests/js-generator-coverage/prove.py
```

The command uses the Git tree of HEAD. To qualify an already prepared
reviewed tree before committing, pass its full tree ID as `--tree`. The
proof reads source, specs and fixture expectations from that single
tree. Use `--show-manifests` to include the sorted Git blob and SHA-256
inventory in the output.

The proof pulls the pinned Node 24.22.3 Linux amd64 image anonymously into
a private Podman store. Five fresh containers run with networking disabled.
An isolated regeneration compares exactly 157 generated files with Git
blobs. The four hand-maintained conformance files are outside that
comparison.

| Coverage run | Lines | Branches | Functions |
| --- | ---: | ---: | ---: |
| Both specs | 2,386/2,386 | 794/794 | 360/360 |
| Schema keyword test omitted | 2,386/2,386 | 793/794 | 360/360 |

The two module controls must fail before writing fixtures. One omits
`hello.ts`, and the other imports a path outside the staged allowlist.
The two V8 profiles corroborate the staged file labels. Runtime-provided
labels are opaque, while the source identity comes from the Git tree.

This command is manual. Portable CI checks the Python driver, and the
standalone results have no Sonar registration. Setting
`OC_TEST_NO_PODMAN=1` exits with a failure before opening Podman.

[The pinned Node image's release metadata](https://hub.docker.com/v2/repositories/library/node/tags/24.22.3-alpine)
