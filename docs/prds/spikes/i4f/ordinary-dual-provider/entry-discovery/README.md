# Credential-free managed discovery rehearsal

This rehearsal exercises the managed Bash command, its one-record client handoff,
and the protected discovery reader on independent synthetic evidence. It gives a
keyless catalog and config to an in-memory test sink. The shell receives no
result, and no stock picker, provider, credentials or legacy launch runs.

## Offline checks

From the repository root:

```sh
python3 -B -m unittest discover \
  -s docs/prds/spikes/i4f/ordinary-dual-provider/entry-discovery -q
```

These checks exercise the real admission API with synthetic Full, Mini and
scoped inputs, the private publication state, the IPC format and disposable
local socketpairs. The held setup tests substitute the outside observations
and assert which permit can be sent at each stage. A zero-length packet is
readable while its sender is alive. A readable second packet and any peer loss
each prevent discovery publication.

## Exact isolated package

Go through exact source and package preflight on a separately owned disposable
scope before invoking the staged package. The merged managed Bash file is used
unchanged, and `ordinary-client` is the fixture-only executable for the Bash
template's fixed target. Neither needs installing on the workstation.

- Freeze the repository source, fixture files including their executable modes,
  native bootstrap binary and the exact interpreter, library and import
  inventory. Stage a fresh owner-only package with a read-only `manifest.json`,
  `bootstrap.so` and a closed `root` tree. The verified client source lives
  inside that tree at `root/fixture/client-source`. Keep the workstation's
  config, home, credentials, services and workspaces out.
- The native child announces `H` before any fixture mount. On the held
  child, the outside owner verifies the owned pidfd, parent, PID 1, single
  thread, independent user, PID, mount and network namespaces, and the empty
  loopback-only network view. That allows the `R` permit to make propagation
  private, mount the skeleton and fresh procfs, and detach the preceding root.
- At `P`, the outside owner verifies the exact closed skeleton mount
  inventory and checks that fresh `/proc/1/ns/pid` matches the observed
  namespace. Only `M` permits binding the already verified source to the
  fixed `/usr/libexec` destination. Both mount sources are resolved inside the
  child's mount view and checked against the independent package descriptor
  identities.
- At `C`, the outside owner reads back the read-only client mount and verifies
  that setup capabilities are gone and `NoNewPrivs` is set. The last permit is
  the bounded exact case record, followed by EOF. The controller confirms the
  namespace, client identity, mount policy and exact EROFS result before
  executing Bash. Only the null device, fresh procfs, loopback and private
  scratch are made available. No cgroup namespace or manager is needed.
- Stage the immutable approved client record at `/fixture/client-intent.json`
  from fixture-owner inputs, separate from the invoked argv. The controller
  creates the socketpair afterward and records its device and inode. It checks
  those against the same stopped client's single application descriptor before
  release. The bridge compares its own before and after fstat and then
  wraps that descriptor once. No extra application descriptor crosses startup.
- Keep the client held at the second stop during the admission child's read.
  The controller watches the original socket and client pidfd separately from
  the admission child. Unexpected data or loss closes the child's admission
  writer and requires retirement. The controller publishes after the read,
  both children and all channel aliases retire. Cancellation and publication
  pass through the same state fence.
- Run fresh bare Full, explicit Mini and explicitly narrowed cases. Require the
  unfiltered case to show repeated model IDs under distinct provider/profile
  scopes. Exercise crossed attempt, mismatched intent, attendance, expiry,
  continuity loss, extra or empty packet, early or uncertain retirement, owner
  loss, duplicate request and final cancellation. Retain redacted phase and
  retirement evidence with each outcome. The current offline checks cover some
  of those controls without the actual command and PID 1 scope.

The expected output is one private synthetic discovery result per successful
case. Live seat and policy, continuity, credentialed inference and stock tools
require their own acceptance evidence.

## Host runtime to pin at preflight

The source and offline checks currently use Fedora 45 x86-64, Linux
`7.3.3-ogc1.1.fc45.x86_64`, GCC 16.2.1, glibc 2.44, Bash 5.3.15 and CPython
3.15.2. The executable readbacks for this candidate are:

| Staged entry | Observed SHA-256 |
|---|---|
| `/usr/bin/bash` | `f30311f5eb539aae6754789d79ebdab1e0cfebc00c450c050e511f4a5d61d5f5` |
| `/usr/bin/python3` | `6f933b660b600b922b7b77ea16a34f1dc336fbd567f728f13a7d7be07c418390` |
| `/lib64/ld-linux-x86-64.so.2` | `b7e1a25492d68a62ced6ce8de70af79b02090e5e05431f706a18547514f845a7` |

Pin the real Python target bytes and the closed `/usr/lib64/python3.15`
inventory, or a reviewed explicit subset. Resolve and pin the ELF interpreter
and every needed library for Bash, Python, the bootstrap and the staged
`lib-dynload` extensions. The offline admission observations include
`libpython3.15.so.1.0`, `libc.so.6`, `libm.so.6`, `libgcc_s.so.1`,
`libffi.so.8`, `libcrypto.so.4`, `libssl.so.4`, `libz.so.1`,
`liblzma.so.5`, `libbz2.so.1`, `libzstd.so.1` and `libuuid.so.1`.
Bash additionally needs `libtinfo.so.6`. Stage exact regular files at resolved
interpreter and soname paths. The package verifier rejects symlinks and hard
links. Confirm locale startup in both the controller and the bridge. Python
can synthesize `LC_CTYPE` after exec, so the bridge checks the kernel's initial
environment and the three actual null descriptors.

Before the first end-to-end case, record the exact native build and artifact
hash, closed package digest, copied source identities, and stage observations
in a disposable scope. Confirm that the host permits unprivileged user,
mount, PID and network namespaces, exact pidfds and the held one-byte
transitions. A case must begin with a live cutoff no more than 20 seconds ahead
on `CLOCK_BOOTTIME`. The exact outside retirement check has a separate
two-second forced-reap allowance. The admission child's existing 285-second
monotonic read horizon and reservation margin are unchanged. A denied
primitive or unresolved retirement leaves the run unqualified. The offline
suite does not create a namespace or run the staged command.
