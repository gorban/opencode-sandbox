# Google provider-local relay construction — Gate 1 R7A

Pinned review base: `origin/main` `96ae56aeb8b72bdec9bdbba83fbd04303f3651f4`

Supersedes R6A. R7A preserves R6A's inert boundary, split mounted-source/host-control custody,
three-file provenance, one-shot failure model, validated single-call argv projection, exact CLI, and
mandatory CI registration. It corrects acquisition without adding a coordinator API or editing a
shared module: provider-local `oc_google/text_relay.py` opens and pins `job.root` itself after
`_SessionJob.prepare()`, using the existing `_open_owned_dir_pin` trust policy, and separately opens
and pins the trusted checkout root. Parent/root fds remain open through staging and argv projection;
only fixed relative descendants are walked.

This remains an inert artifact-construction slice. It creates no listener, subprocess, container,
Podman object, broker connection, accepted socket, fake-upstream request, or normal-launch path. The
module-level `oc_google/text_adapter.py:_slot_handle()` remains unchanged and continues to raise
`google_attended_relay_unwired` for `LocalGoogleTextBroker`.

## Scope and host trust boundary

Allowed future repository changes are limited to:

- `oc_google/text_relay.py`: provider-local host custody, verification, and unprepared argv
  projection, including the current-main private import
  `oc_openai.shell_cleanup_owner._open_owned_dir_pin`;
- `oc_google/google_relay_entry.py`: deliberately inert refusal source;
- `tests/test_google_text_relay.py`;
- `tools/ci/run.py`, only to register those implementation/test files in `PYTHON_FILES` and the test
  in `SUITES`;
- `tests/test_ci.py`, only for that registration contract; and
- one scoped PRD finding after review.

Forbidden: edits to Google adapter/broker/delivery/turn modules, `oc_openai/*`, provider contracts,
registry, catalog, launcher, configured caller, protected writer, shared admission, or live/e2e
fixtures. No job-root or checkout-root fd is asserted to come from coordination. No shared interface
or coordinator behavior is required.

R7A runs in the existing trusted same-UID workstation host process. A malicious same-UID workstation
process is inside that host trust boundary; R7A does not claim to defend against it. The sandbox has
no general access to host job or checkout paths beyond explicit mounts. In this slice no container is
created; the future source mount is read-only and closed, while control and checkout are unmounted.
Descriptor pins, no-follow relative walks, hashing, and post-operation revalidation defend against
untrusted path replacement, not a compromised trusted host.

R7A performs no socket, process, thread, Podman, guest, network, peer-binding, lease-mutation,
runtime-cleanup, or prepared-pod action. **No source execution** means no subprocess/script/container
execution and no import-time service action. Tests may import the inert entry module and call its pure
parser/refusal with patched bounded streams. Import defines constants, one private exception, and pure
functions only; it does not inspect ambient argv, write, exit, mutate files, or start/register work.

## Host/runtime split and closed manifest

`oc_google/text_relay.py` is host-only and never staged. `oc_google/google_relay_entry.py` is the
sole new staged source. The entry contains only standard-library constants, bounded parser, fixed
refusal, and guarded script entry. It contains no dormant socket/listener/connect/accept, lease,
grant, proof, FD/SCM_RIGHTS, handoff, polling, readiness marker, child, subprocess, thread, network,
file mutation, or broker code. It cannot be imported as a service and has no success path.

The mounted source manifest is exactly:

```text
relay.py                 byte-equal to trusted `oc_openai/managed/relay.py`
session_relay.py         byte-equal to trusted `oc_openai/session_relay.py`
google_relay_entry.py    byte-equal to trusted `oc_google/google_relay_entry.py`
```

No marker, record, initializer, cache, config, temporary member, or auxiliary file is created in or
mounted from source.

## Provider-local job-root acquisition

The trusted caller supplies the existing `_SessionJob`, not an fd. Only after `job.prepare()` creates
its private layout, `text_relay.py` calls the existing current-main helper
`_open_owned_dir_pin(str(job.root))` from `oc_openai/shell_cleanup_owner.py:194`. R7A does not copy or
modify it. The helper returns `(parent_fd, root_fd, st_dev, st_ino)` or fails closed. Its existing
policy:

- opens the immediate parent using `O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC`;
- accepts that parent only if same-euid and not group/other writable, or exactly sticky `/tmp` owned
  by root or uid 65534, through `_is_trusted_parent_dir`;
- opens the leaf name relative to retained parent fd using the same directory/no-follow/cloexec
  flags; and
- requires an euid-owned directory with agreement between root-fd `fstat`, no-follow parent-relative
  `stat`, and absolute `lstat` device/inode.

Because `_open_owned_dir_pin` does not require private leaf mode, R7A adds an immediate provider-local
`fstat(root_fd)` check: real directory, expected euid, mode exactly `0700`, no group/other bits, and
the returned device/inode. Device, inode, uid, type, mode, and link count are recorded. `job.root`
must be absolute and mount-safe; its string rejects colon, comma, NUL, tab, carriage return, newline,
and other ASCII whitespace. Both returned fds stay open to terminal success/failure. Before and after
staging and after the builder call, R7A rechecks root `fstat`, parent-relative no-follow entry, and
absolute no-follow entry against the pin.

R7A does not require `/`, `/home`, or all system ancestors to be user-owned. Trust is anchored at the
existing immediate-parent rule: owned non-writable parent or root/nobody-owned sticky `/tmp`. It
never accepts another writable parent, non-owned leaf, leaf symlink, replaced identity, or non-0700
job root.

Only fixed names are opened relative to retained `root_fd`:

```text
source/
provider/
provider/provider.sock
grant/
proof/
proof/relay
google-relay-control/
```

Directories use `O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC` relative to held parents; final objects
use no-follow opens when validated. Names are module constants, never input, so `.`/`..`, separators,
empty names, or alternate descendants cannot enter.

`text_relay.py` creates absent `google-relay-control` via `mkdir(..., 0o700, dir_fd=root_fd)`, opens
it no-follow, applies/verifies exact `0700`, and fsyncs root. `EEXIST` is terminal: no preexisting
control directory is adopted. Any later failure leaves the one-shot job terminal.

Job attributes must equal exact lexical descendants `job.root / "source"`, `/ "provider"`,
`/ "grant"`, and `/ "proof"`. Each absolute descendant is final-opened and identity-compared with
the fd reached from root while the root/parent pin is rechecked. Those strings alone enter argv.

Custody is split:

1. **Mounted source:** fixed `source`, expected uid, exact `0700`, link count `2`; exactly relay and
   session files before staging and the closed three files afterward.
2. **Host-only control:** fixed `google-relay-control`, expected uid, exact `0700`, link count `2`,
   newly created/empty; never mounted; only it may hold ready/failed.

Source, provider, grant, proof, and control are distinct direct children of pinned root. Identities
are compared and mount strings checked later. Extras, aliases, symlinks, link-count disagreement,
path/fd mismatch, mounted control, or layout ambiguity fail.

## Provider-local checkout acquisition and source provenance

R7A receives no checkout fd. `text_relay.py` chooses exactly one trusted host path:

1. production default: lexical repository/install root derived from the trusted loaded module's
   absolute `__file__` (`oc_google/text_relay.py` -> `oc_google` -> root), not caller data; or
2. an explicit absolute root supplied only by a trusted in-process host caller for controlled
   installation/testing, never from launch spec, environment, sandbox/job/provider data, or CLI.

The chosen path must be absolute and mount-safe. `text_relay.py` calls the same current-main
`_open_owned_dir_pin` and retains checkout parent/root fds. The existing immediate-parent policy
applies unchanged. R7A additionally requires the checkout root fd to be a real expected-euid
directory, not group/other writable, with stable returned device/inode, uid, type, mode, and link
count. Parent-relative and absolute entry identity are rechecked throughout. No ownership condition
is imposed on system ancestors above the accepted immediate parent.

For module-derived acquisition, fixed relative `oc_google/text_relay.py` is opened no-follow from
checkout root and must equal the loaded module `__file__` entry. Symlink/mismatch fails. The explicit
trusted-host form passes the same pinning and fixed-source rules and grants no broader traversal.

Only these fixed paths are walked relative to checkout root:

```text
oc_openai/managed/relay.py
oc_openai/session_relay.py
oc_google/google_relay_entry.py
```

Relative directories are no-follow opened from held parents and must be expected-euid and not
group/other writable. Each source is `O_RDONLY|O_NOFOLLOW|O_CLOEXEC`, bounded regular, expected uid,
link one, not group/other writable; owner-writable `0644` is valid. Complete bytes/hash/identity/mode
are recorded and file/relative-parent fds revalidated after read.

Expected relay/session digests come from pinned checkout bytes, not constants or staged copies.
Existing copies independently match; Google entry is written from pinned bytes. No Git subprocess
runs. Ready carries schema `google-relay-ready/v1`, review base
`96ae56aeb8b72bdec9bdbba83fbd04303f3651f4` as design provenance only, and canonical
`source_manifest_sha256` over fixed paths, sizes, modes, and lowercase digests. Descriptors and hashes,
not review-base text, are runtime authority.

## Durable one-shot staging and host-only records

Preflight validates both acquired pins, descendants, sources, and existing staged files. Existing
relay/session files must be regular expected-uid `0444`, link one, bounded, and equal trusted bytes.

Create `google_relay_entry.py` relative to source with
`O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC`; immediately `fchmod(0o444)`, fully write, fsync, close,
and fsync source. Reopen no-follow and require regular/uid/`0444`/link-one/size/hash. Apply identical
post-read checks to all three members.

Then create `google-relay.ready` only under control with
`O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC`; `fchmod(0o400)`, write/fsync/close, fsync control.
Bounded canonical ASCII binds schema/source manifest; job/check-out parent/root pin identities;
job-root/source/control device/inode/uid/mode/link; every member name/device/inode/uid/mode/link/size/
hash; and staged-manifest digest. Reopen requires regular expected-uid `0400`, link one, exact bytes.

After post-preflight failure, best effort creates `google-relay.failed` only under control with the
same create/no-follow/cloexec, `fchmod(0o400)`, bounded typed code, fsync and link-one readback. State
is never removed/overwritten. Marker, partial/final/extra source, control extra, or contradiction makes
retry terminal. Failed marker failure still leaves unexpected partial state blocking. Recovery is
external destruction of the job and fresh creation; no reset/retry/cleanup API.

Before/after argv projection, acquired parent/root fds, path-entry agreements, descendants, ready,
source set, metadata/hashes, and absence of failed/extras are revalidated. The later
path-to-Podman-create race is explicitly deferred to R3B; R7A creates no container and does not claim
that race closed.

## Frozen validated unprepared argv projection

The wrapper calls existing `_validate_spec()` on raw trusted mapping. No validated flag exists.
`_prepared_pod` is rejected before/after; no `defer_bind`, `relay_name_override`, prepared-create, or
readiness argument is exposed/passed.

Before one builder call require: real `_SessionJob` and `relay_mod.Lease`; ASCII `inc_` + 32 lowercase
hex; positive exact-int generation/deadline <= `2**63-1`; exact-int valid slot and relay port; exactly
`google/<valid-instance-label>`; and all locally acquired pins and mount-safe descendant paths valid.

Call `_build_relay_args()` exactly once with normalized spec, job, slot, port, provider label only.
Captured argv retains canonical provider-slot name/pod/labels, pull/proxy/image/log/restart,
user/namespaces/capabilities, random MCS, read-only root, bounds/image, and four exact mounts:

```text
source   -> /source:ro,Z,nosuid,nodev,noexec
provider -> /provider:ro,Z,nosuid,nodev,noexec
grant    -> /grant:ro,Z,nosuid,nodev,noexec
proof    -> /proof:ro,Z,nosuid,nodev,noexec
```

`/source/session_relay.py` occurs once at exact ending tail
`[relay_image, "python3", "-B", entry, incarnation, generation, deadline, port]`. Replace only it with
`/source/google_relay_entry.py`; all else byte-identical. Production never predicts MCS; tests may
freeze or compare captured return. Revalidate all pins/entries/members after build before return.

## Exact inert CLI

Accept exactly program plus four positional values, no flags: ASCII `inc_[0-9a-f]{32}`; positive
ASCII generation `[1-9][0-9]{0,18}` <= `2**63-1`; identical deadline; canonical port `8401..8416`.
Reject Unicode digits, signs, whitespace, leading zeroes, empty/overlong/overflow, both deferred/
readiness flags, all flags, and missing/extra values. Pure parser returns tuple or fixed private
exception with no I/O. Pure refusal with explicit streams returns `64`, exact stderr
`google_relay_inert_refusal\n`, empty stdout, no echo/traceback for valid or invalid input. Guarded
script entry passes real argv/streams and exits 64. Import does nothing. No success path.

## Focused tests

Run with `python3 -B`; no socket or child.

1. AST/import rejects forbidden/dormant runtime and import-time action; pure parser/refusal tests use
   patched bounded streams across all CLI edges.
2. Job acquisition covers owned private parent and root-owned sticky `/tmp`, exact existing helper
   semantics, retained fds, added `0700` leaf check, fixed descendants, and pre/post identity. Reject
   writable/untrusted/non-sticky parent, wrong uid/mode, symlink/replacement/alias, unsafe path, and
   arbitrary relative name.
3. Checkout acquisition covers module-derived and explicit trusted-host path, module identity,
   parent policy, retained fds, fixed sources only, and rejection of untrusted channels, symlink,
   mismatch, drift, wrong uid/type/link/mode.
4. Successful stage proves three source files, zero source markers, separate ready, all pin/directory/
   member identities/modes/links/sizes/hashes/fsync and no extras.
5. Reject aliased source/control/mounts, preexisting/mounted control, path/fd mismatch, wrong layout,
   unsafe strings, source marker.
6. Restrictive/permissive umasks yield `0444` source and `0400` markers; hardlinks fail.
7. Inject each I/O/metadata failure; require host-only failed or terminal partial state, no retry.
8. Reject malformed record/manifest, post-ready mutation, or any pin/descendant/member change around
   projection.
9. Spies prove validation first, one builder call/authorized inputs, and invalid values fail pre-build.
10. Cover mount/pin/tail mismatch; frozen test MCS yields one entry replacement, otherwise exact argv.
11. Assert adapter unchanged and exact `google_attended_relay_unwired` guard.
12. Assert mandatory `PYTHON_FILES`, `SUITES`, and `tests.test_ci` registration.

Predecessor control retains helper/tests/CI and swaps only base adapter; all R7A tests pass. This is an
inert primitive, not behavioral/provider qualification.

## Gates and non-claims

Implementation requires exact named and independent Security/General clearance. Executable relay or
import-time action, prepared mode, extra source, source marker, adapter/shared edit, coordinator API,
copied/weakened parent policy, second builder call, broader argv delta, arbitrary relative walk,
untrusted checkout path, identity behavior, retry/reset, socket/process/container action, or runtime
cleanup returns to design review.

Before review: focused/unchanged adapter tests; predecessor control; mandatory `tests.test_ci`;
`git diff --check`; real-Podman `tests/security.sh` exact counts; pinned quality/Sonar; distinct
adversarial and two exact-head external reviews; green CI. `tests/parallel.sh` is not required.

R3B separately owns runtime source, prepared creation, deferred path-to-Podman-create binding,
reciprocal rootless `SO_PEERCRED`, identities both ways, child/one-shot binding, and full
accept/handoff/cancel/FD/lease/retirement. No TOFU, wildcard, or weakened identity is allowed.

R7A proves only locally pinned closed source, separate host-only state, inert refusal, and one-call
unprepared Google-slot argv projection. It does not prove runtime execution, prepared readiness,
Alpine placement, bind/accept, identity, FD transfer, lease handling, cleanup, fake-upstream text,
adapter integration, Podman/rootless/SELinux behavior, Google credentials/text, registry/public
launcher/configured caller/stock OpenCode/tools/guest qualification, or Human review.
