# Google CLI artifact pin · offline verifier walkthrough

Parent [I4c](../../../prd_i4c.md) · [native holder Gate 1, PR #137](https://github.com/gorban/opencode-sandbox/pull/137) · [one-use offline holder, PR #139](https://github.com/gorban/opencode-sandbox/pull/139)

Implement a private Python verifier with a single positive outcome, **synthetic bundle
verified**. The native admission entry point returns a typed refusal before touching any
supplied path. There is no exec, launch path, credential access, stage creation, networking
or link to the public provider registry. The offline holder exercises ordering independently.

## Inputs and trust

A trusted offline caller supplies a directory descriptor for a dedicated, already-provisioned
synthetic tree, the expected owner UID, and the independently fixed SHA-256 of
`manifest.json`. Keep both owner and digest outside the tree and its manifest. The caller
owns the mount and namespace, supplies trusted procfs for reopening an anchored regular
file, and excludes concurrent trusted writers. A descriptor-relative verifier can check
physical objects and content. Require Linux openat2 with RESOLVE_NO_XDEV,
RESOLVE_NO_SYMLINKS and RESOLVE_BENEATH for each descendant open. Refuse if those
constraints are unavailable. The trusted caller anchors the mount; the open constraints
reject crossings below it, including same-device bind mounts. Transfer of the verified
tree to a separately attested read-only launch mount belongs to the future native driver.

Use strict, bounded JSON with a closed schema and duplicate-key rejection. The synthetic
manifest names the schema/kind, x86-64 GNU/Linux architecture, fixed argv
`["/bin/agy","acp"]`, static ELF entry/loader/library inventory, and each exact projected
file size, SHA-256, and role. Roles determine exact mode: `0555` for the entry and loader,
`0444` for dependencies and records. Use a closed layout with physical directories of
mode `0555`, `bin/agy`, a flat `lib64` (the same path in the projection), and four
data records `release.json`, `runtime.json`, `settings.json`, `effective.json`.
The real vendor observation has no verification manifest or positive token.

The release record is explicitly synthetic and binds the extracted entry bytes.
The runtime record binds the synthetic guest image and policy identifiers, the flat
library lookup contract and exact static dependency inventory. The settings record
requires exact restrictive fixture values including `useG1Credits: false`; it is an
input record for the model. The separate effective record binds the entry, runtime and
settings digests, plus a closed list of config inputs, fixed argv, fixed empty cwd, and
an exact sterile environment with only synthetic HOME/XDG locations. Require the expected
denies, credits disabled, and no alternative sources in the synthetic contract. Reject
absent, changed, stale, ambiguous or narrower evidence. These are fixture assertions about
synthetic precedence. A vendor settings file, documentation or a manually declared
effective record cannot establish what settings a real CLI resolves.

## Verification flow

```text
native mode -> refuse before any file, descriptor, path or environment inspection
synthetic mode:
  anchor the caller's directory descriptor; check owner, physical directory and mode
  open manifest under anchor with no symlink following; measure and compare the external pin
  decode the closed schema; reject unsafe components, roles, duplicates and resource excess
  walk only the closed inventory using descriptor-relative constrained opens
  use O_PATH and fstat before regular-file data opens; reject aliases/nonregular types
  demand exact owner, mode and single-link regular files; disallow descendant mount crossings
  read exactly the pinned bounded byte count and reject trailing bytes
  capture each file once as immutable bytes, hash that capture and compare before/after metadata
  parse JSON and ELF from those exact hashed bytes; never parse by rereading the source fd
  measure PT_INTERP and DT_NEEDED using bounded ELF64 program headers / mapped strings
  allow one fixed glibc loader and resolve exact simple DT_NEEDED names in the flat lib64
  reject alternate dynamic lookup controls or paths and missing/extra dependencies
  traverse each object once; glibc cycles and loader self-references are permitted
  validate synthetic release, runtime, settings and effective-record bindings
  compare final identities, metadata and directory inventories through the anchored tree
  return an offline evidence value with manifest digest; close all internally owned fds
on any failure:
  return a sanitized refusal; create no files and publish no evidence
  retry only with a fresh dedicated tree and the same independently reviewed pins
```

Reject interpreter mismatch, wrong ELF machine/class, unsafe or duplicate dependency names
and loader redirection tags including RPATH/RUNPATH, AUDIT/DEPAUDIT, FILTER/AUXILIARY.
Bound each fixture capture and its total budget before allocating memory. Retain only
parsed metadata and fingerprints after each member, with the descriptor kept for final
identity and metadata checks. Even a source change between hashing and parsing cannot
feed the parser a second version. The final comparison checks whether the original tree
still matches the measured snapshot.

The closure covers the static kernel interpreter and transitive ELF dependencies within
the model. Actual glibc resolution (cache, preload, hwcaps, tunables), modules loaded
at runtime (such as NSS), global state and the native config resolver need independent
build-specific evidence. Final native policy must bind these plus the exact projected
runtime/image and its read-only placement before native launch authority exists.

## Acceptance controls

- Byte-identical synthetic bundle passes. Fixtures are deterministic, build ELF byte records
  without starting or compiling any child, and keep all data under a fresh scratch directory.
- Same-size binary, loader and library changes fail, even with a matching self-generated
  manifest if the external pin did not change. Dependency omission and unreferenced objects,
  interpreter changes, alternate loader tags, malformed program headers and path escapes fail
  even under a freshly pinned fixture manifest.
- Refuse symlinks, hard links, FIFOs, unexpected entries, writable or wrong-owner members,
  rewrites during hashing and directory or entry replacement before the final comparison.
  Exercise a source mutation between hash and parse with a barrier and check that parsing
  sees the original captured bytes and the final identity check refuses the changed tree.
  Exercise a same-filesystem bind over a subtree. A portable syscall tripwire checks that
  each descendant open requests the no-crossing flag and refuses kernel failure. Where an
  isolated mount namespace is available, require the real same-device bind to be rejected.
- Refuse stale config evidence, config path/argv/env overrides and credits or tool grants,
  including a freshly hashed manifest for invalid synthetic records.
- The native entry point also refuses a valid synthetic tree under its exact expected hash.
  Arm a tripwire for any descriptor operation, path coercion, filesystem access or
  environment lookup on that route. Guard the negative tests with zero process launches.
  No native credentials or guest are needed to qualify this verifier.

## Official release receipt

The [public installer](https://antigravity.google/cli/install.sh) selects the current
GNU/Linux amd64 manifest. It was read as documentation and was never executed.

| Measured field | Value |
| --- | --- |
| Publisher manifest | [linux_amd64.json](https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/linux_amd64.json) |
| Exact manifest bytes, SHA-256 | `61bebf23d481cc1ba143552bb43d732d115dbf971a81843947ab6449a347c9ea` |
| Manifest release and archive build | `1.5.20` and `6722198040346624` |
| Versioned archive and object generation | [cli_linux_x64.tar.gz at generation 1795914690721470](https://storage.googleapis.com/antigravity-public/antigravity-cli/1.5.20-6722198040346624/linux-x64/cli_linux_x64.tar.gz?generation=1795914690721470) |
| Archive size | `103733851` bytes |
| Publisher checksum, SHA-512 | `18f3e9fde2aa605762b1b0950915fa6675ec19c2fbc207119ef20b1e8ff02ff6a85e5c7b90e3db44004127dc32bd0b5da717284624d339b7c559a143a30f2f4c` |
| Independently measured archive SHA-256 | `7a29d559fed896471a846e067023eee84e4bed60654f1dd0c9e00f70671565eb` |
| Exact archive inventory | One regular member named `antigravity`, size `281662176` bytes |
| Independently measured member SHA-256 | `f4fd2a6b777d25a19f08a48c6959908fd1fbb3bd63d918d4937ae8f925e59b48` |
| Entry identity | ELF64 little-endian GNU/Linux x86-64 PIE, GNU build ID `a2a16b9788d6ac6ddeabd6cf224e6d58` |
| Static interpreter | `/lib64/ld-linux-x86-64.so.2` |
| Ordered direct dependencies | `libresolv.so.2`, `libpthread.so.0`, `libm.so.6`, `libdl.so.2`, `librt.so.1`, `libc.so.6`, `ld-linux-x86-64.so.2` |

To reproduce the receipt, fetch the exact versioned archive with its object generation
over HTTPS into private scratch. Check its byte count and both archive digests before
decoding it. List every member and compare to the closed inventory before streaming the
regular member into a non-executable scratch file. Measure its complete size and SHA-256
then inspect its header, program headers, dynamic section and notes using static
`readelf -W -h -l -d -n`. Close and remove scratch files afterward. The publisher's
listing is mutable. If it has advanced, report that an independent reread of its earlier
raw bytes is unavailable and check the versioned archive using the retained receipt.

The publisher checksum supports the download lineage. The future admission pin must
separately come from reviewed, fixed, out-of-band release and runtime evidence. The table
is a static observation and supplies no launch authority. Any changed manifest, member,
release or runtime requires fresh review before repinning. A future launch must use only
the absolute staged path, remove all PATH and installed-artifact fallback, and contain
self-update with an immutable mount, no update authority or target, and no updater egress.
It must separately establish whether the exact build offers a documented updater-disable
setting and verify the effective startup behavior within those constraints. Keep admission
closed if the updater or its effects cannot be ruled out.
