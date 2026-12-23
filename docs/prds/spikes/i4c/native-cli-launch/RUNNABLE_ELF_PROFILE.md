# Offline inert ELF profile · proposed implementation walkthrough

Parent [Gate 1 walkthrough](WALKTHROUGH.md) and [I4c sign-in and custody](../../../prd_i4c.md).
The Gate 1 walkthrough cleared at PR #143 head
`899a0b669de4c1c1c654c66126fa93c0b2a8be91`. This proposal supplies the exact
runnable profile choices that walkthrough assigned to design review. Both reviews
for these choices are pending. The source snapshot for this proposal is
`cde54feb67419427df8f0ab2a78cbcb86f998ef5`.

## Decision and scope

Use a versioned, closed profile for one pinned inert ELF64 Linux x86-64 PIE, its
marker DSO, glibc and the matching loader. Reject artifacts that require any additional
object, interpreter, alias, header, dynamic tag or loader input. A different runtime or
compiler output requires a new inventory, pin and profile review. Keep #142's synthetic
manifest, verification result and native admission refusal intact.

The stock OpenCode selector ultimately needs a separately qualified native holder
behind the reviewed launch path. The selector alone supplies no evidence of which
interpreter or libraries the kernel and loader chose. This slice supplies a static
reference closure for testing that boundary with inert code. The sealed inert run
still needs the immutable projection, same-image readback, live mapping evidence,
entry barrier, owner retirement and publication gates in the parent walkthrough.
The vendor holder, shared admission and stock route remain separate qualifications.

## Measured artifact proposal

Observed locally with Fedora 45 x86-64 packages `glibc-2.44-2.fc45.x86_64`,
`glibc-devel-2.44-2.fc45.x86_64`, `gcc-16.2.1-3.fc45.x86_64` and
`binutils-2.47-1.fc45.x86_64`. GCC reported release 16.2.1 and GNU ld reported
2.47.20260726. `rpm -V glibc.x86_64` exited zero. The runtime files were read
from the installed package paths `/usr/lib64/libc.so.6` and
`/usr/lib64/ld-linux-x86-64.so.2`; both resolved to regular files. This is local
provenance for selecting the profile. Pinning the guest image, authenticated package
source, verity image, boot, policy and supervisor tools still belongs to sealed
qualification. The compiler and inspection tools ran on the development host
with its installed loader and libraries. The measurements below are static
inspection of the candidate files. No fixture entry, projected runtime or
sealed guest was executed.

Use these exact file contents for the source candidates, including the trailing
newline in each file.

`holder_fixture.c`, SHA-256
`5488c5fe3736f71056fb12f1b50718134d919e95260c58f0d9b2aa713af1c671`:

```c
#include <stddef.h>
#include <unistd.h>

extern const char *fixture_marker(size_t *size);

int main(void)
{
    size_t size;
    const char *marker = fixture_marker(&size);
    return write(STDOUT_FILENO, marker, size) == (ssize_t)size ? 0 : 1;
}
```

`fixture_marker.c`, SHA-256
`a6e7ab7270dcc271462d50144321201d3f99bda69d4b932237adc55877d829e0`:

```c
#include <stddef.h>

const char *fixture_marker(size_t *size)
{
    static const char marker[] = "oc-runnable-fixture-ok\n";
    *size = sizeof(marker) - 1;
    return marker;
}
```

Build in a private directory with the named toolchain. The two builds used separate
directories and produced byte-identical outputs. Record the four byte digests and
inspect each object statically with GNU `readelf -Wlh -d`.

```sh
env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/cc -std=c11 -O2 -Wall -Wextra -Werror \
  -fPIC -shared -Wl,-soname,libfixture-marker.so.1 -Wl,-z,now,-z,relro,-z,noexecstack \
  -o "$stage/libfixture-marker.so.1" "$stage/fixture_marker.c"
env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/cc -std=c11 -O2 -Wall -Wextra -Werror \
  -fPIE -pie -Wl,-z,now,-z,relro,-z,noexecstack \
  -o "$stage/holder-fixture" "$stage/holder_fixture.c" -L"$stage" -l:libfixture-marker.so.1
```

| Projected path | Role | Mode | Bytes | SHA-256 | ELF ABI and entry address |
| --- | --- | --- | ---: | --- | --- |
| `/bin/holder-fixture` | Entry | `0555` | 12,632 | `133364669b06e4f8f92ad24325aa00299b7398a2a88e772c715ec65a4c6c9c24` | System V, `0x1090` |
| `/lib64/libfixture-marker.so.1` | Library | `0444` | 11,624 | `bde98beb4638b365100f4e416a03e4c654013cb1b077df27db1d6651f0c22b18` | System V, `0` |
| `/lib64/libc.so.6` | Library | `0444` | 2,495,368 | `1a5ca50598f2e49888a4ec486a7675888a02072753487ad310734021b6b4f512` | GNU, `0x7d520` |
| `/lib64/ld-linux-x86-64.so.2` | Interpreter | `0555` | 1,058,080 | `b7e1a25492d68a62ced6ce8de70af79b02090e5e05431f706a18547514f845a7` | GNU, `0x2d920` |

All four are little-endian current ELF64 `ET_DYN`, `EM_X86_64`, ABI version
zero and `e_flags=0`. The measured libc advertises its own ELF entry and
`PT_INTERP`. Its projected mode and role permit mapping as a dependency.
Record that its interpreter string matches the pinned loader. Kernel invocation of
the interpreter applies to the designated entry only.

| Object | `PT_INTERP` | `DT_SONAME` | Ordered `DT_NEEDED` |
| --- | --- | --- | --- |
| Entry | `/lib64/ld-linux-x86-64.so.2` | Absent | `libfixture-marker.so.1`, `libc.so.6` |
| Marker DSO | Absent | `libfixture-marker.so.1` | `libc.so.6` |
| libc | `/lib64/ld-linux-x86-64.so.2` | `libc.so.6` | `ld-linux-x86-64.so.2` |
| Loader | Absent | `ld-linux-x86-64.so.2` | Empty |

Each needed name is a basename, identifies exactly one manifest member directly
under `/lib64`, and equals that member's SONAME. The entry's interpreter edge
and the libc dependency edge bind the same loader member. There are no symlinks,
alternate names, preload, cache, hwcaps alternatives, NSS, locale, trust,
timezone modules or late loads in the projection. The runtime root contains
only `bin` and `lib64` with the four listed files. An eventual sealed launcher
must verify a separate private state projection and absence of other executable
or loader inputs. Its literal entry argv is `["/bin/holder-fixture"]`, cwd is
`/fixture-state/empty` and environment is exactly `LC_ALL=C`,
`HOME=/fixture-state/home` and `XDG_{CACHE,CONFIG,DATA,RUNTIME,STATE}_HOME` with
`/fixture-state/{cache,config,data,runtime,state}` as applicable, except the
runtime variable is named `XDG_RUNTIME_DIR`. The runtime parser does not treat
those paths as runtime image members. The installed loader contains built-in
`/lib64/` and `/usr/lib64/` search paths and cache/preload locations. The sealed
projection omits the alternate library directory and all loader configurations.
Static inspection does not verify which paths the loader actually searched.

## Parser contract

Read a fixed, independently approved manifest detached from the projected tree.
Proposed schema `google-cli-runnable-capsule@1`, kind `inert`, architecture
`x86_64-gnu-linux`. The single exact top-level record has `schema`, `kind`,
`architecture`, `argv`, `cwd`, `environment` and `files`. Each of the four
absolute-path keys in `files` has `role`, `mode` (four octal digits), `size`,
`sha256`, `osabi` (0 or 3), `entry` (integer), `interpreter` and `soname`
(string or null), and ordered `needed` names. Relative paths for filesystem
lookups come only from the fixed paths above. Require a separate offline
profile constant with the one approved manifest digest and a bounded strict
JSON parser that rejects duplicate and unknown keys, inexact types and missing
fields. The first reviewed implementation commits the canonical manifest and
its digest side by side, with external review checking them against independent
material. A caller may supply the exact record bytes and a trusted source root
descriptor. A caller supplies no authority to replace the allowlist or pin.

The profile uses exact object sizes and a 3,577,704-byte total ELF cap, with a
separate 8 KiB manifest cap. Maximum program header count is 14, program header
entry size 56 and offset 64, with at most a 4 MiB virtual span, 4 KiB page
checks and exactly three `PT_LOAD`s. Maximum `PT_DYNAMIC` span is 36 records
including padding (`Elf64_Dyn` is 16 bytes), and maximum dynamic string table
size is 35,268 bytes. The role limits can be tighter as shown below. The fixed
header sequence, flag values and metadata-in-load tests apply only to this
artifact inventory. There is no section-header-driven resolution.

| Object | Program headers in order |
| --- | --- |
| Entry | PHDR INTERP LOAD LOAD LOAD DYNAMIC NOTE NOTE NOTE GNU_PROPERTY GNU_EH_FRAME GNU_STACK GNU_RELRO |
| Marker DSO | LOAD LOAD LOAD DYNAMIC NOTE NOTE GNU_PROPERTY GNU_EH_FRAME GNU_STACK GNU_RELRO |
| libc | PHDR INTERP LOAD LOAD LOAD DYNAMIC NOTE NOTE NOTE TLS GNU_PROPERTY GNU_EH_FRAME GNU_STACK GNU_RELRO |
| Loader | LOAD LOAD LOAD DYNAMIC NOTE NOTE NOTE GNU_PROPERTY GNU_EH_FRAME GNU_STACK GNU_RELRO |

The three ordered load flags are `R, RX, RW`, respectively, with alignment
`0x1000`. The first starts at file and virtual offset zero and covers the ELF
and program headers. Refuse overlapping virtual load pages, truncated and
overflowing ranges, wrong alignment, executable writable loads and entry
addresses outside the executable file-backed load when the entry address is
nonzero. The RX load is fully file-backed. For the other segments require
their measured flags: `RW` for `DYNAMIC` and `GNU_STACK`, `R` for every
other segment. `GNU_STACK` has zero file and memory sizes. Require
`PT_PHDR` to describe the real program table; bind other nonempty file
spans to a unique load by virtual and file offsets. Require the dynamic span
to be within the RW load, RELRO to describe a prefix of that load and TLS
to have its initialized bytes in the RW load. Distinct NOTE ranges must
be nonempty and nonoverlapping; the GNU property range matches one NOTE
exactly. Refuse an interpreter mismatch, multiple interpreter records or a
string lacking the exact terminal NUL.

The exact admitted dynamic tag order for each pinned member follows. The
underlying integers are the ELF64 GNU/x86-64 ABI constants, with
`X86_64_PLT=0x70000000`, `X86_64_PLTSZ=0x70000001`,
`X86_64_PLTENT=0x70000003`, `RELRSZ=35`, `RELR=36` and `RELRENT=37`.
Names omit the `DT_` prefix. The first `DT_NULL` terminates entries and must
itself have value zero. Independently require a zero tag and zero value in
every padding slot after it.

| Object | Admitted tags in order, before the NULL | Dynamic records including padding | String bytes |
| --- | --- | ---: | ---: |
| Entry | NEEDED NEEDED INIT FINI INIT_ARRAY INIT_ARRAYSZ FINI_ARRAY FINI_ARRAYSZ GNU_HASH STRTAB SYMTAB STRSZ SYMENT DEBUG PLTGOT PLTRELSZ PLTREL JMPREL RELA RELASZ RELAENT FLAGS FLAGS_1 VERNEED VERNEEDNUM VERSYM RELACOUNT | 32 | 180 |
| Marker DSO | NEEDED SONAME INIT FINI INIT_ARRAY INIT_ARRAYSZ FINI_ARRAY FINI_ARRAYSZ GNU_HASH STRTAB SYMTAB STRSZ SYMENT PLTGOT PLTRELSZ PLTREL JMPREL RELA RELASZ RELAENT FLAGS FLAGS_1 VERNEED VERNEEDNUM VERSYM RELACOUNT | 31 | 145 |
| libc | NEEDED SONAME INIT_ARRAY INIT_ARRAYSZ HASH GNU_HASH STRTAB SYMTAB STRSZ SYMENT X86_64_PLT X86_64_PLTSZ X86_64_PLTENT PLTGOT PLTRELSZ PLTREL JMPREL RELA RELASZ RELAENT VERDEF VERDEFNUM FLAGS FLAGS_1 VERNEED VERNEEDNUM VERSYM RELR RELRSZ RELRENT | 36 | 35,268 |
| Loader | SONAME HASH GNU_HASH STRTAB SYMTAB STRSZ SYMENT RELA RELASZ RELAENT VERDEF VERDEFNUM FLAGS FLAGS_1 VERSYM RELR RELRSZ RELRENT | 24 | 709 |

Require FLAGS `BIND_NOW` (`0x8`) everywhere, with exactly `STATIC_TLS`
(`0x10`) additionally on libc. Require FLAGS_1 `NOW` (`0x1`), with exactly
`PIE` (`0x08000000`) additionally on the entry. DEBUG, where present, is zero.
Require SYMENT and RELAENT 24; PLTREL equals RELA; RELRENT and PLTENT are 8 and
16 where present. Require `DT_INIT` and `DT_FINI` addresses and the entire
`[DT_X86_64_PLT, DT_X86_64_PLT + DT_X86_64_PLTSZ)` code span to lie in the
unique file-backed RX load. `DT_PLTGOT` points to data in the file-backed
RW load. `DT_JMPREL` points to a relocation table. Check its full span from
`DT_PLTRELSZ`, the other relocation tables and the init/fini arrays against
their entry widths and file-backed load bounds. Check pointer-bearing metadata
starts against the unique file-backed load. Check that STRTAB and STRSZ
describe a bounded file-backed span and decode a terminated ASCII basename
for each NEEDED and SONAME, with no duplicate dependency names or directory
components. Exact member digests bind the contents of the hash, symbol,
version, note and relocation tables to the measured artifacts. Semantic
relocation, symbol resolution and runtime mapping behavior remain sealed
loader qualification gates.
All unlisted dynamic controls are rejected, including RPATH, RUNPATH, AUDIT,
DEPAUDIT, FILTER and AUXILIARY.

## Verification flow and tests

```text
require one approved detached manifest, its fixed digest and exact schema
take trusted source root descriptor and expected staging uid/gid
require staging root, bin and lib64 to be directories with mode 0555 and expected uid/gid
record each directory's identity and require the exact inventory
capture each pinned regular file by descriptor, checking mode/owner/link count
bound reads by that role's size and hash the captured bytes
inspect each captured byte string under its fixed ELF role
resolve ordered NEEDED names and the designated PT_INTERP to captured members
walk from the entry with a visited set and compare every direct edge and the closure
recheck inventories, file identities and directory mode/uid/gid/identity while descriptors are held
return offline evidence and the same immutable captured byte strings for image input
on any mismatch close descriptors, discard captures and return a sanitized refusal
```

The caller provides the trusted source root and procfs in an exclusively
controlled staging environment. Use the descriptor capture and bounds precedent
in #142, including `openat2` with no descendant mounts, no symlinks and beneath
resolution, exact dev/inode and metadata rechecks, and no aliases. For the
staging root and the `bin` and `lib64` directories, require mode `0555` and
the trusted expected UID and GID at capture and at final readback. Reopen
the children relative to the anchored root and compare their device and inode
with the held descriptors. Recheck the root identity on its held descriptor.
The offline evidence binds relative paths, source object identities, sizes, digests and
ordered edges to the independently fixed manifest; it carries no live
projected mount, verified superblock, kernel-resolved mappings or launch
authorization. Keep the new verifier under this spike. Reuse compatible
descriptor and file-span helpers only where their existing contracts match and
keep #142's parser entry point and acceptance rules intact. Replacing the
source path after capture must never change the bytes passed to a future
image builder. No subprocess, native launch, mount or guest operation is
part of verification.

Acceptance should use independently rebuilt exact artifacts and a synthetic
test-only copy of each relevant field or path for rejection. Compare the
static field measurements with trusted `readelf -Wlh -d` output. Exercise the
exact pinned inventory and all roles. Reject a changed byte, loader or
library swap, wrong file or directory mode, UID or GID, extra file or nested
tree, alias and visible source replacement. Exercise parser-only failures for
truncated tables, wrong program/range/dynamic records, duplicate records, a
nonzero first `DT_NULL` value, nonzero padding,
mismatched interpreter/SONAME, unsupported resolution tags and missing or
additional graph edges without granting a new file digest or executing altered
artifacts. Test bounded cycle handling with a graph-only fixture and refuse
unreached entries. A pinned host without exact candidate bytes cannot claim
the positive test; verify the exact fixture separately. Obtain both reviews
before adding the verifier. Keep final Human review open.
