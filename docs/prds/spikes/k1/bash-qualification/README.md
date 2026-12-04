# Standalone Bash qualification

This local spike tests a narrow parse observer and verifies stock behavior for one synthetic privileged Bash script. Run it with Python 3 on the pinned x86-64 toolchain and a host that allows unprivileged Bubblewrap namespaces. Use local copies of GNU `bash-5.3.tar.gz`, its detached signature and the GNU keyring. [pins.json](pins.json) records their SHA-256 digests, the signing fingerprint, the build-tool pins and both expected executable digests.

Place the three files in a directory you own with mode `0700`, using the exact names
`bash-5.3.tar.gz`, `bash-5.3.tar.gz.sig`, and `gnu-keyring.gpg`. Change into that directory and call
the replay by its absolute path, without input path arguments.

```bash
cd /path/to/private-archive-stage
python3 -B /absolute/path/to/oc-sandbox/docs/prds/spikes/k1/bash-qualification/replay.py
```

The replay works offline with a fresh temporary directory and a cleared child environment. It copies only verified inputs, builds stock and instrumented Bash twice each at the same internal path, and checks generated configurations, version counters and executable digests. Stock comes from the signed archive. The instrumented variant adds only [the no-exec parse patch](parse-probe.patch). The same configure flags, tool binaries and environment apply to both. The host-tool pins specify the local replay environment. A hosted build needs its own reviewed, immutable image and provenance receipt.

The runtime namespace mounts only the fixed, digest-checked synthetic script and one verified interpreter at the absolute `/usr/bin/bash` path, in addition to system files and the private scratch home. The caller supplies archive material only. Each interpreter runs the same unchanged `#!/usr/bin/bash -p` fixture. The probe's parse observer runs only under `-n` for the fixed fixture path. It emits no runtime hit events.

The expected inventory in [pins.json](pins.json) was enumerated from [the fixture](fixture.bash) before observing native output. A separate shfmt 3.15.0 parse agreed with all seven records. Lines 2 through 4 each have one top-level simple command. Line 5 has the conditional, an extended test and distinct then and else commands at the same physical line. The replay first requires the stock no-exec run to be silent, then checks the instrumented no-exec inventory. Direct execution for both branch inputs must match the independent expected stdout, empty stderr and status 0 for both builds. The fixture proves privileged mode was enabled and its EXIT trap ran. A wrong pinned interpreter digest and a receipt missing the else command each fail the check.

## Evidence and remaining qualification

The design basis is standalone R4 with SHA-256 `2ea75cbb8fd09740c40e77fa4b17f4edefebdabe881e2dd3c2a25c963349e638` and the paired-build R5 addendum with SHA-256 `29a85d6bbc1b583c79ffd87b2110d5a1487ff4057fe85a8f1211dd6fe8da6c31`. Both design reviews cleared the local qualification scope. This replay checks a small synthetic shape and its matched build pair. It invokes neither shipped Bash entry, and it produces no coverage percentage or Sonar report.

The materially separate next qualification is an owned-child collector in the disposable namespace. It needs an exact executable and source attachment receipt, numeric-only authenticated events, and successful fixture controls across fork, exec, and same-binary `-c` epochs. The hosted permission and build-provenance checks, exact shipped line and branch denominator, and stubbed shipped-runtime witnesses remain open. Any scanner registration requires its own review.
