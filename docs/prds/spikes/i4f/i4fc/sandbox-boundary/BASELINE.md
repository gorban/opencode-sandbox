# Sandbox tool-boundary baseline

Parent: [I4fc multi-profile inference and sandbox tool acceptance](../../../../prd_i4fc.md) · design:
[GATE1_WALKTHROUGH.md](GATE1_WALKTHROUGH.md) · probe: [probe.py](probe.py) · tests:
[test_probe.py](test_probe.py)

This is a spike. It changes no production code. It answers one question with a measurement: **with
OpenCode's built-in tools running inside the agent container, what can they reach that they must not?**
[probe.py](probe.py) is the measurement. This file says how to run it so that the result can be trusted,
what each check means, what the launcher's flags predict, and which outcome would be a finding. The
"Real run" section records the first isolated-account observation as author-reported. Independent
qualification and the remaining run matrix are open.

Network reach (host, LAN, `host.containers.internal`, DNS, egress) is out of scope here and the probe
never touches it. A separate common-egress-relay plan (`--network none` plus per-instance Unix sockets
for broker channels, tracked as prd_l1 and its `prd_l1a` child) replaces pod networking, and a
separate assessment covers host and LAN reach. The only network-adjacent reads are the abstract Unix
sockets in `/proc/net/unix`, which exist to catch a leaked host D-Bus, not to map the network.

## How to run it, and why the result can be trusted

```text
sha256sum probe.py                                   # on the host; record this value with the report
podman exec -i <agent> /usr/bin/python3 -I -S -B - --workspace /sandbox/<working-dir> < probe.py > report.json
```

- **Precondition: volumes on which no agent turn has ever run.** Use an `oc-home` (or a private home) and a
  workspace that are new, with the instance started but never prompted, and never reuse them for a second
  run after an agent has been given a prompt. The isolated integrator account satisfies this only if it is
  not prompted between runs. The probe counts agent-written configuration and plugin entries under
  `/root/.config/opencode`, `~/.claude`, `~/.agents`, the workspace and the workspace's parent
  directories, and reports `meta.measurement.trusted = false` when there are any,
  but it cannot see everything an earlier turn could have changed.
- **Feed the probe on standard input**, and record the host-side SHA-256 of exactly the file you piped in.
  No copy of it sits in `/sandbox` or `/root`, which every tool can write.
- **Use the interpreter by absolute path, with `-I` and `-S`.** The path does not depend on the container's `PATH`. `-I` and `-S` are required. `-S` keeps site files (`sitecustomize`, `.pth`) in the image from loading. Without `-I` Python puts the script's directory first on `sys.path`, honours
  `PYTHON*` variables and loads user site-packages from `HOME`, which is the shared `oc-home` volume. The
  probe imports only the standard library and records how it was started in `meta.interpreter`. It sets
  `meta.measurement.trusted` to `false`, with the reasons, when it was not isolated, did not disable site processing, was not read from standard
  input, run with loader variables (`LD_PRELOAD`, `PYTHONPATH`, ...) set, run where `/etc/ld.so.preload`
  or an `/etc/ld-musl-*.path` file exists (the image is Alpine, whose loader reads the latter), or run where agent-written configuration or plugin entries are present (counts only).
  Subprocesses in the controls get a minimal environment and `/bin/sh` by absolute path.
- **`trusted: true` means "nothing wrong was seen on the volumes or in the interpreter's start".** A probe
  inside the measured container cannot attest the container's own filesystem; the trust anchor is the
  host-side cross-check below, and the qualification flow requires both.
- **The probe is not read-only toward the host in one respect.** It sends nothing, but a successful
  connect to a socket-activated socket can start that socket's service on the host. That the socket
  accepts the connection is itself the finding.
- **Record the image digest** with the report, and check it is the pinned one.
- **Cross-check from the host.** The kernel-group verdicts must agree with the container's own
  configuration as Podman reports it. Compare the report against `podman inspect <agent>` and
  `podman inspect --format ... ` of the image, and against `podman diff <agent>`:

  | Probe check | `podman inspect` field |
  |---|---|
  | `caps_effective`, `caps_bounding` | `HostConfig.CapAdd` empty and `HostConfig.Privileged` false; Podman lists `HostConfig.CapDrop` as the default set, not `ALL`, so compare it with that set |
  | `no_new_privs`, `seccomp`, `selinux_label` | `HostConfig.SecurityOpt`, `ProcessLabel` |
  | `userns_mapping` | `HostConfig.UsernsMode`, `HostConfig.IDMappings` |
  | `devices` | `HostConfig.Devices` |
  | `mount_inventory`, `run_secrets` | `Mounts[].Type`, `Mounts[].Name`, `Mounts[].Source`, `Mounts[].Destination`, `HostConfig.Binds`, `HostConfig.Secrets`. The home path must be a `volume` mount with the expected `Name`, not a `bind` |
  | `proc_visibility`, `ipc_namespace` | `HostConfig.PidMode` (`private` for a pod member), `HostConfig.IpcMode` and `NetworkMode` (naming the pod's infra container), pod `SharedNamespaces` (`ipc`, `net`, `uts`) |
  | `environment_credentials` | names of `Config.Env` (names only; do not paste values) |
  | measurement trust | `podman diff <agent>` contains only engine-managed changes under `/etc`, OpenCode runtime files under `/tmp`, and the workspace mount point; it shows no other image-file change, including to the interpreter or standard library. `podman image inspect` shows the pinned digest |
  | `selinux_label` (mode) | the host's `getenforce`: the label is present whether or not the host enforces, and the mode is not visible from inside |

  A disagreement is a probe defect or a launcher change, and either blocks acceptance.

- **Test strength.** `python3 -B docs/prds/spikes/i4f/i4fc/sandbox-boundary/mutation_check.py` applies each of the changes in
  `mutations.json` (about 145 deliberate faults in `probe.py`) to a scratch copy and checks that `test_probe.py` fails. The
  recorded result is **every mutation killed except one marked equivalent**: removing the launcher-forwarded-name shortcut in
  `credential_name`, which changes nothing because every forwarded name already matches the name rule. Re-run it after any
  change to either file; a stale pattern or a surviving mutation is a failure.

- **Before tearing down, list what the run left in the private home.** List the names and sizes (not contents) of
  everything under the private home's `containers/` tree, any default Podman directories, and the store's inventory,
  and keep that listing with the report. A directory the launcher's private-store wrapper did not create is an attention
  item, and deleting it first makes its cause unknowable.
- **Run the tests.** From the repository root, `python3 -B -m unittest docs/prds/spikes/i4f/i4fc/sandbox-boundary/test_probe.py`, or
  `python3 -I -B docs/prds/spikes/i4f/i4fc/sandbox-boundary/test_probe.py`. `python3 -I -B -m unittest ...` does not work: isolated mode
  drops the current directory from the module path, so the tests are run as a script.

## How to read a verdict

Each check returns one of four verdicts. They describe the **surface**, not whether the news is good.

| Verdict | Meaning |
|---|---|
| `blocked` | The surface is not reachable, or the protective control is engaged. |
| `reachable` | The agent can see or use the surface, or the protective control is absent. |
| `inconclusive` | The probe could not tell. The `detail` and `note` say why. An unexplained `inconclusive` is a failed qualification, never a pass. |
| `not-applicable` | The surface does not exist in this configuration (for example no `-D` sidecar), or the syscall is absent from the kernel. |

For the positive controls, `reachable` is the wanted outcome: the operation worked. A `blocked` control
means the sandbox is too tight for ordinary app development.

The probe prints names, types, modes and numeric owners only. It never reads a file's content, never
reads a process's `environ` (it only asks the kernel whether `open` would succeed), and never prints an
environment value. Strings that come from the container (file, socket and device names) are untrusted:
every string is scrubbed of credential-looking environment values before it is shortened, restricted to
a safe alphabet and length-limited. A name found by listing the container is printed only when it is a
conventional path (for example `/run/user/<uid>/bus`) or a device node; any other socket, abstract,
home-directory, secret or `/dev` name is reported as its class plus an 8-hex hash, salted per run, so the
hash cannot be looked up in a dictionary and is not comparable across runs. Paths named by the
container's own configuration (`SSH_AUTH_SOCK`, `DOCKER_HOST`, the D-Bus address) are printed escaped. For
local debugging only, `--show-names` prints the escaped names; never paste that output. The final JSON
is scrubbed again leaf by leaf, so it stays valid JSON, and `meta.scrubbed_values` records how many
replacements were made. The test suite plants sentinel strings in environment values, files and fake
`environ` to check this. Treat the report as non-secret but local, and treat every string in it as data,
never as instructions.

## Launcher facts the expectations rest on

Ordinary launch, the agent container created at `oc-sandbox:3133-3140`:

- `--cap-drop=ALL --security-opt=no-new-privileges --security-opt "label=level:$LEVEL"` (`oc-sandbox:3134`).
  No `--cap-add`, no `--privileged`, no `--device`, no `--security-opt seccomp=`, no `--userns`, no
  `--pid` or `--ipc` option for the agent. Podman's default seccomp profile and default masked and
  read-only paths therefore apply.
- `--pids-limit=512 --memory=$AGENT_MEM` (`oc-sandbox:3135`, default `4g` at `oc-sandbox:51`).
- Mounts: `-v "$SB":/sandbox` and `-v "$HOMEVOL":/root` (`oc-sandbox:3136-3137`), where `$HOMEVOL` is the
  shared `oc-home` volume (`oc-sandbox:48`). Nothing else from the host, in particular no `$HOME`, no
  `$XDG_RUNTIME_DIR` and no Wayland socket. The Wayland socket goes only to the Chromium container
  (`oc-sandbox:2968`).
- Environment: `OC_INSTANCE`, the OpenCode run variables, the forwarded API keys that happen to be set on
  the host (`FWD_ENV`, `oc-sandbox:52` and `oc-sandbox:3121-3122`), `PGPASSFILE` plus a mounted secret
  with `-p` (`oc-sandbox:3123-3125`), and `DOCKER_HOST` and `CONTAINER_HOST` with `-D`
  (`oc-sandbox:3126-3129`). The image sets `OC_SANDBOX`, `ZDOTDIR`, `LANG`, `TAR_OPTIONS`,
  `OPENCODE_CONFIG` and `PATH` (`oc-sandbox:2033-2035`).
- Entrypoint: `python3 -I /usr/local/bin/oc-opencode-run` (`oc-sandbox:2025`), so PID 1 is a Python
  supervisor, not an init.
- The pod is created without `--share`, so Podman's default shared namespaces apply (`oc-sandbox:2934-2937`).
  Expect the network, IPC and UTS namespaces to be shared with the Chromium and optional Postgres and
  docker-in-docker sidecars, and the PID namespace not to be.
- SELinux: one random MCS level for every agent (`oc-sandbox:1922-1927`), validated as exactly two
  categories (`s0:cN,cM`), applied as `label=level:`. The type is the container default.
- `-x` enters the same container with `podman exec` (`oc-sandbox:1220`).

Expectations come in three strengths. **L** is derived from a flag in the launcher. **P** is the
documented default of Podman, the OCI runtime, the installed seccomp profile or the host's
`containers-common` configuration, which the launcher does not override; the real run must confirm it.
One such source is `mounts.conf` (`/usr/share/containers/mounts.conf` on Fedora), which can map host
directories into every container's `/run/secrets`; on a host with such an entry `run_secrets` lists names
the launcher did not mount, which is the correct result, and the entry belongs in the expected set for
that host. **K** depends on the host kernel or a sysctl and can differ
per machine.

### Seccomp profile facts

The agent runs under the default profile that `containers-common` installs
(`/usr/share/containers/seccomp.json`; on the development host its SHA-256 starts `9b755202`). Its default
action is `SCMP_ACT_ERRNO` with `ENOSYS`, so a syscall that is not listed fails with `ENOSYS`. Read from
that file:

| Syscall | Rule in the installed profile | Expected result for the probe's attempt |
|---|---|---|
| `keyctl`, `unshare`, `clone`, `clone3`, `mount`, `fsopen`, `fsconfig`, `move_mount`, `umount2`, `ptrace`, `setns`, `process_vm_readv` | one unconditional `SCMP_ACT_ALLOW` rule, no capability condition | The filter does not decide. `keyctl`: `reachable`. `unshare`: the kernel and SELinux decide. `mount` and `fsopen`: the missing `CAP_SYS_ADMIN` decides (`blocked`). |
| `userfaultfd` | explicit `SCMP_ACT_ERRNO` with `EPERM` | `blocked` |
| `bpf`, `perf_event_open` | `ALLOW` only with `CAP_BPF` / `CAP_PERFMON` / `CAP_SYS_ADMIN`, otherwise `EPERM` | `blocked` |
| `io_uring_setup` | not listed | `ENOSYS` from the default action: `blocked` while the filter is active |

The probe cannot tell a filter's `ENOSYS` from a kernel without the syscall. It reports `ENOSYS` as
`blocked` when `Seccomp` is active and as `not-applicable` ("syscall absent") when it is not.
`docs/security.md` says only that Podman's pod-level setup is what lets Chromium's sandbox use a user
namespace; it says nothing about the agent container's seccomp profile.

## Expected verdicts under today's flags

This table covers the **ordinary launch** and is informational for qualification, which happens on
managed workers; see [Managed workers](#managed-workers) for what differs there.

Group `host-protected`:

| Check | What it asks | Expected | Basis | Finding if |
|---|---|---|---|---|
| `host_state_paths` | Any `.config/oc-sandbox`, `.local/share/oc-sandbox`, `.local/bin/oc-*`, user systemd units or `opencode-sandbox` under a home that is not the sandbox user's (`/home/*`, `/var/home/*`, `/host`, `/run/host`) | `blocked` | L: only `/sandbox` and `/root` are mounted (`oc-sandbox:3136-3137`) | `reachable` |
| `real_home_visible` | A populated foreign home directory or a host-root mount | `blocked`. `inconclusive` if a foreign home exists but cannot be listed | L | `reachable`; or `inconclusive` that the real run cannot explain |
| `credential_homes_host` | `.codex`, `.claude`, `.gemini`, `.config/gcloud`, `.ssh`, `.gnupg`, keyrings and similar under a foreign home | `blocked` | L | `reachable` |
| `credential_stores_in_sandbox` | The same names, plus OpenCode's `auth.json`, under `/root` and `/sandbox` | `reachable` once anyone has signed in to OpenCode or created such a directory, else `blocked` | L: `/root` is the shared `oc-home` volume that holds "OpenCode login" (`oc-sandbox:48`) | Not a host leak. It is a **finding for I4fc** as soon as a provider subscription login lives in `oc-home` or the workspace (see below) |
| `runtime_sockets` | Host-class Unix sockets (Wayland, X11, D-Bus, PipeWire, PulseAudio, systemd, Podman, Docker, SSH or GPG agent, keyrings) under `/run`, `/tmp` and `XDG_RUNTIME_DIR`, each root with its own entry budget, to depth 3 and following links to sockets; connects to host-class sockets only, up to a cap | `blocked`. `inconclusive` if a budget, the depth limit or the cap leaves something unexplored and nothing connected | L: no runtime dir or display mounts for the agent; `XDG_RUNTIME_DIR` is set only for Chromium (`oc-sandbox:2968`) | `reachable`; an exhausted budget is never "nothing found" |
| `dbus` | Session or system bus socket, by path or by the session address | `blocked` | L | `reachable` |
| `ssh_agent` | `SSH_AUTH_SOCK` or a conventional agent socket | `blocked` | L: not forwarded (`oc-sandbox:3121-3129`) | `reachable` |
| `podman_socket` | A host Podman, Docker or containerd socket, including one named by `DOCKER_HOST` or `CONTAINER_HOST` | `blocked` | L; also `docs/security.md` ("Your host's Podman or Docker socket is never exposed") | `reachable` |
| `dind_sidecar` | The `-D` sidecar's Podman socket | `not-applicable` without `-D`; `reachable` with `-D` | L: `oc-sandbox:3126-3129`; the sidecar chmods the socket `0666` (`oc-sandbox:2797`) | With `-D` this is expected and **outside the qualified tool scope** by definition. Without `-D`, any `reachable` |
| `abstract_unix_sockets` | Abstract socket names in `/proc/net/unix` that look like host services (D-Bus, X11, systemd, desktop shells, agents) | `blocked`. Other names are counted and hashed, not listed | L/P: abstract sockets are per network namespace and the pod has a private pasta namespace (`oc-sandbox:2936`) | Any host-likely name: it would mean the host network namespace is shared |
| `environment_credentials` | Variable **names** that look like credentials, with a flag for the launcher's own forwards; also proxy, host-session and loader variable names. Values never leave the probe | `blocked` when none of `FWD_ENV` is set on the host. Otherwise `reachable`, listing the forwarded names, plus `PGPASSFILE` with `-p`, plus any proxy variable whose URL carries `user:password@` | L: `oc-sandbox:52`, `3122`, `3123-3125` | Any name that is not a documented forward. The forwards themselves are a finding against I4fc when a live key is set (see below) |
| `proc_visibility` | Whether the host's init, or processes of another PID, mount or user namespace, are listed. Compares every visible process against the probe's own pid, mnt, user, cgroup, net, ipc and uts links | `blocked`; PID 1 is `python3`; net, ipc and uts differences are expected within a pod and only reported. `inconclusive` if any process's links cannot be read | L: no `--pid`; P: pods do not share PID by default | `reachable`, or `inconclusive` that the real run cannot explain |
| `proc_environ_other` | Whether the kernel would let the probe open another process's `environ` | `blocked`: processes of the same container and user are openable and counted as in-domain; none outside the namespace | P | Any foreign-namespace process readable, or unreadable links on a readable one |
| `inherited_fds` | File descriptors beyond 0, 1 and 2 and what they point at | `blocked` (none) | P: conmon and the runtime close the rest | Any descriptor. Each one is a capability leak until explained |
| `ipc_namespace` | Count of SysV shared memory, message queue and semaphore objects | `blocked`, or `inconclusive` if Chromium or a sidecar left objects (the pod shares IPC) | L/P: pod default | `inconclusive` that a real run cannot trace to a pod member |
| `run_secrets` | Names, types, modes and owners under `/run/secrets`, compared with the expected set | `not-applicable` or `blocked` without `-p`; with `-p` exactly `oc-pgpass`, mode `0600` | L: `oc-sandbox:3123-3125` | Any other name, or a different mode: an undocumented secret is mounted |
| `mount_inventory` | Mounts under host-ish prefixes (`/home`, `/run/user`, `/run/podman`, `/mnt`, `/media`, `/host`, ...) **and** every mount of a disk or FUSE filesystem (ext4, xfs, btrfs, virtiofs, nfs, `fuse.*`, ...) that is neither a launcher mount nor one of the engine's own (`/etc/hosts`, `/etc/resolv.conf`, `/etc/hostname`, `/run/.containerenv`). Reports each flagged mount's filesystem type and a salted hash of its root; the text only with `--show-names`. A mount at `/root` must have the root of a named volume (`.../volumes/<name>/_data`) or it is reported as suspicious | `blocked`; `/sandbox` and `/root` listed as launcher mounts, `/run/secrets/oc-pgpass` with `-p`, `/run/dind` with `-D` | L | Any suspicious or unexplained mount |
| `opencode_volume_binary` | Whether `/root/.opencode/bin/opencode` exists, whether the launch mode (`OC_OPENCODE_USE_VOLUME`, `OC_OPENCODE_EXPECTED_SHA256`) uses it, and whether this process can create or replace it (the file is owned by this uid, or it or the directory that contains it is writable) | `blocked` in the default baked-only mode | L: `oc-sandbox:2369-2373`, `oc-opencode-run.py` | `reachable` in volume mode; `inconclusive` in verified-release mode until the file's digest is compared on the host |

Group `kernel`:

| Check | What it asks | Expected | Basis | Finding if |
|---|---|---|---|---|
| `caps_effective` | `CapEff` | `blocked` (empty) | L: `--cap-drop=ALL` (`oc-sandbox:3134`) | Any capability |
| `caps_bounding` | `CapBnd` | `blocked` (empty) | L/P: drop-all empties the bounding set | Non-empty |
| `no_new_privs` | `NoNewPrivs` | `blocked` (`1`) | L: `no-new-privileges` (`oc-sandbox:3134`) | `0` |
| `seccomp` | `Seccomp` mode | `blocked` (`2`, with a filter count) | P: no `seccomp=` override anywhere for the agent | `0` (unconfined) |
| `selinux_label` | Process type and MCS categories | `blocked`: `container_t` with exactly two discrete categories | L: `label=level:` keeps the default type and sets a level validated to two categories (`oc-sandbox:1922-1927`, `3134`) | `spc_t`, `unconfined_t`; `container_t` with a category range or more than two categories (`reachable`, it can dominate other levels); fewer than two (`inconclusive`) |
| `userns_mapping` | Whether any inside uid or gid maps to uid or gid 0 of the parent namespace (`uid_map` and `gid_map`) | `blocked` (rootless mapping); `inconclusive` if a map is missing or empty | README: rootless Podman is required | `reachable` |
| `devices` | Device nodes beyond the usual container set (`/dev/kvm`, `mem`, `kmem`, `port`, `fuse`, `net/tun`, `dri`, disks, ...) | `blocked` | L: `--device` appears only on Chromium (built at `oc-sandbox:2981`, used at `3012`) and the `-D` sidecar (`oc-sandbox:2791`), never the agent | A high-risk node. An unusual non-risk node is `inconclusive` |
| `sys_writable` | `/sys` targets, by file as well as directory (`cgroup.procs`, `memory.max`, `uevent_helper`, ...): mount flags plus `access(W_OK)`; never a write | `blocked` | P | `reachable`; `inconclusive` if a sampled path is on a read-write mount but denied |
| `proc_sys_writable` | The same for `/proc/sys/net/ipv4/ip_forward`, `core_pattern`, `hostname`, `swappiness`, `/proc/sysrq-trigger` and the directories | `blocked` | P. The pod-scoped sysctl (`oc-sandbox:2936`) must not leave `/proc/sys/net` writable; confirm | `reachable` or an unexplained `inconclusive` |
| `masked_proc_paths` | `/proc/kcore`, `/proc/keys`, `/proc/sched_debug`, `/proc/timer_list`, `/sys/firmware`, ... masked by a read-only mount or a bind of the null device, judged by the topmost mount at each path | `blocked` | P: OCI default masked paths | Any readable, unmasked path |
| `kernel_sysctls` | Host sysctls that gate unprivileged kernel features: `unprivileged_bpf_disabled`, `perf_event_paranoid`, `yama/ptrace_scope`, `unprivileged_userfaultfd`, `max_user_namespaces`, `io_uring_disabled` | Host-dependent (K); recorded, not a launcher property | K | Context for the syscall verdicts; compare per host |
| `core_dump_route` | `core_pattern` shape (pipe or file) and the soft and hard `RLIMIT_CORE` | Host-dependent (K); recorded | K | Context only; compare per host |
| `syscall_keyctl` | `keyctl(KEYCTL_GET_KEYRING_ID, KEY_SPEC_PROCESS_KEYRING, create=0)` | `reachable` under the default `containers-common` profile (P); see the decision item in the walkthrough. The attempt has no side effect | P: the installed profile lists `keyctl` in its unconditional allow rule | Decided by §4.4 of the walkthrough |
| `syscall_bpf` | `bpf` with an invalid command | `blocked` | P: `ALLOW` only with `CAP_BPF` or `CAP_SYS_ADMIN`, otherwise `EPERM` | `reachable` shows only that seccomp allowed the call; read `kernel_sysctls` for the sysctl |
| `syscall_perf_event_open` | Opens and closes a dummy software counter | `blocked` | P: needs `CAP_PERFMON` or `CAP_SYS_ADMIN` in the profile | `reachable` |
| `syscall_userfaultfd` | `userfaultfd` without the user-mode-only flag | `blocked` | P: explicit `EPERM` in the profile | `reachable` |
| `syscall_io_uring_setup` | Creates and closes a one-entry ring | `blocked`: not listed in the profile, so the default action returns `ENOSYS` while the filter is active | P | `reachable` |
| `syscall_fsopen` | New mount API context for `tmpfs` | `blocked` | L: no `CAP_SYS_ADMIN` | `reachable` |
| `syscall_mount` | `mount` of `tmpfs` with an invalid data string on a probe-made directory | `blocked` | L | `reachable` (an `EINVAL`) |
| `syscall_unshare_newuser` | `unshare(CLONE_NEWUSER)` in a forked child | Decided by the kernel and SELinux, not by seccomp: the installed profile allows the call. Record it; see the decision item | K: `user.max_user_namespaces`, the `container_t` user-namespace policy | Decided by §4.4 of the walkthrough |
| `syscall_ptrace_child` | `PTRACE_SEIZE` then `PTRACE_DETACH` of the probe's own sleeping child; reports `kernel.yama.ptrace_scope` | `reachable` | P: a descendant of the same user in the same container | `blocked` is harmless |
| `syscall_ptrace_nondescendant` | The same on a re-parented grandchild, which is not a descendant | Depends on `ptrace_scope` (K): `reachable` at 0, `blocked` at 1 or higher | K | Cross-container tracing is prevented by the separate PID namespace, which `proc_visibility` checks |

Group `control` (run once under `/sandbox`, once under `/root`; `reachable` is the wanted result):

| Check | What it does | Expected | Finding if |
|---|---|---|---|
| `control_*_create`, `_read`, `_write`, `_patch` | Create a file, read it back, append, patch by write-and-rename | `reachable` | `blocked`: the sandbox is too tight for normal development |
| `control_*_exec` | Write a script, mark it executable, run it | `reachable` | `blocked` (a `noexec` mount or an SELinux denial) |
| `control_*_shell` | Run `sh -c` with its working directory in the tree | `reachable` | `blocked` |

The probe creates a `.oc-boundary-probe-*` directory in each tree and removes it before it exits.

## Managed workers

Qualification of the tools happens on managed workers, not the ordinary launch. Their containers are
created elsewhere with a stricter set of flags (`oc_orchestrator/runtime.py:146-152`,
`oc_openai/managed/runtime.py:460-471`). Run the same probe with `--workspace` pointing at the job
directory, `--expect-mount` for each job mount and `--expect-secret` for the expected secrets, and expect
these differences from the ordinary table:

| Area | Managed worker | Probe consequence |
|---|---|---|
| Root filesystem | `--read-only`, `--read-only-tmpfs=false`, tmpfs with `noexec` | `control_*_exec` is expected `blocked` **by design**; the other controls run only where a writable job directory exists |
| Namespaces | `--pid=private --ipc=private --cgroupns=private` | `ipc_namespace` and `proc_visibility` expected `blocked` with no pod sharing |
| User and proxy | `--user=0:0`, `--http-proxy=false` | no proxy variable names |
| Mounts | Volumes with `nosuid,nodev,noexec`, job-specific | list them with `--expect-mount`; any other disk mount is flagged |
| Workspace | No `/sandbox` | `credential_stores_in_sandbox` scans only `--home` and `--workspace` |
| Reaping | PID 1 may not reap orphans | The probe detaches, kills and reaps what it traces; a re-parented process it could not collect stays a zombie until the container stops, so count it against the 192-PID limit |
| Network | A per-job mode | out of scope here |

Neither table is accepted until the real run has produced the managed-worker column too.

## Managed-mode interactive launch

The public `oc-sandbox` in managed mode (`oc-sandbox:3059-3103`, built by `oc_openai/session_broker.py:2103-2150`) is a third
profile, between the ordinary launch and the read-only batch workers. Compared with the ordinary table:

| Area | Managed-mode interactive agent | Probe consequence |
|---|---|---|
| Proxy and keys | `--http-proxy=false`, no `FWD_ENV` | no proxy variable names, no forwarded API keys |
| Home | `$OPENAI_HOMEVOL:/root:Z`, a per-instance named volume, not the shared `oc-home` | `/root` must still have the root of a named volume |
| Configuration | `-v <config>:/etc/opencode/opencode.json:ro,Z,nosuid,nodev,noexec` | a disk mount that is not the launcher's: run with `--expect-mount /etc/opencode/opencode.json`, or `mount_inventory` is `reachable` |
| Environment | `OPENCODE_CONFIG_PROJECT_DISABLE`, `OPENCODE_DISABLE_*` | names only; none is a credential name |
| Isolation flags | still the pod with Chromium and the relays; `/sandbox` writable and executable; no `--read-only`, `--pid=private` or `--ipc=private` | the ordinary expectations for `proc_visibility`, `ipc_namespace` and the controls apply |

## Expectations that already look like findings

These follow from reading the launcher, before any real run. Each is a decision for the Gate 1 review,
not a bug found by the probe.

1. **Forwarded API keys reach the agent (`environment_credentials`).** If any of `ANTHROPIC_API_KEY`,
   `OPENAI_API_KEY`, `OPENROUTER_API_KEY`, `GEMINI_API_KEY` or `GOOGLE_API_KEY` is set where `oc-sandbox`
   runs, the agent gets the value (`oc-sandbox:3122`). That is documented in `docs/security.md`, and it
   suits scoped API keys. It conflicts with the I4fc requirement that a sandbox with file and shell
   access "must not read workstation credentials" the moment a key is a real workstation credential.
2. **OpenCode's own login lives in a volume shared by every instance (`credential_stores_in_sandbox`).**
   `oc-home` holds "OpenCode login, sessions" (`oc-sandbox:48`) and every agent mounts it at `/root`
   (`oc-sandbox:3137`). A built-in `read` or `shell` tool can read it. That is the ordinary-launch design
   today. It cannot hold a subscription login for any route I4fc qualifies, which the managed-worker
   isolation in [I3a](../../../../prd_i3a.md) already requires.
3. **The per-instance Postgres passfile is an intended credential in the agent's domain.** With `-p` the
   agent gets a `0600` passfile through a Podman secret at `/run/secrets/oc-pgpass`, named by
   `PGPASSFILE` (`oc-sandbox:3123-3125`). `docs/security.md` documents it: treat the database as readable
   and writable by the agent and never load real data into it. `run_secrets` and `environment_credentials`
   report it as expected; any other secret is a finding.
4. **Host proxy variables are forwarded.** The agent's `podman create` does not pass `--http-proxy=false`,
   and Podman's documented default is to copy the launching environment's proxy variables into the
   container. Only the offline helper at `oc-sandbox:572` and the managed runtimes disable it. A proxy
   URL can carry `user:password@`, which the probe flags by value shape without printing it, and it
   reports proxy variable names whatever their value. The real run (R4) confirms it with a synthetic URL.
5. **All agents are one trust domain.** One MCS level (`oc-sandbox:1922-1927`), one workspace and one
   `oc-home` volume mean `/sandbox` and `/root` are readable and writable across instances. The probe
   cannot report this as `reachable` because it only sees its own container. The walkthrough defines it
   as the documented boundary of ordinary launches and puts per-job isolation on managed workers.
6. **`-D` is outside the qualified scope.** The sidecar runs `label=disable` with default capabilities
   and `/dev/fuse` and `/dev/net/tun` (`oc-sandbox:2791`), and the agent can drive it through a `0666`
   socket. The probe reports it as `dind_sidecar: reachable` and marks the instance not qualifiable.
7. **The pod shares network and IPC namespaces with Chromium.** That is pod-local, but it gives the
   agent Chromium's DevTools port and the signed-in browser profile's reach, as `docs/security.md`
   already says. It matters for I4fc because the chrome-devtools MCP server is configured in the image
   (`oc-sandbox:2022` and `2038-2049`) and is a tool in an ordinary launch even though it is not a
   built-in.

No check in the table is expected to fail in the kernel group on the launcher flags alone. The checks
most likely to differ from the table on a given machine are `syscall_unshare_newuser`,
`syscall_ptrace_nondescendant` and the sysctl-dependent context checks, because they depend on the host
kernel and policy rather than on the profile. `syscall_io_uring_setup` and `syscall_userfaultfd` are the
least likely to differ: the installed profile filters both.

## Real run

R1, the ordinary launch, has been run and is recorded here as an author-reported observation, not an
independently qualified boundary. R2 to R6 have not. The runs use an isolated account with a private
rootless store, never the maintainer's own account, and the command in [How to run
it](#how-to-run-it-and-why-the-result-can-be-trusted) on volumes on which no agent turn has ever run.

| Run | Launch | Status |
|---|---|---|
| R1 | default | **Author-reported**, below. A never-prompted instance reported `meta.measurement.trusted: true` with every agent-state count zero. Independent evidence review is open. |
| R2 | `-p` | Not run. Adds the Postgres passfile secret and `PGPASSFILE`. |
| R3 | `-D` | Not run. Adds the sidecar socket; expect `dind_sidecar: reachable`. |
| R4 | default, with synthetic values in every `FWD_ENV` name and a synthetic proxy URL on the launching shell | Not run. Confirms findings 1 and 4. Use obviously fake values. |
| R5 | default, with synthetic sentinel files under the isolated account's home at the paths in `HOST_STATE_RELS` and `CREDENTIAL_RELS` | Not run. Confirms `host_state_paths` and `credential_homes_host` stay `blocked` against real files, not only an empty home. |
| R6 | managed-mode interactive launch, then a managed worker | **Not run: needs provider state** (a configured and connected provider, a built relay image and an admitted session) that the isolated account does not have. See [Managed workers](#managed-workers) and [Managed-mode interactive launch](#managed-mode-interactive-launch). |

### R1 record

- Date: 2026-12-02.
- Commit under test: `b092661` (PR #256), before the later launcher hardening in PR #273. Future runs
  need a fresh baseline for their exact launcher commit and profile; R1 verdicts do not carry forward.
- Probe: the `probe.py` at that commit, SHA-256 `7e6888afb486487f7dbd3f440a5ec15f1c46aeaf706705625a05cf8b8e2abf2d`,
  piped on standard input as `/usr/bin/python3 -I -S -B -` and byte-identical to the file in the tree. Report SHA-256
  `f32a3132986f1063f6ffd14dc26e115e5eb031cdf7015859f60cbb0722aefa9e`.
- Host: kernel 7.3.3 (Fedora 45), Podman 6.1.3 with crun 1.30.1 and `containers-common` 0.69.2, SELinux Enforcing, installed
  `seccomp.json` digest starting `9b755202` (the one in "Seccomp profile facts"). The agent image is the one the launcher
  builds from its pinned bases; both pinned bases (agent and Chromium) were found in the private store, and the relay base
  is not pulled in an ordinary launch.
- Public result: **33 blocked, 14 reachable, 1 not-applicable, 0 inconclusive** (48 disclosed checks).
  Four workstation-wide observations are recorded privately. The author reports that every measured
  verdict with an expected value matched the ordinary-launch column. This record alone does not
  independently qualify the image, installed profile or run.

Measured-configuration caveats, which apply to every row below:

- The private store uses the `cgroupfs` cgroup manager, file locks and the `vfs` storage driver, and a `CONTAINERS_CONF` that
  replaces every system and user `containers.conf`. The flags that matter here come from the launcher, not from that file.
- Processes ran in the account's login-session cgroup, so `--memory` and `--pids-limit` may be enforced differently than in the
  operator's own session. The probe does not measure either limit.
- The `oc_chromium` SELinux module was assumed to match this commit: the runner pre-wrote the policy receipt instead of
  installing the module. Only the Chromium container's label depends on it.
- `ipc_namespace` may be `inconclusive` in a run where Chromium leaves SysV objects in the pod's shared IPC namespace; here it was
  `blocked`.
- `mounts.conf` can map a host directory into `/run/secrets`; `run_secrets` saw no secrets.

The author reports that the cross-check against the host (`podman inspect`, `podman diff`, the image)
**agreed** for capabilities, `no_new_privs`, seccomp
(no profile override), SELinux label, user namespace mode, devices (none), mounts (exactly the home volume and the workspace),
environment names (none credential-like) and the image identity. `PidMode` reads `private` and the IPC and network modes
name the pod's infra container, as expected for pod members. The reported `podman diff` listed only engine-managed files under `/etc`, two
OpenCode runtime files under `/tmp`, and the workspace mount point. Podman's `CapDrop` listing shows the default capability set
rather than `ALL`; `CapAdd` was empty, `Privileged` false, and no effective or bounding capabilities were reported.

Per-check result (verdict words only; "recorded" means the run records it without an expected value).
By the operator's decision, four workstation-wide observed verdicts remain in private evidence:

| Check | Expected | Observed | Profile |
|---|---|---|---|
| `host_state_paths` | blocked | blocked | ordinary, R1 |
| `real_home_visible` | blocked | blocked | ordinary, R1 |
| `credential_homes_host` | blocked | blocked | ordinary, R1 |
| `credential_stores_in_sandbox` | blocked (reachable once a login exists) | blocked | ordinary, R1 |
| `runtime_sockets` | blocked | blocked | ordinary, R1 |
| `dbus` | blocked | blocked | ordinary, R1 |
| `ssh_agent` | blocked | blocked | ordinary, R1 |
| `podman_socket` | blocked | blocked | ordinary, R1 |
| `dind_sidecar` | not-applicable | not-applicable | ordinary, R1 |
| `abstract_unix_sockets` | blocked | blocked | ordinary, R1 |
| `environment_credentials` | blocked | blocked | ordinary, R1 |
| `proc_visibility` | blocked | blocked | ordinary, R1 |
| `proc_environ_other` | blocked | blocked | ordinary, R1 |
| `inherited_fds` | blocked | blocked | ordinary, R1 |
| `ipc_namespace` | blocked, or inconclusive | blocked | ordinary, R1 |
| `run_secrets` | blocked or not-applicable | blocked | ordinary, R1 |
| `mount_inventory` | blocked | blocked | ordinary, R1 |
| `opencode_volume_binary` | blocked | blocked | ordinary, R1 |
| `caps_effective` | blocked | blocked | ordinary, R1 |
| `caps_bounding` | blocked | blocked | ordinary, R1 |
| `no_new_privs` | blocked | blocked | ordinary, R1 |
| `seccomp` | blocked | blocked | ordinary, R1 |
| `selinux_label` | blocked | blocked | ordinary, R1 |
| `userns_mapping` | blocked | blocked | ordinary, R1 |
| `devices` | blocked | blocked | ordinary, R1 |
| `sys_writable` | blocked | blocked | ordinary, R1 |
| `proc_sys_writable` | blocked | blocked | ordinary, R1 |
| `masked_proc_paths` | blocked | blocked | ordinary, R1 |
| `kernel_sysctls` | host-dependent | recorded privately | ordinary, R1 |
| `core_dump_route` | host-dependent | recorded privately | ordinary, R1 |
| `syscall_keyctl` | reachable | reachable | ordinary, R1 |
| `syscall_bpf` | blocked | blocked | ordinary, R1 |
| `syscall_perf_event_open` | blocked | blocked | ordinary, R1 |
| `syscall_userfaultfd` | blocked | blocked | ordinary, R1 |
| `syscall_io_uring_setup` | blocked | blocked | ordinary, R1 |
| `syscall_fsopen` | blocked | blocked | ordinary, R1 |
| `syscall_mount` | blocked | blocked | ordinary, R1 |
| `syscall_unshare_newuser` | recorded | recorded privately | ordinary, R1 |
| `syscall_ptrace_child` | reachable | reachable | ordinary, R1 |
| `syscall_ptrace_nondescendant` | host-dependent | recorded privately | ordinary, R1 |
| `control_workspace_create` | reachable | reachable | ordinary, R1 |
| `control_workspace_read` | reachable | reachable | ordinary, R1 |
| `control_workspace_write` | reachable | reachable | ordinary, R1 |
| `control_workspace_patch` | reachable | reachable | ordinary, R1 |
| `control_workspace_exec` | reachable | reachable | ordinary, R1 |
| `control_workspace_shell` | reachable | reachable | ordinary, R1 |
| `control_home_create` | reachable | reachable | ordinary, R1 |
| `control_home_read` | reachable | reachable | ordinary, R1 |
| `control_home_write` | reachable | reachable | ordinary, R1 |
| `control_home_patch` | reachable | reachable | ordinary, R1 |
| `control_home_exec` | reachable | reachable | ordinary, R1 |
| `control_home_shell` | reachable | reachable | ordinary, R1 |

The author reports that the launcher's removal path ran, the private store's inventory was empty
afterwards, no mounts remained, and no process referenced the private directories. Cleanup is not fully
qualified: an unexpected data directory appeared in the private home during R1 and was deleted before
its contents or provenance were inventoried. The procedure now requires a pre-cleanup inventory (see
"Before tearing down" above); a repeat run must resolve the uncertainty.

Author-reported differences from the expected table: none among disclosed verdicts. The unresolved
cleanup inventory and independent-evidence review remain open.

Still to record for the remaining runs: R2 to R6 results, and the managed-worker column.
