# Data-only Fedora guest preflight

This first run measures the guest that will later acquire the pinned Google
relay base image. The reviewed Python payload reads bounded kernel evidence and
hashes three local tool files. It makes no subprocess, exec, or network calls.
Use its report as input to a separate review of the exact executable versions,
loaders and configuration, then to the review of image acquisition.

## Host identity and clone

Freeze a private controller manifest with the exact Lima, QEMU and SSH binary
pins, stopped baseline identity, baseline disk size and SHA-256, and the hashes
of the instance configuration, existing CIDATA seed and public SSH host-key
evidence. Record the absence or verified contents of global default, override
and network configuration. Check the pinned inputs before clone and again
after the test clone stops. The retained baseline establishes trust in the
initial guest kernel, Python interpreter and standard library.

Create a fresh, stopped clone with mounts and host proxy propagation disabled.
Require a distinct private disk and no existing clone CIDATA seed before first
boot. Inspect the effective configuration from the pinned Lima binary before
boot. Read the effective records with `limactl --log-level=error list
--all-fields --format=json`. Require exactly the two named instances, both
`Stopped`, and verify the following `.config` fields on the test clone using
exact JSON predicates.

| Field | Required value |
| --- | --- |
| `vmType`, `arch`, `plain` | `qemu`, `x86_64`, `true` |
| `mounts`, `portForwards`, `additionalDisks`, `networks`, `provision`, `probes`, `copyToHost`, `dns` | Absent, `null` or an empty array |
| `env`, `param`, `hostResolver.hosts` | Absent, `null` or an empty object |
| `propagateProxyEnv`, `hostResolver.enabled`, `hostResolver.ipv6`, `upgradePackages` | `false` |
| `ssh.loadDotSSHPubKeys`, `ssh.forwardAgent`, `ssh.forwardX11`, `ssh.forwardX11Trusted`, `ssh.overVsock` | `false` |
| `containerd.user`, `containerd.system` | `false` |

The pinned Lima QEMU configuration retains its built-in loopback SSH forward.
Stock QEMU user-mode networking may permit guest OS outbound traffic on boot.
Disabling the Lima host resolver does not establish a deny-egress policy.
Review this residual effect for the exact clone before boot. The clone has no
workstation mounts, extra provisioning, or provider data.

## Authenticated measurement

Bind each management operation to the exact QEMU process and its start time,
pinned executable, held clone disk and listening loopback socket before and
after use. Require the exact management forward to guest TCP/22. Use strict
SSH host-key checking with a single independently retained ED25519 key, exact
host alias and an owned client identity. A key inherited by multiple clones
supports authentication only in combination with the process and socket
binding. Refuse a regenerated or missing key. Disable SSH multiplexing, proxy
commands, password prompts, local commands, forwarding, TTY allocation and
host-key updates. Use one connection attempt with a three-second connect limit.

Obtain the boot UUID and the nonzero management UID and GID through the
authenticated management channel independently of the payload. Create a fresh
guest scratch directory owned by that account with mode `0700`. Upload only
the exact source file, set mode `0600`, and rehash it before execution. Run the
pinned baseline `/usr/bin/python3 -IB -S` from `/`, under the unprivileged
management identity, using `/usr/bin/env -i LC_ALL=C`. Use the independently
observed UUID, UID and GID as the fixed arguments. The payload reads the
canonical `/usr/bin/nft` only. A missing or inaccessible tool file ends the
attempt.

Apply separate host watchdogs of 120 seconds for boot, 60 seconds for each
measurement operation, 20 seconds for guest scratch cleanup and 60 seconds
for stop. Bound the payload output to 8,192 bytes of stdout and 4,096 bytes of
stderr. Accept only a complete canonical report, zero child status,
empty stderr and a matching boot UUID with intact management identity. The
report covers the kernel, SELinux, mount topology, procfs and cgroup state,
network namespace, disk capacity and local Python, Podman and nft tool file
hashes. It grants no authority to invoke those tool files.

Remove only the owned guest scratch and its verified files. Stop the exact
clone even if guest cleanup fails or times out, then verify QEMU exit, both
instances stopped and the baseline pins. Discard partial output. Withhold
reports from further use if identity, output or cleanup is uncertain and put
that clone out of reuse. Retain host evidence in private `0700` directories
with `0600` files.
