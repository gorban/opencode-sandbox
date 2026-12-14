# prd_d: Per-instance address and DNS name

[Index](README.md) · children: [prd_d1](prd_d1.md) (address + forwarding), [prd_d2](prd_d2.md) (DNS and cleanup) · [Gate 1 walkthrough](spikes/d/GATE1_WALKTHROUGH.md)

## Goal

Every running instance gets its own host address and a name, e.g. `feat-a.<suffix>`, so the host can
reach **any** port an app opens with no `-P` mapping. The same URL works inside the pod (its Chromium)
and on the host. Names disappear when an instance stops, and stale entries left by crashes are cleaned
up on the next start.

## Constraints

- Rootless Podman with pasta: pods have no host-routable IP. Container addresses on a rootless bridge
  network live inside Podman's rootless network namespace, which the host can't reach.
- Everything stays on loopback, never the LAN.
- Host ports below 1024 (e.g. 443 for `https://feat-a…` without a port) need a one-time privileged
  setup; see [prd_d1](prd_d1.md).
- Never expose DevTools (9222) on the host. Postgres only as in [prd_a](prd_a.md).

## Items

- [x] Spike: per-instance loopback address with automatic forwarding of listening ports, including apps
      bound to `127.0.0.1` ([prd_d1](prd_d1.md); `spike-d1` at `41f58da`). Implementation remains open.
- [ ] Name resolution on the host for `*.<suffix>`, driven by the live pod list ([prd_d2](prd_d2.md)):
      systemd-resolved routing domain + user DNS responder, `NAME.oc-sandbox.internal` (implemented on
      branch `prd-d3-dns`; live host split-DNS acceptance pending `OC_PTEST_HOST_DNS=1 bash tests/parallel.sh`).
- [x] The same name inside the pod: `--add-host feat-a.<suffix>:127.0.0.1` on pod creation, so the pod
      and the host use an identical URL (branch `prd-d2-net`).
- [ ] Logical source names for brokered data sources (for example `sql-auth.feat-a.<suffix>`,
      each on its own pod-loopback address through `--add-host`) follow the same naming and
      forwarding rules, so that certificates can be constrained to them
      ([prd_l1a](prd_l1a.md#names-and-certificates)). Open until that PRD's broker decision is made.
- [ ] If agent pods lose their pasta uplink for the common egress relay
      ([prd_l1a](prd_l1a.md#pod-network-features-that-must-keep-working)), host-to-pod
      forwarding must keep working with no uplink. prd_d1 proves entering a pod's namespace and applying rules from the
      host, not an inbound forwarder, so the spike measures the options.
      Position in the order ([prd_l1a](prd_l1a.md#ordering-and-cross-links)): logical names follow
      the prd_d1 implementation and come before the credential adapters; the inbound spike comes
      before any agent-pod migration.
- [x] `-l` shows each instance's address and name; `-P` stays for explicit host ports (branch `prd-d2-net`).
- [ ] Tests in `tests/parallel.sh`: two instances on the same internal port, reached by name from the
      host and from each pod's Chromium; the name is gone after `-d`, and a stale entry is removed after
      a killed pod (`OC_PTEST_HOST_DNS=1` acceptance path added in `prd-d3-dns`; live host run pending active route).

Estimated time: 3–5 days (after the 0.5-day spike).

- [ ] **Human review**: checked only when the user says so
