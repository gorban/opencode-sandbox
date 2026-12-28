# prd_b: OpenCode upgrades ready before launch

[Index](README.md)

## Problem

On first start OpenCode offers to upgrade (to 2.x). Upgrading ends the OpenCode process, and because
OpenCode is the container's main process (`podman run --rm … oc-agent`, with the image entrypoint
`opencode`), the container goes away and the user is back in the host shell. They then have to start
it again.

## Findings (2026-11-15)

- The image is built `FROM ghcr.io/anomalyco/opencode:latest`, but its baked copy is **1.19.5**. The
  self-updating copy in the `oc-home` volume (`/root/.opencode/bin`, first on `PATH`) is **2.3.0**: the
  user upgraded it.
- On setup, the script installs OpenCode into the volume with the official install script, but only
  when no copy exists (`test -x … || install`). It never updates an existing copy.
- The upgrade can be done non-interactively: `opencode upgrade --method curl [version]`.

## Decision (2026-11-15)

**Auto-upgrade before launch plus a restart guard** (user's choice): upgrade on every online setup
(with `OC_OPENCODE_VERSION` to pin or `keep`), and restart in place if OpenCode upgrades itself
mid-session. Related: [prd_h](prd_h.md) (warm start: shared setup done once under a lock).

## Proposal

- [x] Pre-launch upgrade implemented in `codex/foundations-batch` (automated gates passed; external static review complete).
      An offline reader snapshots only the binary; the networked installer sees no shared home or
      sandbox. An offline writer promotes a complete candidate after the preceding container is
      verified stopped. Timeouts/offline failures retain the working copy. Shared setup is locked;
      unpinned 1.x upgrades request `--major`, and 1.x to a pinned 2.x uses the versioned V2 installer.
- [x] Opt-out and pinning: `OC_OPENCODE_VERSION=2.3.0` pins a version, and `=keep` skips the upgrade.
- [ ] Make the agent survive an in-app upgrade: run OpenCode under a tiny wrapper inside the container
      that restarts it once if it exits right after updating its own binary (binary mtime changed),
      instead of ending the container. Ordinary quits still end the session.
      OpenCode v2.3.0's [Restart action](https://raw.githubusercontent.com/anomalyco/opencode/v2.3.0/packages/tui/src/context/update-notification.tsx)
      exits normally, like an ordinary quit. A binary change alone cannot distinguish another
      instance's update, so this remains open pending a reliable upstream restart protocol.
- [x] Bake the official Alpine-based `ghcr.io/anomalyco/opencode:2.3.0` base; the shared volume copy
      still takes precedence. The original 1.19.5 observation was from the earlier image.
- [x] Tests: staged install/upgrade, pinning, offline fallback, concurrent changes and ordinary exits
      pass the 35-check lifecycle/update suite. Real fresh and warm updates pass; real parallel
      acceptance passes 45 checks. The in-app restart requirement remains open as above.
- [x] **Human approval of the pre-launch update slice** (`codex/foundations-batch`, `d4782b6`).
- [x] Supply-chain pinning and baked-default launch (`agy/target3-supply-chain-pins`): digest-pinned
      base images (`ghcr.io/anomalyco/opencode:2.3.0@sha256:...`, Chromium, relay, DinD), baked
      `chrome-devtools-mcp` `1.14.0` verified by SHA-512/SHA-256, commit-pinned Oh My Zsh and
      `zsh-vi-mode`, stale-image warnings (`OC_IMAGE_MAX_AGE_DAYS`), baked-only default execution
      (`OC_OPENCODE_VERSION=baked`, running `/usr/local/bin/opencode` directly without `PATH`
      lookup or writable-volume precedence), verified opt-in 2.x updates (`OC_OPENCODE_VERSION`
      plus `OC_OPENCODE_SHA256`, executed via kernel-sealed `memfd` in `oc-opencode-run.py`), and
      explicit unverified compatibility mode (`OC_OPENCODE_VERSION=keep`).
- [ ] Switch `postgresql17-client` to `postgresql19-client` in `Containerfile.agent` when the pinned
      OpenCode base moves to Alpine 3.25+ with a native package (do not pull from Alpine `edge` or
      third-party repositories).
- [x] Qualification (`agy/target3-supply-chain-pins`, integrated with `5c69e91`): the 14-file
      runtime manifest (`0804998`, `oc-sandbox` SHA-256 `92de6c5f419cbb247fcc3d4c53ad0a8d0c3822d8fa80cb6b5c7e9aed6e0edb30`)
      passed all 48 headless parallel acceptance checks with verified cleanup in a clean
      SELinux-enforcing rootless Fedora 45 VM; subsequent follow-up hardened legacy Oh My Zsh
      staging confinement and cache-layout validation with real-Podman `tests/security.sh` (335/0),
      portable CI suites, and locked quality checks (`ShellCheck 0.9.0`).
- [ ] Qualify the Git-free launcher fallback. With Git
      absent from the launcher environment, the offline ZIP-launch regression reaches the
      managed `--mini` handoff and sends commit-pinned image build arguments only for missing
      shell sources. It covers fresh setup, a host shell without the plugin, and a complete
      host shell. The real-Podman security suite exercises the existing sandbox and image
      ownership checks with a local fixture image. Clean Fedora acceptance remains open.
      The guest must build cold from the public `oc-sandbox -n -K` entry point without host
      Git, compare both baked shell file hashes, and run the regular headless parallel suite
      with Git available and verified cleanup. Guest acceptance requires reviewed, scoped egress.
- [ ] **Claude dialog repair upgrade gate.** Before upgrading the pinned OpenCode version,
      run the native gate with the exact packaged plugin and the pinned Claude Code binary.
      Check closed questions, declined permissions and continuation after Esc interrupts
      a running shell tool. Run an equally fast record-only control. Also check queued and
      parallel results, prior history, a second Esc, concurrent and subagent sessions, other
      providers, real tool errors, an idle timeout, model and agent changes, and follow-up
      after completed tools. Verify the tool result, permission decision, holder, usage and
      cleanup for each expected path.

Estimated time: 0.5–1 day.

## Claude dialog repair availability

Ordinary Full Claude launches load the repair. Mini has no dialog repair. If OpenCode reports
that the plugin failed to load, you may need to resend the first question after closing a
dialog. On a remote sandbox, the first Claude question after a closed dialog may have to be
sent again.

- [ ] **Human review**: checked only when the user says so
