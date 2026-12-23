# Stock model switching without provider credentials

Stock OpenCode 2.3.0 Full and Mini completed A → B → A in one running
frontend. Both sent earlier conversation text to the next provider.
Phase 1 continues to retire the launch on a route change. Keep later
same-launch switching closed until the broker can enforce a fresh
conversation's empty history and first wire request.

## Reproduce

From the repository root, run:

```bash
/usr/bin/python3 -IB docs/prds/spikes/i4f/stock-switch/probe.py
```

The [probe](probe.py) requires Linux with pidfds, rootless Bubblewrap, tmux, and
the stock x86-64 fixture from the [model-picker spike](../../i4/model-picker/WALKTHROUGH.md).
It pins SHA-256 `2e0e4656521ca56e5ba16a00d48429958b8105b3fa6466710a4350e68759381f`
and checks the executable reports `opencode v2.3.0`. Use `--binary /path/to/opencode`
for a copy with the same digest. The executable is copied into scratch and
verified before execution. The probe does not download it.

The outer Bubblewrap namespace verifies loopback is its only interface. It
runs the fake HTTP endpoint and tmux. Each frontend has a nested filesystem
and PID namespace and its own scratch home and XDG directories. The
workstation credential store, fake recorder, unmounted staging directory and
tmux socket are outside the worker's mounts. The stock service is private
to its frontend. The fake does not forward requests. All frontend panes and
the fake are stopped before the request ledger is checked. The invocation
cleans up its scratch directories on exit.

## Results

The [synthetic receipt](receipt.json) records the four passing cases on Fedora
44 x86-64. PID values are in the outer fixture namespace. Times include up to
one 80 ms screenshot polling interval.

| Config projection and UI | Result |
| --- | --- |
| Read-only directory, Full and Mini | Each already-open picker switched A → B and B → A with the same stock PID through three completed turns. |
| Read-only file, Full | Both replacement legs showed the old row after five seconds, after reopening, and after **Reload configuration**. |
| Read-only file, Mini | Both replacement legs showed the old row after five seconds and after reopening. |
| Read-only file, Full and Mini restart | In both legs, the old stock PID exited before starting the replacement with the same explicit `--session ID`. Each case kept its workspace marker device, inode, and bytes. |

A and B use different provider IDs with the same upstream model ID
`opal-v2`. Every case recorded exactly these three HTTP arrivals, with
no tool definitions or tool choices. Each received the exact reply `ok`.

| Epoch and HTTP target | User and assistant messages in order |
| --- | --- |
| 1 `/1/claude--personal/v1/chat/completions` | User `Fixture A first turn` |
| 2 `/2/google--personal/v1/chat/completions` | User `Fixture A first turn`, assistant `ok`, user `Fixture B middle turn` |
| 3 `/3/claude--personal/v1/chat/completions` | User `Fixture A first turn`, assistant `ok`, user `Fixture B middle turn`, assistant `ok`, user `Fixture A final turn` |

The receipt records every HTTP request reaching the fake's application
handler. The text ledger excludes generated system messages. A stale
epoch replay and a request held across grant change remain unrun.
The continuity result covers the synthetic outer controller, stock
conversation, and scratch workspace marker. The managed launcher,
Podman/SELinux labels, live providers, broker durability, provider-specific
reasoning and continuation state need separate qualification.

## Managed launch follow-up

The [current worker launch](../../../../../oc_openai/session_broker.py)
bind-mounts the config file itself. Atomic replacement of the source pathname
leaves the old inode bound. The [review walkthrough](WALKTHROUGH.md) proposes
a dedicated per-launch read-only directory with closed projection fields and
per-launch namespace custody under the launcher's shared SELinux MCS level.
It specifies independent broker-side worker and incarnation authentication,
workstation-owned empty history, and canonical first-send checks needed to
enable a fresh conversation within the same managed launch. Keeping the same
conversation across providers requires a separate target-specific history
decision and corresponding wire controls.
