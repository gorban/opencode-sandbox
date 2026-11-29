# Same-launch stock model switching spike

The [probe and receipt](README.md) measure stock Full and Mini on a synthetic
outer controller. Phase 1 still retires the launch and asks for fresh
workstation confirmation to change routes. A separate implementation review
must clear each contract below before opening any same-launch switch.

## Synthetic cases

```text
start pinned stock through private service, empty scratch profile and isolated loopback
for each of Full and Mini, test directory bind and single-file bind:
    open picker on A
    confirm the fixed synthetic A prompt outside the UI, then allow one local fake response
    with the gate closed and picker open, atomically publish B-only config
    directory case: confirm B replaces A without reopen, reload or PID change
    file case: verify A stays for five seconds and after reopen
        in Full, also run explicit Reload configuration and verify A stays
        reap old PID before launching new PID with the same exact saved session ID
        verify B replaces A with prior transcript visible
    confirm no workspace marker identity or byte changes and request one fixed B turn
    repeat from B to A and compare exact wire text history and all HTTP arrivals
    reap the last frontend, stop the HTTP recorder and compare exact request evidence
```

The fake uses one-shot grants for distinct epoch paths and fixed synthetic
user/assistant history. The UI cannot open the grant. The evidence excludes
system message content from the text ledger. The sealed namespace contains no
provider credentials or real service endpoints. A stale epoch request replay
and a request held across a grant change are separate tests and remain unrun.
A passing probe establishes continuity of the scratch controller, stock
conversation, and one workspace marker.

## Proposed managed directory projection

- Derive a dedicated per-launch instance path under the validated workstation
  runtime root. Hold descriptor-verified handles to the owner-only launch
  directory, the exposed `config/` directory and an unmounted sibling
  `staging/`. Both subdirectories are mode `0700` and owned by the invoking
  trusted host UID. The rootless mapping must map that UID to the expected
  worker reader UID 0. Verify mapping, ownership, permissions, mount identity
  and no symlink traversal before launch. Fail closed for another effective
  reader UID or an unsafe runtime root. Require a genuinely read-only mount.
- Mount only `config/` at `/run/oc-sandbox/provider-profile` with
  `:ro,Z,nosuid,nodev,noexec`. Set `OPENCODE_CONFIG` to the projected
  `opencode.json`. The exposed directory contains a single regular file
  owned by the same host UID, mode `0400`, link count one. The
  [current launcher](../../../../../oc-sandbox) assigns one SELinux MCS
  level per installation to its workers, so verify the expected container
  file type and the installed level on the source directory and both
  initial and replacement inodes. A per-worker MCS level would require
  a separate design review.
- Per-launch mount and namespace custody controls access. Before starting
  or opening dispatch, use trusted engine metadata and mount namespace
  inspection to verify that the owning worker has the exact read-only
  mount with private propagation. Verify that no other worker, sidecar,
  helper or shared volume exposes the projected inode or directory, its
  ancestors, or staging through a second bind, writable mount, shared
  mount propagation, or path alias. Keep all three directories outside the
  shared sandbox tree and other broadly mounted paths. Do not share the
  owning worker's mount or PID namespace, allow mount namespace re-entry,
  or pass open directory or file descriptors to another worker. Fail closed
  if the deployment cannot attest to that custody.
- Generate the pinned stock schema from a closed typed projection. Compare the
  new output to the fixed baseline and allow deltas only in the selected
  provider/model IDs, bounded display strings and model traits from the
  trusted catalog, paired provider-use allow entry, and epoch-bound local
  broker locator. Only one provider route may be executable. Use one
  compiled-in local transport/package and allowlisted locator grammar. Keep
  managed security policies and other generated settings fixed. Refuse
  arbitrary keys, config includes or file/env references, embedded
  instructions, mutable policy rules, plugin paths, arbitrary URLs,
  credentials, and host-native continuation state. The locator is route and
  epoch metadata. It carries no authority. The
  [current catalog validator](../../../../../oc_providers/catalog.py)
  requires each provider's assigned worker token. This credential-free
  projection depends on separate review and qualification of the
  locator-only stock schema and transport. This spike does not clear
  that change or removal of the current token check.
- Open a new regular file in `staging/` with dirfd-relative no-follow,
  exclusive creation at mode `0600` on the same filesystem as `config/`. Check mode,
  inode, links, size, owner, schema and allowed delta. Apply and read back the
  exact approved file SELinux context before publication. Write the complete
  bytes, set final mode `0400`, fsync the file, publish by dirfd-relative
  atomic rename into `config/opencode.json`, and fsync both directories.
  Verify by reopening the new inode and checking path identity, contents,
  modes, ownership and SELinux context. Preserve the held dispatch fence on
  validation, labeling, publication or durability failure.
- Under rootless Podman and enforcing SELinux, prove intended worker read of
  initial and replacement inodes. Require denial of mediated and direct
  writes and reads of staging, credentials and other launches. A non-owner
  worker with the same installation MCS level must be unable to reach the
  projection even with its locator and knowledge of source paths. Repeat
  with a cross-MCS worker and a sibling sidecar. Check mount and path aliases
  explicitly, including mounts of parent directories and inherited
  descriptors. Exercise wrong labels, wrong UID mapping, symlink and
  hard-link swaps, extra files, crash before or after rename and file or
  directory fsync failure. Require zero sends when projection or namespace
  custody cannot be validated.

## Proposed first same-launch switch

Start a fresh stock conversation inside the existing managed launch when a
provider changes. Before fencing, a canceled decision leaves the old
binding in place. After the trusted owner authorizes the new target, close
the old dispatch under its fence, revoke its grant and settle all in-flight
and possibly-sent work durably. An uncertain outcome blocks switching. A
failure after fencing keeps dispatch closed pending fresh confirmation.
Do not reuse the previous provider's upstream session, reasoning handles
or continuation state, even when returning to the same provider and model.

Apply [I3a's actual-job channel binding](../../../prd_i3a.md) before any send
claim. The broker verifies the authenticated channel, worker and job
incarnation using trusted channel custody or independently attested peer
identity bound to the admitted worker. The broker must recheck that
independent binding under the dispatch fence before claiming a send. A
worker-supplied identity, copied locator, reachable loopback port, or
worker token alone cannot prove the originating worker or job incarnation.
Revoke the old channel binding and close in-flight streams when retiring
its grant.

The workstation owns an empty history authority for the new route. A worker
session ID, empty-looking UI or stock picker event cannot attest to empty
history. The broker must construct the first canonical upstream request from
the trusted prompt and its fixed reviewed protocol envelope, or enforce exact
equivalence against that canonical request before any first write. Bind the
authorized wire payload digest and the single-use claim to the resolved
instance, model and billing, monotonic selection epoch, current launch and
worker incarnation, credential generation and exposure authority. The
canonicalizer covers the whole semantic request. For this gate, the owner
accepts one explicit text prompt in a reviewed fixed envelope, with no
worker-controlled system or developer instructions, attachments, tool
definitions, tool state, provider continuation, or unknown fields. Reject
ambiguous parsing and duplicate keys. Reserve a possibly-sent claim durably
before the upstream write, and keep it spent if delivery becomes uncertain.

Require zero upstream sends for previous-turn history, altered instructions
or prompt, attachments, tools or tool results, opaque references, stale epochs
including the original A epoch on return, other target or incarnation, other
generation, and startup, title, restore, summary, compaction and unsolicited
retry traffic. Require zero sends and no consumption of the valid grant
when a sibling worker at the same MCS level, a cross-MCS worker, a sidecar,
or a later incarnation sends the current locator and exact approved canary
body on an independently established channel. Also present the assigned
worker token where the tested transport uses one. Verify that the
admitted worker's authenticated channel can still claim the exact request
once. Run fault tests around first-write and settlement with a
switch competing with an old pending request. Only after Full and Mini pass
under the actual launch and a separate security review may this same-launch
fresh-conversation path be enabled. Same-conversation changes stay closed
until a further reviewed target-specific exposure policy and wire enforcement
cover portable history.
