# Draft harness for the Shared UI contract lane

The contract lane drafts `apps/dashboard/src/lib/contract/` and `apps/dashboard/src/lib/fixtures/`
before the foundation lane seeds `apps/dashboard/` ([prd_m3a3 order of work](../../../../prd_m3a3.md#order-of-work)).
Until then there is no `package.json` to run tests with, so this directory holds a temporary one.
It is never shipped. When the base is seeded, the lane asks the foundation lane for these
dev dependencies and deletes this directory in the same change.

`run.sh` runs Node in a digest-pinned `node:24-alpine` Podman container. Tests execute
third-party code, so the container is kept to a minimum:

- **Repository:** mounted read-only, with SELinux labelling disabled for the container rather than
  relabelling the checkout.
- **Dependency cache:** mounted as an overlay, so anything written there is discarded.
- **Container:** `HOME` and `/tmp` are tmpfs, the root filesystem is read-only, every capability
  is dropped, and `no-new-privileges` is set.
- **Install:** `npm ci --ignore-scripts` of the committed lockfile into a cache outside the
  repository (`$OC_UIC_CACHE`, default `~/.cache/oc-ui-contract-harness`). It is the only step
  with network access, and the host's npm configuration is never read.

Only two commands write to the repository, and each mounts just its own directory read-write:
`write-fixtures` (the fixture generator) and `write-schema-index` (`index.json` and `DIGEST`).

```bash
docs/prds/spikes/m/ui-contract/harness/run.sh test                 # all specs
docs/prds/spikes/m/ui-contract/harness/run.sh test contract/parse  # specs matching a filter
docs/prds/spikes/m/ui-contract/harness/run.sh cover                # 100% line, branch, function, statement gate
docs/prds/spikes/m/ui-contract/harness/run.sh cover contract/parse \
  --coverage.include='repo/apps/dashboard/src/lib/contract/parse.ts'
docs/prds/spikes/m/ui-contract/harness/run.sh typecheck
docs/prds/spikes/m/ui-contract/harness/run.sh exec <command>      # read-only, no network
docs/prds/spikes/m/ui-contract/harness/run.sh write-fixtures       # regenerate apps/dashboard/src/lib/fixtures
docs/prds/spikes/m/ui-contract/harness/run.sh write-schema-index   # regenerate index.json and DIGEST
docs/prds/spikes/m/ui-contract/harness/run.sh write-schema-index --check
```

Inside the container the repository is at `/work/repo` and dependencies at `/work/node_modules`.
Vitest's root is `/work`, so its caches stay out of the source tree.

Pinned dev dependencies: `ajv` 8.20.0 (the walkthrough's checked version), `vitest` and
`@vitest/coverage-v8` 5.1.0, `typescript` 5.9.3, `tsx` 4.23.15, `@types/node` 24.19.3. The
lockfile is reviewed under [prd_f](../../../../prd_f.md) before anything here is promoted.
