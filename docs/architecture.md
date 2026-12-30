# Repository layout

## Find the implementation

| Path | Responsibility |
|---|---|
| [`oc-sandbox`](../oc-sandbox) | Public Bash launcher. Resolves the physical source path, guards host state, builds images, installs the host bridge and SELinux policy, and manages rootless pods and sidecars. It also generates the Containerfiles, agent shell and bridge shims, and service units. |
| [`oc-bridge.py`](../oc-bridge.py) | Host integration. The launcher installs it as `~/.local/bin/oc-bridge` for the systemd user service. It handles sandbox requests, stages editor copies and writes edits back. |
| [`oc-setup-lock.py`](../oc-setup-lock.py), [`oc-opencode-supervisor.py`](../oc-opencode-supervisor.py) | Host helpers for setup and lifecycle locks and for supervising the isolated OpenCode update phases. |
| [`oc-opencode-update.py`](../oc-opencode-update.py), [`oc-opencode-run.py`](../oc-opencode-run.py) | Container helpers copied into the agent image. They stage and promote updates and run OpenCode with signal forwarding and child reaping. |
| [`oc_bridge_merge.py`](../oc_bridge_merge.py), [`oc_controller.py`](../oc_controller.py) | Offline bridge merge and controller approval policy. Inputs and effects are modeled with synthetic fixtures. |
| [`tools/ci/`](../tools/ci/), [`.github/workflows/`](../.github/workflows/) | Contributor check runner and the hosted pull-request workflow. |
| [`tests/`](../tests/) | Offline policy tests, source-extraction and stubbed launcher tests, and isolated real-host acceptance. See [Development](development.md#tests) for the commands and fixtures. |
| [`examples/`](../examples/) | Operator-supplied Postgres configuration and initialization examples. |
| [`docs/`](.) | Operator and contributor guides. [`docs/prds/`](prds/README.md) records design, decisions and review evidence. [`docs/prds/spikes/`](prds/spikes/) holds retained probes. |

## Where new code belongs

Keep one application with explicit module interfaces. The rules below guide review of new
dependencies. Existing packaging, runtime isolation, pinning and approval checks still apply.
A shared directory or an existing import gives no permission to use another module's state.

Read the most specific execution context first. A file loaded in more than one place must
work within the restrictions of every place where it runs. The arrows describe which way
new project dependencies can point.

### Host and remote execution

| Owner and location | Boundary | Direction for new code |
|---|---|---|
| Core, host | `oc-sandbox`, CLI entry points, supervisor, setup, recovery and bridge | Compose the approved launch, policy, admission and remote entry points. Preserve the closed helper lists. Validate the whole bridge request before dispatch. |
| Core, offline policy | `oc_controller.py`, `oc_bridge_merge.py` | Standard library only. Model decisions separately from effects. |
| Core, host | `oc_workflow`, host orchestration in `oc_orchestrator` | Workflow → contracts and policy adapters. Orchestration → provider contracts, configuration and approved launch helpers. Keep concrete services and screens out of policy. |
| Core, host | Shared session behavior currently inside `oc_openai` | Broker lifecycle and cleanup → contracts, admission and accounting. Share narrow operations and protocol values. Keep the rest of each vendor implementation private. |
| Providers, host | `oc_providers`, `oc_claude`, `oc_google` and vendor-specific `oc_openai` | Adapter → `oc_providers.contracts.ProviderSessionAdapter` and shared lifecycle operations. Keep contracts standard-library only. Compose ordinary adapters in `registry.default_session_adapters`. Each adapter handles only its own authorized accounts and slots. |
| Remote, workstation | `oc_remote` session, SSH, config, preflight and bundle builder | Inject the adapter map. Use provider contracts for authorized sessions. Keep placement, connection identity and bundle construction on the workstation. |
| Remote, deployed | Worker and image builder | Worker initialization and standalone attach must use only the standard library. Load bundle modules only in commands with the verified importer. Restrict shared transfer, ledger and template modules to shipped dependencies on both machines. |
| Core, privileged host | `tools/oc_elevate.py` | Standard library only. Retain explicit authorization for each operation. |
| Core, root service | `tools/oc_dns_route.py`, installed as `/usr/local/bin/oc-sandbox-dns-route` | Runs as root throughout. Standard library only. Keep the DNS responder unprivileged. |
| Core, host helpers | `tools/oc_pg_migrate.py` and DNS, network and trust setup under `tools/` | Migration runs as the user with standard-library imports only. Preserve the checked sibling elevation helper and shared host tool validation. No product package imports. |

Keep `oc_providers/contracts.py` usable without loading any provider implementation.
For the Providers row above, check both the contract and `oc_providers/__init__.py`,
which Python loads first. Use absolute standard library imports with explicit names
in both files. Only the initializer may also use `from .contracts import` with named
members. Move implementation dependencies into adapters or callers.

The check covers static import statements in every scope and checks the top-level
module name. Reviewers still check dynamic imports through `importlib` or `__import__`,
actual module origins and deployment restrictions. Any future test selection must
include `tests/test_ci.py` for changes to either file.

### Isolated processes

| Owner and location | Boundary | Direction for new code |
|---|---|---|
| Core and providers, isolated proof, relay or guest | Staged proof scripts, provider relays, shims, Google proxy and OpenCode phase helpers | Each entry may use only its reviewed standard library and staged dependencies. Preserve the exact loader, manifests and origins for each entry. Keep host accounts, supervisor storage and host policy outside. |
| Egress, shared | `oc_egress` config, policy, control_ipc, tls_inspect and `__init__` | Standard library and each other only. |
| Egress, host | Host view, tunnel bridge, launcher and seccomp | Host operations → shared configuration, policy and control protocol. Keep live network state on the host. |
| Egress, confined | Relay and sandbox shim | Relay → shared egress interfaces and the bounded send helper. Shim uses only the standard library. Keep the host connector separate before enabling a pod splicer. |

### Dashboard and developer tools

| Owner and location | Boundary | Direction for new code |
|---|---|---|
| Contract, shared data | `apps/dashboard/src/lib/contract` and fixtures | Use one versioned wire schema. Keep fixture data in tests, stories and development tooling. |
| Core, host | `oc_workflow/dashboard_adapter.py` and planned backend | Project authorized core results to the wire schema. Keep database access, credentials, approvals and revocation on the host. |
| Foundation and frontend, planned web client | Client, routes, views and reusable components | Client → contract and injected transport. Routes and views use that client. Views → composites → primitives → tokens. Limit UI SDK imports to first-party controls. |
| Desktop, planned native shell | `apps/dashboard/src-tauri/` | Implement the transport. Validate the calling frame, operation and envelope. Keep native bindings out of screens. The existing desktop launcher is separate. |
| Tooling, development and CI | `tools/ci`, `tools/dashboard` | Tools can consume reviewed product interfaces, including dashboard staging helpers. Product modules do not import developer tools. |

### Review a change

1. Record the exact path, owner, component, staged names and execution contexts for each
   added or moved file, including package initializers. Record its dependency class as
   **vendor** with the provider name, **neutral**, or **restricted source**. Remote is a
   restricted source on both sides. Shared session files in `oc_openai` and all `oc_egress`
   files count as neutral because they serve multiple providers. Review dependencies on concrete vendors from neutral
   or restricted sources and across vendors, including aliases, re-exports and dynamic loads.
2. Check for new cycles and newly reachable files of another vendor, including through
   neutral helpers. Verify isolated entries against what ships and what actually loads.
   An import rule cannot verify runtime authority, shell commands or data flow.
3. For a necessary host exception, document the exact caller and scope, target, imported
   names, allowed use count, owner, reason and removal condition. Obtain independent
   security and general review. Remove stale entries. A move requires fresh review.
   Host exceptions never extend an isolated entry's permissions.
4. Link each requirement to its owning test. Keep policy and adapter cases local, share
   contract vectors across producers and consumers, and test deployment and teardown at
   process boundaries. Keep all existing suites and line and branch checks. Exercise
   components with the fixture transport, then cover critical journeys on real transports
   when available. Test order may improve feedback without removing checks.

Before adding a provider lifecycle path, test release, failure and cancellation against
the shared contract. Before changing remote launch, verify standalone attach, bundle
identity and cleanup. Agree the client interface and check inbox projection in Python
and TypeScript before building dependent screens. Move one caller at a time behind each
interface and retain wire compatibility. See [Development](development.md#tests).

## Compatibility during later moves

The launcher stays at the repository root and is invoked through
`~/.local/bin/oc-sandbox` or directly. It resolves the symlink before looking for adjacent Python
helpers and reading its own source. Tests also copy the launcher and extract shell blocks using its
existing source markers. The [isolated parallel runner](../tests/parallel-isolated.py) copies
the root `oc-*` runtime files, `README.md` and a fixture copy of `tests/parallel.sh`. Its private
checkout has no `docs/` tree. The runner audits the fixed SELinux policy source marker and
parallel test port anchors before it builds the fixture. Keep those paths and anchors compatible
with any move.

The [layout plan](prds/prd_k.md#later-runtime-layout) proposes moving deployed helpers into
`runtime/host/` and `runtime/container/`, and the reusable offline policy into `src/oc_sandbox/`.
Before each move, pin down which callers, install paths, image inputs and test commands rely on
the current paths. Land each move with those compatibility checks and relevant rootless acceptance.
Group tests by fixture type when that makes test commands easier to find.
