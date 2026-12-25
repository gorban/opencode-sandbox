# Dashboard Frontend Style Guide (Draft)

- **Status:** Draft under `docs/prds/spikes/m/frontend-foundation/` prior to Wave 0 Step 2
  (`sv create` scratch-and-overlay scaffolding into `apps/dashboard/`, where Shared UI contract
  files under `src/lib/{contract,fixtures}/` are already merged on `main`). Promoted to
  `apps/dashboard/STYLE_GUIDE.md` in Wave 0 Step 4 with exact qualified Svelte / SvelteKit / Vite /
  Storybook version pins filled in.
- **Authority:** Implements [prd_m3a3](../../../prd_m3a3.md#style-guide). Where any bundled tool
  note (such as generated `ai-tools` guidance) conflicts with this guide, **this style guide wins**
  (`SG-11.4`). Where this guide conflicts with root [`AGENTS.md`](../../../../../AGENTS.md) or a
  security requirement in `prd_m3*`, the security requirement and root `AGENTS.md` win.
- **How to cite:** Cite any rule by its ID (`SG-XX.Y`). Record inline exceptions with the exact
  rule ID, concrete technical reason, and linked PRD follow-up (`SG-12.2`).

## Enforcement Legend

| Tag | Meaning |
|---|---|
| `Lint` | Enforced automatically by ESLint (including `apps/dashboard/eslint-rules/`) |
| `Typecheck` | Enforced by `svelte-check` / TypeScript strict mode |
| `Build/CI` | Enforced by Vite/Rollup build plugin, `tools/dashboard/gate.py`, or CI check |
| `Test` | Enforced by Vitest unit/component tests, Storybook axe checks, or Playwright E2E |
| `Review` | Verified during PR and adversarial story review |

---

## Area 1 — Structure & Ownership (`SG-01`)

| Rule ID | Rule | Enforcement |
|---|---|---|
| **SG-01.1** | **Five presentation tiers, three infrastructure modules, and foundation-owned generated root files.** Every file under `apps/dashboard/src/` belongs to: (1) one of the **five presentation tiers** — `tokens` (`src/lib/tokens/`) → `primitives` (`src/lib/primitives/`) → `composites` (`src/lib/composites/`) → `views` (`src/lib/views/`) → `routes` (`src/routes/`) — with **strictly downward** imports (`routes` → `views` → `composites` → `primitives` → `tokens`; sibling/upward imports forbidden); (2) one of the **three infrastructure modules** — `src/lib/contract/` (owned by **Shared UI contract**), `src/lib/client/` (owned by **Frontend foundation**), and `src/lib/fixtures/` (owned by **Shared UI contract**) — where `contract/` imports nothing from presentation tiers, `client/`, or `fixtures/` (pure contract types, validators, and `arming.ts` may be imported by `client/`, `views/`, `routes/`, and arming UI components; one exception for text: `src/lib/primitives/authored.ts`, the text module of the `Well` (`SG-08.1`), may import `src/lib/contract/unicode.ts` with a static `import`, so that there is one character policy and no second list. No other file in `primitives/` imports from `contract/`, specs and type-only imports included. Only `src/lib/primitives/Well.svelte` and the colocated `src/lib/primitives/authored.spec.ts` may import `authored.ts`: no other primitive and nothing in `composites/`, `views/` or `routes/`, although imports downward are otherwise allowed. `authored.ts` passes nothing of the contract on: `oc/tier-import-order` rejects any `export ... from` in it, any export of an imported binding (also under another name), and any dynamic `import()`, `import.meta.glob()` or `createRequire`/`require()`, so it can never be a way around this rule), `client/` imports only from `contract/` and itself and may be imported only by `views/` and `routes/` (`SG-01.4`), and `fixtures/` imports only from `contract/` and itself and may be imported only by test/story/fixture-server paths (`SG-01.8`); or (3) the **three foundation-owned generated root files** (`SG-01.7`): `src/app.html` (HTML shell template; zero JS/TS imports), `src/app.d.ts` (ambient type declarations only; zero runtime imports; never imported directly), and `src/lib/index.ts` (stock `sv create` stub kept strictly import-free and re-export-free; `oc/tier-import-order` rejects any `import` statement, `export ... from` re-export, dynamic `import()` expression, `import.meta.glob()` call, or `createRequire`/`require()` call inside `src/lib/index.ts`, backed by negative `RuleTester` coverage for each form, so it can never create a barrel bypass across tiers). | `Lint` (`oc/tier-import-order`), `Test`, `Review` |
| **SG-01.2** | **Pure components below views.** Every component in `primitives/` and `composites/` is pure: data enters through typed props (and snippets), and user actions leave through typed callback props. No side-effectful I/O, timers tied to transport, or client calls inside `primitives/` or `composites/`. | `Lint`, `Review` |
| **SG-01.3** | **Client injection into views.** Only `views/` and `routes/` interact with `DashboardClient`. A `view` receives its `DashboardClient` (or narrow typed capability slice) via props/context injection from a `route` (or story harness), never by importing a global client singleton. | `Lint`, `Typecheck`, `Review` |
| **SG-01.4** | **Client boundary.** `src/lib/client/` may be imported only by `routes/` and `views/` (and its own colocated specs). `primitives/` and `composites/` never import `src/lib/client/`. | `Lint` (`oc/tier-import-order`) |
| **SG-01.5** | **No SvelteKit modules below routes.** Nothing outside `src/routes/**` may import `$app/*` (`$app/state`, `$app/navigation`, `$app/paths`, `$app/forms`, `$app/environment`, etc.). This ensures Storybook never relies on experimental SvelteKit mocks. | `Lint` (`oc/no-app-modules-below-routes`) |
| **SG-01.6** | **Colocated tests.** Tests live beside the files they test using stock add-on suffixes: `*.spec.ts` (Node unit), `*.svelte.spec.ts` (browser component), `*.e2e.ts` (Playwright E2E), `*.stories.ts` (Storybook). No separate top-level `tests/` directory inside `apps/dashboard/`. | `Build/CI`, `Review` |
| **SG-01.7** | **Shared-file ownership.** Each UI lane owns whole subdirectories under `src/routes/` and `src/lib/` (tests included). Shared root/config files (`package.json`, `package-lock.json`, `package-lock.review.json`, `vite.config.ts`, `eslint.config.js`, `eslint-rules/**`, `prettier.config.js`, `playwright.config.ts`, `tsconfig.json`, `src/app.html`, `src/app.d.ts`, `src/lib/index.ts`, `src/routes/+layout.{svelte,ts}`, `.storybook/**`, `DEVIATIONS.md`, `STYLE_GUIDE.md`) are edited **only** by the Frontend Foundation lane; other lanes request changes rather than editing them directly. | `Review` |
| **SG-01.8** | **Fixture import isolation.** `src/lib/fixtures/**` (via `$lib/fixtures`, `#lib/fixtures`, relative paths, dynamic `import()`, `import.meta.glob`, or `createRequire`) may be imported **only** by `*.spec.ts`, `*.svelte.spec.ts`, `*.e2e.ts`, `*.stories.ts`, `.storybook/**`, and `scripts/fixture-server.mjs`. Neither shipped app modules nor `src/lib/client/transport-fixture.ts` may import fixtures; named JSON imports from fixtures are banned (`json.namedExports: false`). | `Lint` (`oc/no-fixture-import-in-app`), `Build/CI` (Rollup `moduleParsed` + grep) |
| **SG-01.9** | **Build-time schema compiler isolation.** `ajv` is a dev-only dependency imported exclusively by contract generator scripts under `src/lib/contract/`. Runtime code uses pre-compiled standalone validators only. | `Lint` (`oc/no-ajv-outside-generator`), `Build/CI` |
| **SG-01.10** | **Wire-field length discipline in contract & client.** Using JS UTF-16 `.length` to validate wire-field code-point (`maxLength`/`minLength`) or UTF-8 byte (`x-oc-max-bytes`) bounds on arbitrary Unicode strings is forbidden in `src/lib/contract/` and `src/lib/client/`; use vendored `$lib/contract/ucs2length.ts` and `$lib/contract/unicode.ts` (`utf8ByteLength`). Because `$lib/contract/semantic.ts` mixes ASCII grammar helpers and Unicode wire-field checks, `oc/no-wire-string-length` NEVER applies a whole-file exemption to `semantic.ts`: exemptions are scoped strictly to reviewed low-level UTF-16 scanner/encoding primitives (`parse.ts`, `ucs2length.ts`, `unicode.ts`) and an explicit per-function allowlist of reviewed ASCII-character-verified helpers inside `semantic.ts` (such as `isLabel`), backed by a negative lint test case inside a `semantic.ts`-scoped fixture proving any non-allowlisted Unicode check using `.length` fails lint. | `Lint` (`oc/no-wire-string-length`), `Test`, `Review` |

---

## Area 2 — Async & Data (`SG-02`)

| Rule ID | Rule | Enforcement |
|---|---|---|
| **SG-02.1** | **Async Svelte status & pin.** `experimental.async` is enabled in the `sveltekit()` plugin inside `vite.config.ts` (never `svelte.config.js`). **Experimental notice:** Async Svelte is subject to breaking changes outside semver major releases; this guide records the exact qualified Svelte version at Step 4 (`svelte@<exact-step4-pin>`) and removes the flag once Svelte 6 ships. Remember that under `experimental.async`, block effects (`{#if}`, `{#each}`) run before `$effect.pre`. | `Build/CI`, `Review` |
| **SG-02.2** | **Single-case Async Svelte fallback.** Reconsider Async Svelte globally only for a critical blocker. If an edge case fails in one component, convert only that case to conventional rune state, document an inline exception citing `SG-02.1`, and open a follow-up checkbox in `prd_m3a3.md` to revisit once Async Svelte stabilizes. | `Review` |
| **SG-02.3** | **Explicit boundaries on every `await`.** Every component `await` (or async query consumption) must sit inside an explicit boundary rendering both a **pending** state and a **failed** state (never an unhandled rejection or silent blank region). | `Test`, `Review` |
| **SG-02.4** | **No fetching inside components.** Direct `fetch()`, `WebSocket`, `EventSource`, or Tauri `invoke()` calls are forbidden outside `src/lib/client/`. All reads, writes, and live streams flow through `DashboardClient`. | `Lint`, `Review` |
| **SG-02.5** | **No SvelteKit remote functions; mirror their shape.** Remote functions require a runtime server and are never used. `DashboardClient` mirrors their ergonomics with three primitives: deduplicated awaitable **queries** with `refresh()`, typed operator **commands**, and an async-iterable **live query** backed by the single event stream. | `Typecheck`, `Build/CI`, `Review` |
| **SG-02.6** | **Strict single decode & fail-closed frames.** Every wire frame passes through `src/lib/client/decode.ts`, which composes the single merged contract stack directly (`$lib/contract/parse.ts` `parseFrame`, `$lib/contract/guards.ts`, `$lib/contract/semantic.ts` `validateFrame`, exact `contract`/`minor`, and session echo) with zero duplicate JSON parser or inline semantic table. Any invalid frame fails whole (`PROTOCOL_ERROR`, "data unavailable", commands disabled) — never render partial lists or dropped approvals. | `Test` (100% unit + negative corpus) |
| **SG-02.7** | **Evidence pager is visible-only and non-prefetching.** `inbox.artifact` pages are fetched strictly on explicit trusted operator pager activation (`event.isTrusted === true`) while visible; zero automatic refetch, zero background prefetch, and zero dispatch from agent continuations. | `Test`, `Review` |

---

## Area 3 — State & Session Lifecycle (`SG-03`)

| Rule ID | Rule | Enforcement |
|---|---|---|
| **SG-03.1** | **Svelte 5 runes only.** Use `$state`, `$derived`, `$effect`, `$props`, and `$bindable` exclusively. Legacy Svelte 4 syntax (`export let`, `$:`, `createEventDispatcher`, `$$props`, `$$restProps`) is forbidden. | `Lint`, `Typecheck` |
| **SG-03.2** | **Session-generation fenced shared state.** Every piece of shared reactive state (`.svelte.ts` stores, caches, selections, per-target drafts, pending confirmations, approval UI state) is tied to `fence.generation`. On logout, expiry, `session.retired`, epoch change, echo mismatch, or `open()`, `retire()` bumps `generation` synchronously before any `await` and discards all prior state and late completions. | `Test`, `Review` |
| **SG-03.3** | **Zero persistent storage of private data.** Never store private workspace state, tokens, session info, drafts, or preferences in `localStorage`, `sessionStorage`, `indexedDB`, `document.cookie`, Cache Storage, or Service Workers. Theme (`data-mode`) and density (`data-density`) overrides live strictly in memory (surviving in-place view switches, cleared on reload). | `Lint` (`oc/no-persistent-private-storage`), `Test` |
| **SG-03.4** | **Zero private identifiers in URLs, history, or `document.title`.** Project names, sandbox names, branch names, host names, thread IDs, and free text never appear in URLs, history state, or `document.title` (`prd_m3a`, `prd_m3a1`). Note: this security invariant supersedes the mockup's `DESIGN.md` Polish 2 title example. | `Test`, `Review` |
| **SG-03.5** | **Closed URL parameter allowlist.** URL query parameters are strictly limited to `show`, `worker`, `status`, `sort`, `dir`, `tab`, and `state`, each validated against a closed enum before read or write (`status` may carry multiple closed-enum values). Unknown keys or values are ignored/dropped. | `Typecheck`, `Test` |
| **SG-03.6** | **Synchronous bfcache/hide clearing.** On `pagehide` or visibility retirement, clear private rows synchronously with Svelte `flushSync` before the browser can snapshot the document, and revalidate the host session before rendering private rows on restore. | `Test` (E2E Back/Forward check), `Review` |

---

## Area 4 — Component Interface (`SG-04`)

| Rule ID | Rule | Enforcement |
|---|---|---|
| **SG-04.1** | **Explicitly typed props interface.** Every `.svelte` component declares a named TypeScript `Props` interface via `let { ... }: Props = $props()`. No `any`, no implicit `unknown` spreading onto DOM elements (`{...rest}` allowed only when narrowed to explicit safe ARIA/data attributes). | `Typecheck`, `Lint` |
| **SG-04.2** | **Snippets for composition, callbacks for events.** Use typed Svelte 5 `Snippet<[T]>` props for slot composition and explicit callback props (`onSelect`, `onApprove`, `onCancel`) for events. Never mutate parent-owned objects inside a child component. | `Typecheck`, `Review` |
| **SG-04.3** | **Closed variant unions.** Visual and semantic variants (`tier: 'a' | 'b' | 'c'`, `tone: 'neutral' | 'ok' | 'caution' | 'bad'`, `size: 'sm' | 'md' | 'lg'`, `provenance: ProvenanceKind`) are closed string literal unions matching contract enums — never open `string` props. | `Typecheck`, `Review` |
| **SG-04.4** | **Namespaced DOM IDs.** Every data-derived DOM element `id` uses a dedicated prefix (e.g. `oc-entity-<kind>-<opaqueId>`) so entity identifiers can never collide with host-chrome control IDs (`oc-chrome-confirm`, `oc-chrome-approve`, etc.). | `Test`, `Review` |
| **SG-04.5** | **Host-minted opaque keys only.** Key target pickers, per-target drafts, Send labels, same-name twin detection, list `#each` keys, and protected-action summaries strictly on host-minted opaque IDs (and typed projection fields for local/remote/peer kind) — never on cleaned display text or string prefixes. | `Typecheck`, `Test`, `Review` |

---

## Area 5 — Styling & Tokens (`SG-05`)

| Rule ID | Rule | Enforcement |
|---|---|---|
| **SG-05.1** | **Tokens are the sole home of visual literals.** Literal colours, font families, font sizes, spacing values, radii, z-index tiers, and transition durations appear **only** in `src/lib/tokens/tokens.css`. Component CSS references `var(--...)` custom properties exclusively (breakpoints in `@media` / `@container` are the sole numeric exception because CSS prohibits custom properties there). | `Lint`, `Review` |
| **SG-05.2** | **Scoped styles + one minimal base layer.** Component styles live inside Svelte `<style>` blocks (scoped by default). Exactly one small base stylesheet (`src/lib/tokens/base.css`) holds the reset, base typography, focus ring (`2px` ink with `2px` offset), and reduced-motion rules. `:global(...)` selectors outside `base.css` are forbidden. | `Lint`, `Review` |
| **SG-05.3** | **Strict `style-src 'self'` compatibility.** Zero inline `style="..."` attributes in templates or runtime DOM writes (including `element.style.*`), zero `<style>` injection without reviewed CSP compatibility, zero external CDN fonts or remote images, and zero `data:` image URLs (`img-src 'self'`, `font-src 'none'`). Icons are bundled inline SVG components paired with text labels. | `Lint`, `Test` (CSP violation trap in Chromium + WebKit) |
| **SG-05.4** | **Attributes for variants, root attributes for theme & density.** Component variants bind via semantic data attributes (`data-tier="a"`, `data-state="stale"`, `data-size="sm"`). Light/dark theme (`data-mode="light" | "dark"`) and density (`data-density="compact" | "comfortable"`, 112.5% root scale) are set on `document.documentElement` only. | `Test`, `Review` |
| **SG-05.5** | **Palette & typography parity.** Every colour token provides an sRGB fallback first, with its OKLCH source inside `@supports (color: oklch(...))`. System sans (`--font-ui`, weights 400 and 600) is for host voice; system mono (`--font-mono`) is exclusively for agent-authored content, diffs, and request parameters. Numeric counts, quotas, and timings use `font-variant-numeric: tabular-nums`. | `Test` (contrast & token check), `Review` |
| **SG-05.6** | **Two-engine CSS & responsive reflow.** Avoid CSS features unsupported in Linux WebKitGTK without graceful fallback (e.g., `100vh` fallback before `100dvh`; `:has()` enhancements degrade cleanly to native focus rings). Layouts work cleanly at 1440×900, 1280×800, and reflow with zero horizontal scroll or clipped controls at 320 CSS px (WCAG 1.4.10). | `Test` (Chromium + WebKit E2E & Storybook) |
| **SG-05.7** | **Restrained, accessible motion.** Motion uses `transform` or `opacity` only to communicate state changes; zero entrance animations. Under `@media (prefers-reduced-motion: reduce)`, transitions are instant and loaders remain still. Streaming thread updates never cause layout shift above the reader's scroll position. | `Test`, `Review` |

---

## Area 6 — Interactivity & Arming (`SG-06`)

| Rule ID | Rule | Enforcement |
|---|---|---|
| **SG-06.1** | **Enabled means it works.** An interactive control is enabled (`disabled={false}`) **only** when its event handler is mounted AND every dependency it requires (loaded data, live session, bridge/transport readiness, valid target selection) is satisfied. A lost click on an enabled control is always a product defect. | `Test` (early-action CPU-throttled E2E), `Review` |
| **SG-06.2** | **Visible disabled explanation.** Every disabled control exposes why it is disabled in visible adjacent or helper text (tied via `aria-describedby` where appropriate), never only via greyed styling or hover-only tooltips. | `Test`, `Review` |
| **SG-06.3** | **In-flight lock prevents duplicate submission.** Clicking a mutating control immediately marks the action in flight and disables repeat submission until the command settles or the session retires; one `idempotency_key` is minted per operator activation. | `Test`, `Review` |
| **SG-06.4** | **No server-rendered or prerendered interactive controls.** `ssr = false` and `prerender = false` at root (`+layout.ts`). If any public static page is ever prerendered in the future, every interactive control on it MUST remain disabled until mounted on the client. | `Build/CI`, `Test` |
| **SG-06.5** | **Immutable 750 ms visible arming & fresh trusted activation.** Use `ARMING_DWELL_MS` from `src/lib/contract/arming.ts` as the sole arming duration in code. Bound Approve and Resolve require a fresh, visible view and the full visible dwell after initial publication or a binding change. The trusted initiating `keydown` or `pointerdown` must be timestamped at or after arming and strictly after the binding change. For a trusted assistive-technology click with `detail === 0` and no associated key or pointer press, use the click's own timestamp. Reject held-key repeats and synthetic input. Modal Confirm uses its post-first-paint visible delay. Refuse presses that begin before arming, including after the modal opens. Once armed and prior input is released, require a fresh trusted activation. | `Test` (unit, component and E2E), `Review` |
| **SG-06.6** | **Disarm, re-arm, and fail-closed safety rules.** (a) Never auto-advance the next pending Tier A approval card underneath the operator's pointer after Approve/Deny. (b) On any unknown or unmapped approval scope key, refuse to render Approve and display an explicit invalid-scope error. (c) Never silently default a missing/unknown composer target to the first list item — fail closed with Send disabled. (d) Confirmation modals focus Cancel (or dialog container) initially, enforce single-flight (no queue, max 3/min) and a 5 s post-cancel cooldown unaffected by Pause/Resume, and cancel immediately on visibility loss, Escape, Pause, target change, `bump_link()`, or `retire()`. (e) On a concerning invalidation, `stream.reset`, or `bump_link()`, bound views disarm until a qualifying post-event read is published; arming + dwell restore automatically ONLY if revision, `pin_state`, and every covering digest are unchanged, else full `SG-06.5` re-arm is required. | `Test`, `Review` |

---

## Area 7 — Accessibility & Selectors (`SG-07`)

| Rule ID | Rule | Enforcement |
|---|---|---|
| **SG-07.1** | **WCAG 2.2 AA in both engines.** Every component and screen satisfies WCAG 2.2 AA in Chromium and WebKitGTK: contrast >= 4.5:1 for text and >= 3:1 for non-text UI/edges in both light and dark themes (1.4.1, 1.4.3, 1.4.11); colour is never the sole status cue; focus ring is visible and never obscured by sticky chrome or drawers (2.4.7, 2.4.11); hit targets are >= 24×24 CSS px (2.5.8, aiming for 32–40 px); no drag-only interactions (2.5.7); single-key shortcuts are remappable or disableable (2.1.4); status announcements do not move focus (4.1.3). | `Test` (Storybook axe + contrast script + Playwright), `Review` |
| **SG-07.2** | **Unique, stable role + accessible name starting with visible label.** Every interactive control has a unique, stable ARIA role and accessible name whose prefix matches its visible label (WCAG 2.5.3). Every landmark/region is labelled (`aria-labelledby` / `<fieldset><legend>`). Repeated per-row controls include their row context (e.g. `"Revoke grants for build-a"`). | `Test`, `Review` |
| **SG-07.3** | **Standard WAI-ARIA widget semantics.** Sidebar uses WAI-ARIA `role="tree"` (roving tabindex, arrows, Home/End, type-ahead); disclosures use `aria-expanded` + `aria-controls` (no spurious `aria-haspopup`); sortable table headers use `aria-sort`; tooltips use `role="tooltip"` + `aria-describedby` and dismiss on Escape; confirmation dialogs use `role="alertdialog"` with stage `inert` while header/footer stay reachable. | `Test`, `Review` |
| **SG-07.4** | **Throttled live regions & accessible auth.** Streaming threads and the Health Ribbon throttle `aria-live` updates and provide a `"Pause announcements"` control. Sign-in uses a JS-only field (`autocomplete="off"`, no native `<form>`, `form-action 'none'`), permits pasting the bootstrap code (WCAG 3.3.8), and shows static expiry guidance (no live countdown in the web page). | `Test`, `Review` |
| **SG-07.5** | **Agent-bridge markup rules (`prd_m3a2`).** Even before the UI SDK bridge ships: mark protected actions with `data-agent-confirm="<impact summary>"`; render operator-only chrome (confirmation modal, Tier A Approval Inbox, Tier B Human Inbox, bootstrap/sign-in, credential flows, operator composer & target picker, Input Lease Bar, bridge Pause/Resume, host-compiled workflow action chips, evidence pager, session/logout menu) as first-party unregistered components outside any SDK registry AND mark roots (including any portaled root) `data-agent-hidden`; mark displayed secrets `data-agent-secret` and keep secret inputs & sensitive text completely out of agent-reachable views/rows/labels. | `Test`, `Review` |
| **SG-07.6** | **Selectors: role and accessible name ONLY.** All component tests, Storybook `play` functions, and Playwright E2E tests select controls exclusively by accessible role and accessible name (`getByRole('button', { name: ... })`, `getByLabel(...)`). `data-testid`, `getByTestId`, CSS class/attribute selectors, and XPath selectors are banned. | `Lint` (`oc/role-name-selectors-only`), `Review` |

---

## Area 8 — Trust & Content / Anti-Spoofing (`SG-08`)

| Rule ID | Rule | Enforcement |
|---|---|---|
| **SG-08.1** | **Untrusted text renders exclusively inside the `Well` primitive.** Every agent-authored or external string (thread bodies, tool output, overlay Markdown, inbox summaries, proposed values, step-log lines) renders inside the designated `Well` component: `--font-mono`, dashed border, colourless neutral well surface (`--color-paper-3`), `white-space: pre-wrap`, `overflow-wrap: anywhere`, `dir="auto"`, `unicode-bidi: plaintext`, escaped plain text. Disallowed control, bidi-control, and zero-width characters replaced per `unicode-policy.json` render visibly via the host-sans `.ctl` marker (e.g. `U+202E`). | `Test` (hostile-content stories), `Review` |
| **SG-08.2** | **Zero raw HTML / inert Markdown.** `{@html ...}`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, and `mdsvex` are strictly forbidden. Markdown arrives and renders as escaped characters or host-rendered inert AST nodes — never raw HTML. | `Lint` (`oc/no-raw-html`), `Build/CI` |
| **SG-08.3** | **Direction-isolated `Address` component with twin disambiguation.** Every host sentence or header embedding a target, project, sandbox, or peer name uses the dedicated `<bdi>` `Address` component (`location / name`, remote host styled distinctly). When two targets collide on normalized display text, surface an explicit trusted host discriminator and same-name twin warning computed from normalized display forms while keying selection on opaque IDs (`SG-04.5`). **Exception — a target that a request names:** on an approval, inbox item or any other card for a request, the host never writes that target into a sentence, a header or a button, not even through `Address`. This includes the accessible name; link the target's field with `aria-describedby` instead (`SG-07.2`). The card shows the target in a field of its own, whole, monospace and labelled, from the checked `Addr` in the bound data (contract walkthrough 4.1). Outside such cards, sentences and headers may name a target through `Address` as above. | `Test`, `Review` |
| **SG-08.4** | **Reserved host visual vocabulary.** The lock glyph, Tier A red/square styling, Tier B blue/rounded styling, Tier C neutral capsule, provenance badges (`Operator`, `Orchestrator`, `Peer: <addr>`, `TUI Input · In-Sandbox` amber + "No operator authority", `Sandbox-Local / Unverified` dashed crimson + external `.hostnote`), workflow pills (`Deterministic Workflow`, `Orchestrator Overlay`), Input Lease Bar, tooltips, and security frame belong exclusively to host components. Untrusted containers can never overlap chrome, render full-width banners, or borrow reserved glyphs/colours. | `Test`, `Review` |
| **SG-08.5** | **No free-text host voice on the wire; closed action labels.** Host button text and accessible names (e.g. Tier B inbox actions) come exclusively from closed enum `kind` codes mapped in host-owned client code. Any authored `label` sits beside the button in untrusted presentation, never inside the button text or accessible name. | `Typecheck`, `Test`, `Review` |
| **SG-08.6** | **Per-field `Withheld` & zero truncation on operator decisions.** A field returning `{ placeholder: 'WITHHELD', reason_code }` renders an explicit host withheld badge without hiding sibling host fields or offered non-approving actions. Show actionable controls only on the current open card and only for actions the host offers. Render an approving control only when all required decision content for that binding is shown in full. Suppress it when required content is missing, `Withheld`, truncated, or beyond the review limit, and keep the current host-projected non-approving actions available. | `Test`, `Review` |

---

## Area 9 — Stories & App Parity (`SG-09`)

| Rule ID | Rule | Enforcement |
|---|---|---|
| **SG-09.1** | **Complete state coverage per component.** Every component has Storybook stories covering every applicable state on the states sheet (`normal`, `loading`, `empty`, `error`, `stale`, `offline`, `revoked`, `permission-denied`, plus interactive transitions) across **both themes** (light & dark) and **both densities** (compact & comfortable). | `Test`, `Review` |
| **SG-09.2** | **Mandatory hostile-content story.** Every component that displays any non-static string has a dedicated hostile-content story fed by the shared hostile fixture catalogue (bidi overrides, zero-width chars, long unspaced tokens, HTML/Markdown spoofing strings, same-name twins, `Withheld` fields) asserting literal rendering and layout containment. | `Test`, `Review` |
| **SG-09.3** | **Behavioral assertions & zero network calls.** Stories make zero network calls, use deterministic clocks pinned to `TZ=America/Chicago`, and include Storybook `play` functions that assert real interaction behavior (not just visual rendering) alongside automated axe accessibility checks. | `Test`, `Review` |
| **SG-09.4** | **Same files, same compiler, same global styles.** Stories import the exact component files the app imports (no story-only wrappers, variants, or override CSS that change appearance or behavior), build through the single shared `vite.config.ts` with `experimental.async: true` (proven by an `await`-using story), and load the exact `tokens.css` and `base.css`. | `Build/CI`, `Review` |
| **SG-09.5** | **Same shared fixtures.** Stories, component tests, and E2E tests consume the single shared fixture set in `src/lib/fixtures/` (views receive a fixture-backed `DashboardClient` via injection). | `Lint`, `Review` |
| **SG-09.6** | **Screen stories & E2E parity.** Every screen has a composed screen story built from the same views. Playwright E2E tests cover routes, navigation, and live/loopback transport on the built app and compare each built screen against its screen story. | `Test`, `Review` |

---

## Area 10 — Testing Pyramid & Banned Waits (`SG-10`)

| Rule ID | Rule | Enforcement |
|---|---|---|
| **SG-10.1** | **100% unit coverage on logic modules.** All `.ts` and `.svelte.ts` logic modules (including `src/lib/client/`, `src/lib/contract/`, and `eslint-rules/`) maintain **100% line and 100% branch coverage**, enforced as a hard Vitest threshold. Component coverage is reported for `.svelte` files. | `Test` (hard CI threshold) |
| **SG-10.2** | **Two-engine component & E2E execution.** Storybook Vitest component suites and Playwright E2E suites run in **both Chromium and WebKit** (`TZ=America/Chicago`). | `Test`, `Build/CI` |
| **SG-10.3** | **E2E tests target primary jobs on the built app.** Playwright `*.e2e.ts` tests run against the built static SPA served with enforcing CSP against `scripts/fixture-server.mjs`, covering the operator's primary jobs (triage, act safely, follow work, direct work, watch long runs) with zero CSP violations. | `Test` |
| **SG-10.4** | **Banned waits & forced clicks.** Fixed sleeps (`waitForTimeout`, `setTimeout` waits), `waitForLoadState('networkidle')`, waiting on custom hydration/readiness markers, and `{ force: true }` clicks are **banned**. Tests rely strictly on the runner's built-in actionable wait for a control to become visible and enabled. | `Lint` (`oc/no-banned-waits`), `Review` |
| **SG-10.5** | **Flaky test = product defect; zero retries.** `retries: 0` in CI. A test that only passes with an added wait or retry is a defect under `SG-06.1` — fix the component's readiness/enabled gating, never the test wait. | `Build/CI`, `Review` |
| **SG-10.6** | **Early-action under throttled CPU.** Include E2E/component tests that click/activate controls the instant they become enabled under a slowed CPU (e.g. CDP/emulated throttling in Chromium and immediate mount-race checks in WebKit) and verify zero actions are dropped. | `Test` |
| **SG-10.7** | **Visual parity against locked mockup.** Every rebuilt component and screen is compared by screenshot against the locked mockup (`docs/prds/spikes/m/dashboard-design/`) in both light and dark themes, recording the matched mockup revision. | `Test`, `Review` |

---

## Area 11 — Tooling, Pins & Upgrades (`SG-11`)

| Rule ID | Rule | Enforcement |
|---|---|---|
| **SG-11.1** | **Stock skeleton & deviation register.** `apps/dashboard/` starts from stock `sv create` (`GENERATOR.md` + `GENERATOR.manifest`, plus `GENERATOR.finish.manifest` after Step 4). Every change to a generated file or default is recorded with rationale in `apps/dashboard/DEVIATIONS.md`; any unlisted departure may be rejected in review. | `Build/CI` (`gate.py register`), `Review` |
| **SG-11.2** | **Exact version pins & Resolve -> Review -> Commit -> Frozen Install.** `package.json` uses exact versions only (zero `^`, `~`, `*`, `@latest`, or git/tarball URLs). Every dependency addition or upgrade follows: (1) resolve `--package-lock-only --ignore-scripts --before=<BEFORE>` inside the L1a `registries-only` box; (2) `lock_review.py` under `prd_f` (7-day cooldown, licences, OSV); (3) commit reviewed lockfile + stamp; (4) frozen install (`npm ci`). | `Build/CI` (`gate.py exact-pins`, `lock_review.py`) |
| **SG-11.3** | **Agent configuration allowlist.** Only `AGENTS.md`, `.claude/CLAUDE.md`, `.claude/skills/`, `.claude/agents/`, and `.mcp.json` are permitted in `apps/dashboard/` (and `AGENTS.md` at repo root). `.mcp.json` runs only the boxed launcher (`/usr/bin/python3 -I -B ../../tools/dashboard/box.py mcp`) with `--network=none` and stdio filtering. Zero `.opencode/`, self-updating plugins, `npx`/`dlx`, or hosted MCP URLs. | `Build/CI` (`gate.py agent-config`) |
| **SG-11.4** | **Bundled `ai-tools` guidance discrepancies log.** Where a generated/bundled skill or reference note disagrees with this style guide or pinned SvelteKit 3 behavior, this style guide wins and the discrepancy is logged here: *(1) SvelteKit 3 config location:* bundled `ai-tools` notes placing `experimental.async` in `svelte.config.js` are stale — SvelteKit 3 rejects `svelte.config.js` and configures `experimental.async` inside the `sveltekit()` Vite plugin in `vite.config.ts` (`SG-02.1`). *(Updated in Step 4 after inspecting generated files.)* | `Review` |
| **SG-11.5** | **Deliberate Svelte / framework upgrade procedure.** Upgrade `svelte`, `@sveltejs/kit`, `vite`, `storybook`, or `playwright` deliberately in a dedicated dependency PR gated on: lockfile `prd_f` review, re-verifying the route-announcer SHA-256 transform (`DEVIATIONS.md`), full Chromium + WebKit component and E2E suites, CSP checks, and (for Tauri/WebView upgrades) the full V10 release probe. | `Build/CI`, `Review` |
| **SG-11.6** | **No inline Sonar suppressions, LF-only, `devtools` auth locked.** Inline SonarQube suppression comments and CR (`\r`) line endings are forbidden across `apps/dashboard/`. If `devtools` is promoted, no committed file/script may disable client auth, embed a static token, register a remote dock, or set auth-disable env vars. | `Build/CI` (`gate.py`, CR check, `oc/no-devtools-auth-bypass`) |
| **SG-11.7** | **Compile-time transport & release purity.** `EXPECTED_HOST` and transport selection are compile-time constants; release builds fail if fixture transport or `EXPECTED_HOST=fixture` is selected, and CI diffs release vs E2E bundles allowing only `EXPECTED_HOST` while positively asserting release `EXPECTED_HOST === "daemon"`. Step 4 establishes and passes this nonwaivable differential before the foundation merges; Step 5 extends and reruns it over the typed client and real fixture harness, and does not defer its first enforcement. | `Build/CI` |

---

## Area 12 — Review Process & Exceptions (`SG-12`)

| Rule ID | Rule | Enforcement |
|---|---|---|
| **SG-12.1** | **Prescriptive rule citation.** Every review finding against frontend code, styles, tests, or stories cites the exact `SG-XX.Y` rule ID (e.g. `SG-06.5`, `SG-08.1`). | `Review` |
| **SG-12.2** | **Inline exception format.** Any justified departure from a non-security style rule is recorded inline directly above the offending line/block as `// SG-EXCEPTION(<SG-XX.Y>): <concrete reason> — follow-up: <prd_file#anchor or issue>` (or CSS `/* SG-EXCEPTION(...): ... */`) and listed in `DEVIATIONS.md` if it affects tooling/config. Security invariants (`SG-01.8`, `SG-01.9`, `SG-01.10`, `SG-02.4`, `SG-02.6`, `SG-02.7`, `SG-03.2`, `SG-03.3`, `SG-03.4`, `SG-03.5`, `SG-03.6`, `SG-04.4`, `SG-04.5`, `SG-05.3`, `SG-06.4`, `SG-06.5`, `SG-06.6`, `SG-07.5`, `SG-08.1`–`SG-08.6`, `SG-11.2`, `SG-11.3`, `SG-11.6`, `SG-11.7`) cannot be waived by inline comment — they require explicit security review and PRD amendment. | `Review` |
| **SG-12.3** | **Mandatory Story Review Checklist.** Every PR adding or modifying any `*.stories.ts` or UI component must be checked against **Appendix A** below (both in general review and external adversarial security review) before merge. | `Review` |
| **SG-12.4** | **Two-gate discipline.** Structural frontend changes, new primitives, and security-sensitive interaction surfaces follow Gate 1 (walkthrough) and Gate 2 (exact diff + test evidence) per [`docs/prds/README.md`](../../../README.md#implementation-review-gates). | `Review` |

---

## Appendix A — Story Review Checklist (Derived from Areas 4–9)

Use this checklist on every PR that adds or modifies a Storybook story or UI component (including
external adversarial review):

### Interface & Identity (Area 4)
- [ ] **`SG-04.1`–`SG-04.3`:** Component uses typed `$props()`, Svelte 5 `Snippet`s, callback props, and closed union variants (zero `any`, zero legacy Svelte 4 syntax `SG-03.1`).
- [ ] **`SG-04.4`–`SG-04.5`:** Data-derived DOM IDs are namespaced; list keys, target pickers, drafts, and twin warnings key strictly on host-minted opaque IDs and typed fields (never cleaned text).

### Styling & CSP (Area 5)
- [ ] **`SG-05.1`–`SG-05.3`:** Zero literal colours/fonts/sizes/radii/durations outside `tokens.css`; zero `:global(...)` outside `base.css`; zero inline `style` attributes or `data:` images; zero CSP violations under `style-src 'self'`, `img-src 'self'`, `font-src 'none'`.
- [ ] **`SG-05.4`–`SG-05.7`:** Variants use data attributes; renders cleanly in both light/dark (`data-mode`) and compact/comfortable (`data-density`), at 320 px reflow, in Chromium & WebKit, with `tabular-nums` on counts/timings and `prefers-reduced-motion` respected.

### Interactivity & Arming (Area 6)
- [ ] **`SG-06.1`–`SG-06.3`:** Controls are enabled only when handlers and dependencies are ready; disabled controls visibly explain why; mutating actions lock while in flight.
- [ ] **`SG-06.5`–`SG-06.6`:** Verify visible dwell, fresh trusted activation, no auto-advance
  under the pointer, and fail-closed handling of unknown scopes and targets. For bound cards,
  reject input timestamped before arming even if handled afterward. In both engines, test that
  a held key cannot fire after refocus, that a trusted `keyup` reaching `window` or `document`
  after blur lets a fresh press succeed, and that synthetic input is refused while eligible
  keyboard and assistive-technology activation still works. Verify disarm and fresh read
  handling after concerning invalidation, reset, and reconnect.
- [ ] **`SG-06.5` (confirmation modal):** With focus unchanged, start a press after the modal
  opens and before it arms. Releasing it after arming must produce no confirmation. After
  release, verify in separate cases that a fresh eligible keyboard activation and a fresh
  trusted assistive-technology activation each succeed. [Modal arming](../../../prd_m3a2.md#bridge-security)
- [ ] **`SG-02.7` and `SG-06.5`–`SG-06.6` (Tier B drawer with paged evidence):** Every
  `inbox.artifact` request, including the first fetch and any refetch, comes from the visible
  pager's own handler on an eligible operator activation with `event.isTrusted === true`. Verify
  one request per eligible activation and zero from automatic loads or refetches, scripted
  clicks or scrolling, or SDK or agent activity. Drop coverage on
  applicable invalidation, reset, or link bump and wait for fresh trusted pager input.
  [Contract V12(4)](../ui-contract/WALKTHROUGH.md#45-how-tests-verify-each-item)
- [ ] **`SG-06.5`–`SG-06.6` (Tier B approving actions with paged evidence):** Count only
  current, published pages whose evidence intersects the viewport in a visible document.
  Approval requires full coverage and 750 ms of visible dwell on the page that completes it,
  regardless of page number. Test refusal just before that boundary and acceptance of a fresh
  eligible activation at the boundary. A qualifying read of an unchanged card can restore card
  arming. Dropped evidence coverage still requires fresh viewing. Verify a projected Reject or
  Request Changes remains actionable before any page is fetched.
  [Binding and dwell contract](../ui-contract/WALKTHROUGH.md#43-command-binding-to-what-the-operator-saw)
  [Evidence and action contract](../ui-contract/WALKTHROUGH.md#13-commands-writes)

### Accessibility & Selectors (Area 7)
- [ ] **`SG-07.1`–`SG-07.4`:** Passes automated axe checks + WCAG 2.2 AA contrast (4.5:1 / 3:1), >= 24×24 px targets, unobscured 2 px focus ring, visible-label prefix in accessible names, row context on repeated row buttons, labelled regions, and throttled live regions where streaming.
- [ ] **`SG-07.5`:** Protected controls carry `data-agent-confirm`; operator-only chrome (including portaled roots) is unregistered first-party and marked `data-agent-hidden`; secrets are excluded from agent-reachable subtrees/rows/labels.
- [ ] **`SG-07.6`:** Story `play` functions and `*.svelte.spec.ts` select strictly by ARIA role and accessible name (zero `data-testid` / CSS selectors) and use zero banned waits (`SG-10.4`).

### Trust & Anti-Spoofing (Area 8)
- [ ] **`SG-08.1`–`SG-08.2`:** All untrusted text renders inside `Well` (mono, dashed, colourless, `dir="auto"`, `unicode-bidi: plaintext`, `.ctl` visible control-char markers); zero `{@html}` or raw HTML injection.
- [ ] **`SG-08.3`–`SG-08.6`:** All names/targets render via `<bdi>` `Address` with trusted twin discriminator; on a card for a request, the target that the request names appears only in its own labelled monospace field, never in a host sentence, header, button or accessible name (the button points to the field with `aria-describedby`); reserved host glyphs/colours/frames are never usable by untrusted content; action button labels come from closed host enums only; suppress approving controls when required decision content is missing, `Withheld`, truncated, or oversize. Keep the current host-projected non-approving actions available.
- [ ] **`SG-08.6` (Tier B drawer):** An open oversize item has no pager or approving action and
  retains only host-offered non-approving actions. Both open pin-anomaly states show the
  host-owned explanation of the reason code. Show the projected Reject when offered, or recovery
  guidance when no action is offered. A closed item has no action, binding, or dispatch.
  A stale item disarms and rereads without submitting from the stale view. For malformed stored
  pins, the [`pl-gate-pin-anomaly-badid` specimen](../../../../../apps/dashboard/src/lib/fixtures/crew/pl-gate-pin-anomaly-badid.json)
  can verify that the bad identifier is neither displayed nor sent and that a projected Reject
  uses only the anomaly binding. [Merged action contract](../ui-contract/WALKTHROUGH.md#13-commands-writes)

### Story Parity & Evidence (Area 9)
- [ ] **`SG-09.1`–`SG-09.3`:** Stories exist for every applicable state on the states sheet in both themes & densities, plus a hostile-content story using shared fixtures, with zero network calls, `TZ=America/Chicago`, and behavioral `play` assertions.
- [ ] **`SG-09.4`–`SG-09.6`:** Story imports the exact production component (zero story-only appearance/behavior wrappers or `$app/*` imports `SG-01.5`), shares `vite.config.ts` (`experimental.async`) and `tokens.css`/`base.css`, and matches the locked mockup revision by screenshot (`SG-10.7`).
