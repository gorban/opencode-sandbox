# I4b: Verify initial Claude Code sign-in

Parent: [I4](prd_i4.md) · related: [provider setup contract](prd_i4d.md)

Owner: **Codex**, within **Outside-in integrations**. Scope is the first-party workstation
login and a later readiness check without inference. Existing devbox evidence shows Claude
Code 2.1.330 reports a cached Claude.ai login with a future expected expiry. A fresh sign-in
and reuse from the intended workstation placement remain open.

- [ ] Resolve the operator-installed `claude` binary from trusted workstation settings or
  trusted PATH. Qualify the supported version and prove the probe runs with a clean environment,
  outside the checkout, with no inherited API key, gateway override or workspace customization.
- [ ] Use a clean, disposable native profile for the attended first sign-in where the native
  CLI supports it. Guide the operator to `claude auth login` in their own workstation terminal.
  Leave interaction with the browser and native prompts to the operator. Preserve their existing
  login and do not collect or copy native credentials.
- [ ] Start a fresh process and check native `claude auth status` for the expected first-party
  Claude.ai method, rejecting alternate billing or identity routes. Project only readiness and
  any supported expiry indicator. Test missing binary, signed-out profile, cancel, unusable
  status and absent or expired expiry. Verify there are zero model prompts.
- [x] Validate the negative status schema candidate using bounded synthetic output and
  independent receipt fields in `codex/claude-stock-status-schema`. The
  [offline probe](spikes/i4f/claude-live-route/stock_status_schema.py) reports only
  a redacted schema verdict. Observing the exact native status in an isolated profile
  remains part of the open fresh-process check above.
- [ ] Record native sign-in evidence and keep subscription routing subject to
  [I4 Stage 0](prd_i4.md#feasibility-spike--host-only-claude-subscription-routing).
  Keep fresh sign-in and credential isolation qualification separate from worker acceptance.

### Local OpenCode acceptance

OpenCode 2.3.0's built-in Claude Agent provider used unmodified Claude Code 2.1.330
and an existing local Claude Pro registration. With an explicit title, tool
plugins disabled and an empty workspace, it returned exactly `ok` and reported a
normal stop. The operator's native credential file was mounted read-only in the
stock workstation test namespace. This checks plan inference through stock
OpenCode. The managed worker and the project launcher's live provider path remain
open.

- [x] Qualify the project launcher with OpenCode and the native credential
  holder in separate namespaces in the local synthetic proof. The stock OpenCode
  CLI returned the distinct fixture reply. Killing the launcher while the native
  child was active retired both placements and their private scratch with no reply.
- [x] Exercise an offline named Claude holder in a delegated Linux cgroup
  (`codex/named-claude-holder`). Both native phases read the same sealed synthetic
  snapshot. Contended pathname changes refuse before dispatch, expiry survives
  clock rollback, and owner EOF triggers verified retirement. The separate
  supervisor-crash test holds recovery state until ownership and quiescence are
  proven. The [fixture tests](../../tests/test_claude_text_fixture.py) use synthetic
  credentials and have no live provider traffic. Run the delegated test under an
  exclusive, trusted nonroot test account. The native fixture cannot access the
  cgroup filesystem. The test account owns all host-side cgroup mutations.
- [ ] Qualify the project's exact live topology and registration placement before
  enabling subscription inference through that launcher.
- [ ] Qualify the offline native text holder with a fake child before wiring the
      ordinary Full and Mini managed launch. See the
      [native text walkthrough](spikes/i4f/claude-native-text/WALKTHROUGH.md).

[Claude Code CLI reference](https://code.claude.com/docs/en/cli-reference) ·
[Claude Code authentication and compliance](https://code.claude.com/docs/en/legal-and-compliance)
