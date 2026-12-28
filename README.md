# opencode-sandbox

`oc-sandbox` runs [OpenCode](https://opencode.ai) in a rootless Podman pod with a visible Chromium
window on your Wayland desktop. Run a pod per project or worktree, with its own browser profile,
ports and optional Postgres and Docker-in-Docker storage.

Personal tooling, shared as-is. Developed and tested on Fedora Atomic (Bazzite) with KDE Plasma on
Wayland, rootless Podman 6.x and SELinux enforcing. Other setups may need changes.

## What you get

The host runs the launcher, Podman and the editor bridge. Each pod runs the OpenCode agent and its
Chromium. OpenCode can drive Chromium through Chrome DevTools MCP on the pod's loopback.
The default agent starts in `/sandbox/construct`. Named instances use `/sandbox/wt/NAME` by default.
All agents share the writable `~/opencode-sandbox` workspace at `/sandbox` and the `oc-home` volume.

Keep the launcher and host configuration outside that workspace. The containers share the host kernel,
and the agent can access accounts you sign into in Chromium. Read the [security model](#security-model)
before relying on the isolation.

## Requirements

- Linux with rootless Podman and pasta networking (the default since Podman 5), a systemd user
  session and SELinux. Desktop Chromium also needs a Wayland socket at
  `$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY`. See [headless Chromium](docs/operations.md#parallel-instances).
- Host `udica` with templates under `/usr/share/udica/templates`, and `pkexec` or `sudo` to install
  the Chromium SELinux module and the `~oc-sandbox.internal` split-DNS route on first setup.
- Python 3.11 or later on the host for the bridge. Optional editors and their paths are listed in the
  [bridge guide](docs/services.md#host-bridge). Docker-in-Docker also needs `/dev/fuse` and
  `/dev/net/tun` on the host.
- From a Distrobox session with `CONTAINER_ID` set, the launcher uses `distrobox-host-exec` for
  Podman and systemd. Run `curl` against published ports from the host.
- ChatGPT subscription sign-in (`oc-sandbox openai connect LABEL`) needs PyJWT with crypto support
  in the workstation or devbox Python. On Fedora devbox, install it with:
  `sudo dnf install --repo=fedora,updates python3-jwt+crypto`.
- Host [`mise`](https://mise.jdx.dev) (version `2026.10.21` or newer) for local HTTPS host tools
  (`tools/mise.toml` pins `conda:nss` 3.118 and `conda:openssl` 3.5.9). `mise` is never installed
  automatically; if missing, local HTTPS helpers fail with an explicit prerequisite message.

## Install

Use a trusted source directory such as `~/code/opencode-sandbox`. **Keep the whole checkout or ZIP
extraction, its path and the installed symlink outside `~/opencode-sandbox`.** The agents can change
files in that workspace. The launcher runs on the host and can ask for administrator privileges.

Clone into a new directory. An HTTPS clone does not require a GitHub SSH key.

```bash
mkdir -p "$HOME/code"
git clone https://github.com/gorban/opencode-sandbox.git "$HOME/code/opencode-sandbox"
```

For a ZIP installation, use GitHub's **Code → Download ZIP** on the
[repository](https://github.com/gorban/opencode-sandbox). Extract the full archive and move the
extracted directory to `~/code/opencode-sandbox` if that path is free. Git in the launcher
environment is optional for installation and launch. If the extraction dropped the executable bit, run
`chmod +x "$HOME/code/opencode-sandbox/oc-sandbox"`. Keep the adjacent helper files with the launcher.

Set up the command for either installation. The link command fails if the destination already exists.

```bash
mkdir -p "$HOME/.local/bin"
ln -sT "$HOME/code/opencode-sandbox/oc-sandbox" "$HOME/.local/bin/oc-sandbox"
export PATH="$HOME/.local/bin:$PATH"
```

Keep `~/.local/bin` on your shell's `PATH` for future terminals. Run these commands from your
Wayland session.

```bash
oc-sandbox -n       # Optional first run that prepares the pod and opens Chromium
oc-sandbox          # Set up anything missing and start OpenCode
```

You can start with `oc-sandbox` directly. The first run builds the two images and prompts once for
administrator privileges to install SELinux policy. Allow a few minutes and internet access for the
initial build and downloads.

## Usage

| Task | Command |
|---|---|
| List instances and port mappings | `oc-sandbox -l` |
| Open a shell in a running agent | `oc-sandbox -x` or `oc-sandbox -i NAME -x` |
| See available options | `oc-sandbox -h` |

See the [full command reference](docs/operations.md#usage), including working directories, rebuilds,
security-key options and teardown.

### Using a Claude subscription

`oc-sandbox` needs Claude Code 2.1.355 in a folder of its own. No other version is accepted. If
`~/.local/share/claude/versions/2.1.355` does not exist, install
[exactly this version](https://code.claude.com/docs/en/setup#install-a-specific-version):

```bash
curl -fsSL https://claude.ai/install.sh | bash -s 2.1.355
```

Claude Code's installer can delete old versions there on its own, so `oc-sandbox` needs a separate copy.
`~/.local/bin/claude` is only a link. Make a folder that only you can open, outside
`~/opencode-sandbox`:

```bash
mkdir -m 700 ~/.local/share/claude-code-2.1.355
```

Copy the program into it under the name `claude`:

```bash
cp --reflink=auto ~/.local/share/claude/versions/2.1.355 ~/.local/share/claude-code-2.1.355/claude
```

Your normal Claude Code can now move to a newer version again, for example with `claude update`. The copy
stays as it is.

Then sign in. Replace `work` with your name for the account:

```bash
oc-sandbox claude connect work --install-root ~/.local/share/claude-code-2.1.355
```

The folder must hold only the program itself, not a link. After signing in to Claude again, start a
new session. The [operations guide](docs/operations.md#remote-claude-custody) describes the other
account commands.

Claude takes text input only, no images or PDFs, and starts without tools. With `tools = "on"` in the
account's table (see below), Claude can use OpenCode's tools, which run only inside the sandbox. The
default is `tools = "off"`.

### Choosing a Claude subscription model

The file `~/.config/oc-sandbox/providers.toml` is optional. Without it, a
launch offers every signed-in account. With it, a launch offers only the
accounts enabled there, so add a table for each account you use.

To choose a model, set `default_model` in the account's table. Replace
`work` with your label and `claude-opus-4-6` with a model listed for that
account. In an existing table, keep the other settings.

```toml
[providers.claude.work]
enabled = true
auth_mode = "subscription"
tools = "off"
default_model = "claude-opus-4-6"
```

A `[launch]` default model for the selected account takes precedence.
An unavailable configured model stops the launch. Without either setting,
the launcher tries Sonnet 5.6, Sonnet 4.6, then the newest available other
Sonnet, then Haiku. An account offering only Opus or Fable needs an
explicit default. Reconnect to refresh the saved list of models.

The picker shows a 200,000-token context window. While Claude works, the
broker reserves up to two further calls. It renews the reservation as
calls finish and before dispatching a tool reply that needs a new claim.
Each call allows up to 1,000,000 input tokens plus the requested output
limit of up to 32,768 tokens. At the default output limit, the budget
needs at least 2,065,536 tokens remaining, including for Sonnet 4.6 and
Opus 4.6.

The smallest explicit output limit is 1,024 tokens. If Claude reaches the
output limit during chat, OpenCode can ask it to continue twice. Each
continuation sends the full conversation again and uses a new reservation.
One question can therefore use three full inputs, and a long task can use
more. If a summary reaches the output limit, OpenCode keeps the prior
conversation.

## Guides

### Parallel instances

[Start parallel instances and create Git worktrees.](docs/operations.md#parallel-instances)

### Per-instance loopback address & port mapping (`-P`)

[Reach pod services on `127.0.1.N` or via explicit `-P` mappings.](docs/services.md#per-instance-loopback-address-12701n)

### Docker-in-docker (`-D`)

[Run nested containers and Docker Compose.](docs/services.md#docker-in-docker--d)

### Postgres configuration (required for `-p`)

Set all four Postgres values before running `oc-sandbox -p`.
[Configure credentials and first-start SQL, and connect to the database.](docs/services.md#postgres-configuration-required-for--p)

### Host bridge

[Open sandbox files in host VS Code or Beyond Compare.](docs/services.md#host-bridge)

### Security model

[Understand workspace, browser, network and credential access.](docs/security.md#security-model)

### What it creates

[Find pods, volumes, host state and configuration.](docs/operations.md#what-it-creates)

### Uninstall

[Uninstall and see which data is removed.](docs/operations.md#uninstall)

### Host tools (`tools/mise.toml`)

Local HTTPS helpers (`tools/host_tools.py`, `tools/nss_trust.py`) install pinned `conda:nss`
(`certutil`) and `conda:openssl` from [tools/mise.toml](tools/mise.toml) and
[tools/mise.lock](tools/mise.lock) into an isolated, private `mise` root under
`~/.local/share/oc-sandbox/mise`.

To regenerate `tools/mise.lock` after an intentional pin update (requires network access to
`conda.anaconda.org`; `lockfile_platforms` targets `linux-x64` and `linux-arm64`):

```bash
mise --cd tools lock
python3 -IB tools/lockcmp.py --strict tools/mise.lock <previous-lock>
bash tests/host-tools-mise.sh
```

Review every lockfile diff before committing; checksum mismatches during `mise install --locked`
fail closed and are never retried unlocked.

### Tests

[Run contributor checks and host acceptance.](docs/development.md#tests)
See the [repository layout](docs/architecture.md) and [review gates](AGENTS.md).

### Troubleshooting

[Recover from Wayland, security key, port and file permission errors.](docs/operations.md#troubleshooting)

## License

BSD 2-Clause. See [LICENSE](LICENSE).
