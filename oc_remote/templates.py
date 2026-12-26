#!/usr/bin/python3 -IB
"""Single-source container templates and build-context definitions for local and remote sandboxes."""

from collections.abc import Mapping
from hashlib import sha256
import os
from pathlib import Path
import stat
import sys

OHMYZSH_URL = "https://github.com/ohmyzsh/ohmyzsh"
OHMYZSH_COMMIT = "abfce729ab56543b976b08ef34a54b3dc57601a4"
ZSH_VI_MODE_URL = "https://github.com/jeffreytse/zsh-vi-mode"
ZSH_VI_MODE_COMMIT = "91cafe4a09b6670cb8e761aa413e5f7b9e00816f"

CONTAINERFILE_AGENT = """\
FROM ghcr.io/anomalyco/opencode:2.3.0@sha256:998e3e184c650e603d8bacb5cbeaeb090837078262c25521a7136b0375d2b652
ARG OHMYZSH_DIR=oh-my-zsh-pinned
RUN apk add --no-cache nodejs npm git zsh vim tmux jq curl less ripgrep fd ncurses \\
      build-base make perl xz python3 py3-pip postgresql17-client \\
      bash tar unzip docker-cli docker-cli-compose
RUN curl -fsSL --proto =https --tlsv1.2 \\
      https://registry.npmjs.org/chrome-devtools-mcp/-/chrome-devtools-mcp-1.14.0.tgz \\
      -o /tmp/chrome-devtools-mcp.tgz \\
 && printf '%s  /tmp/chrome-devtools-mcp.tgz\\n' \\
      'b0eec6626aa7be68d0d25f638aebf0d83c8fc62de70404c56f1bcd53c02b6a960e51713bf73e9f6e280ab836c9f3f8ec8bfe0e0373af1e51aaf379872f07a618' \\
      | sha512sum -c - \\
 && printf '%s  /tmp/chrome-devtools-mcp.tgz\\n' \\
      '6c2eb2bdfc4dd0ed762804fe08689b8dc217bb935a583e0237c9cc347cdecf8a' \\
      | sha256sum -c - \\
 && mkdir -p /opt/chrome-devtools-mcp \\
 && tar --no-same-owner --no-same-permissions -xzf /tmp/chrome-devtools-mcp.tgz \\
      --strip-components=1 -C /opt/chrome-devtools-mcp \\
 && rm -f /tmp/chrome-devtools-mcp.tgz \\
 && /usr/bin/python3 -IB -c 'import json, pathlib, subprocess; p = json.loads(pathlib.Path("/opt/chrome-devtools-mcp/package.json").read_text()); assert p["version"] == "1.14.0" and p["bin"]["chrome-devtools-mcp"] == "./out/Default/gen/src/bin/chrome-devtools-mcp.js" and not p.get("dependencies") and not p.get("optionalDependencies"); major, minor = (int(x) for x in subprocess.check_output(["node", "-v"], text=True).strip().lstrip("v").split(".")[:2]); assert (major == 20 and minor >= 19) or (major == 22 and minor >= 12) or major >= 23' \\
 && chmod 0755 /opt/chrome-devtools-mcp/out/Default/gen/src/bin/chrome-devtools-mcp.js \\
 && ln -s /opt/chrome-devtools-mcp/out/Default/gen/src/bin/chrome-devtools-mcp.js /usr/local/bin/chrome-devtools-mcp \\
 && /usr/local/bin/chrome-devtools-mcp --version
COPY ${OHMYZSH_DIR} /opt/oh-my-zsh
ARG OHMYZSH_FETCH_URL
ARG OHMYZSH_FETCH_COMMIT
ARG ZSH_VI_MODE_FETCH_URL
ARG ZSH_VI_MODE_FETCH_COMMIT
RUN set -eu; \\
    export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0; \\
    pinned_git() { git -c core.hooksPath=/dev/null -c protocol.allow=never -c protocol.https.allow=always "$@"; }; \\
    fetch_checkout() { \\
      url=$1; commit=$2; dest=$3; \\
      mkdir -p "${dest%/*}"; \\
      mkdir "$dest"; \\
      pinned_git init -q "$dest"; \\
      pinned_git -C "$dest" fetch -q --no-tags --depth 1 "$url" "$commit"; \\
      test "$(pinned_git -C "$dest" rev-parse --verify FETCH_HEAD)" = "$commit"; \\
      pinned_git -C "$dest" checkout -q --detach "$commit"; \\
      test "$(pinned_git -C "$dest" rev-parse --verify HEAD)" = "$commit"; \\
      rm -rf "$dest/.git"; \\
    }; \\
    if [ -n "${OHMYZSH_FETCH_COMMIT:-}" ]; then \\
      rmdir /opt/oh-my-zsh; \\
      fetch_checkout "$OHMYZSH_FETCH_URL" "$OHMYZSH_FETCH_COMMIT" /opt/oh-my-zsh; \\
    fi; \\
    if [ -n "${ZSH_VI_MODE_FETCH_COMMIT:-}" ]; then \\
      test ! -L /opt/oh-my-zsh/custom; \\
      test ! -L /opt/oh-my-zsh/custom/plugins; \\
      fetch_checkout "$ZSH_VI_MODE_FETCH_URL" "$ZSH_VI_MODE_FETCH_COMMIT" /opt/oh-my-zsh/custom/plugins/zsh-vi-mode; \\
    fi
COPY zshrc /opt/zsh/.zshrc
COPY gitconfig /etc/gitconfig
COPY gitignore_global /etc/gitignore_global
COPY bridge-open /usr/local/bin/bridge-open
COPY opencode-sandbox.json /etc/opencode/oc-sandbox.json
COPY oc-opencode-update.py /usr/local/bin/oc-opencode-update
COPY oc-opencode-run.py /usr/local/bin/oc-opencode-run
ENTRYPOINT ["python3", "-IB", "/usr/local/bin/oc-opencode-run"]
RUN chmod +x /usr/local/bin/bridge-open \\
 && ln -s bridge-open /usr/local/bin/code \\
 && ln -s bridge-open /usr/local/bin/bcompare
# PATH: default execution uses only the digest-pinned baked OpenCode binary; verified opt-in updates
# are loaded by oc-opencode-run via a kernel-sealed memfd.
# TAR_OPTIONS: skip ownership restore when extracting without CHOWN.
# OPENCODE_CONFIG: extra config (Chromium DevTools MCP) merged with your global and project configs.
ENV OC_SANDBOX=1 ZDOTDIR=/opt/zsh LANG=en_US.UTF-8 TAR_OPTIONS=--no-same-owner \\
    OPENCODE_CONFIG=/etc/opencode/oc-sandbox.json \\
    PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
"""

OPENCODE_SANDBOX_LOCAL_JSON = """\
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "chrome-devtools": {
      "type": "local",
      "command": ["/usr/local/bin/chrome-devtools-mcp",
                  "--browserUrl", "http://127.0.0.1:9222"]
    }
  }
}
"""

OPENCODE_SANDBOX_REMOTE_JSON = """\
{
  "$schema": "https://opencode.ai/config.json"
}
"""

CONTAINERFILE_CHROMIUM = """\
FROM registry.fedoraproject.org/fedora:45@sha256:e8f557c53f9cf21c1d1ee7a48630a1ab719ce43e3d3685b3c09ece33954eae8e
RUN dnf install -y chromium curl && dnf clean all
# Hide the "unsupported command-line flag: --no-sandbox" bar (the container is the sandbox here).
# This policy only affects that warning; it does not turn the Chromium sandbox back on.
RUN mkdir -p /etc/chromium/policies/managed \\
 && printf '{"CommandLineFlagSecurityWarningsEnabled": false}\\n' > /etc/chromium/policies/managed/oc.json
"""

CONTAINERFILE_RELAY = "FROM docker.io/library/python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89\n"

ZSHRC = """\
export ZSH=/opt/oh-my-zsh
ZSH_THEME="robbyrussell"
DISABLE_AUTO_UPDATE=true
ZSH_DISABLE_COMPFIX=true
plugins=(git zsh-vi-mode)        # system-clipboard omitted: no display in this container
HISTFILE=/root/.zsh_history; HISTSIZE=10000; SAVEHIST=10000
bindkey -v
source $ZSH/oh-my-zsh.sh
# make it obvious this is the sandbox (and which instance), not your host or distrobox
PROMPT="%B%F{red}[sandbox${OC_INSTANCE:+:$OC_INSTANCE}]%f%b $PROMPT"
"""

BRIDGE_OPEN_LOCAL = """\
#!/bin/sh
tool=$(basename "$0"); base=/sandbox/.bridge
[ -d "$base/requests" ] || { echo "$tool: $base/requests missing (is /sandbox mounted?)" >&2; exit 1; }
# copies of files from outside /sandbox (made below) are dropped after 7 days
find "$base/files" -mindepth 1 -maxdepth 1 -mtime +6 -exec rm -rf {} + 2>/dev/null
id=$(date +%s)-$$-$(od -An -N4 -tx1 /dev/urandom | tr -d ' ')
tmp="$base/tmp/$id"; printf '%s\\n' "$tool" > "$tmp"
for a in "$@"; do
  case "$a" in -*) continue;; esac
  p=$(realpath "$a" 2>/dev/null) || continue
  case "$p" in
    /sandbox/*) ;;
    *) mkdir -p "$base/files/$id"; cp -a "$p" "$base/files/$id/" 2>/dev/null || continue
       p="$base/files/$id/$(basename "$p")";;
  esac
  printf '%s\\n' "$p" >> "$tmp"
done
mv "$tmp" "$base/requests/$id.req"
"""

BRIDGE_OPEN_REMOTE = """\
#!/bin/sh
echo "host bridge disabled on remote sandbox" >&2
exit 1
"""

REMOTE_GITCONFIG = """\
[core]
\tautocrlf = input
\teditor = vim
\texcludesfile = /etc/gitignore_global
[init]
\tdefaultBranch = main
[http]
\tpostBuffer = 99999999
[merge]
\ttool = vimdiff
[mergetool]
\tkeepBackup = false
[worktree]
\tuseRelativePaths = true
"""

REMOTE_OHMYZSH_RECEIPT = (
    f"source=upstream-pinned\n"
    f"layout=physical-private-v2\n"
    f"ohmyzsh_url={OHMYZSH_URL}\n"
    f"ohmyzsh_commit={OHMYZSH_COMMIT}\n"
    f"zsh_vi_mode_url={ZSH_VI_MODE_URL}\n"
    f"zsh_vi_mode_commit={ZSH_VI_MODE_COMMIT}\n"
)

_FILE_AGENT = "Containerfile.agent"
_FILE_OPENCODE_JSON = "opencode-sandbox.json"
_FILE_RELAY = "Containerfile.relay"

LOCAL_TEMPLATES: Mapping[str, str] = {
    _FILE_AGENT: CONTAINERFILE_AGENT,
    _FILE_OPENCODE_JSON: OPENCODE_SANDBOX_LOCAL_JSON,
    "Containerfile.chromium": CONTAINERFILE_CHROMIUM,
    _FILE_RELAY: CONTAINERFILE_RELAY,
    "zshrc": ZSHRC,
    "bridge-open": BRIDGE_OPEN_LOCAL,
}

_AGENT_HASH_ORDER = (
    _FILE_AGENT,
    "oh-my-zsh-pinned.receipt",
    "zshrc",
    "gitconfig",
    "gitignore_global",
    "bridge-open",
    _FILE_OPENCODE_JSON,
    "oc-opencode-update.py",
    "oc-opencode-run.py",
)

_REMOTE_HELPER_FILES = ("oc-opencode-update.py", "oc-opencode-run.py")
MAX_HELPER_BYTES = 1 * 1024 * 1024
_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
_REG_OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


def emit_local_template(name: str) -> str:
    """Return the exact local template bytes as text for ``oc-sandbox``."""
    if name not in LOCAL_TEMPLATES:
        raise ValueError(f"unknown template: {name!r}")
    return LOCAL_TEMPLATES[name]


def _read_regular_in_dir(dir_fd: int, name: str) -> bytes:
    fd = os.open(name, _REG_OPEN_FLAGS, dir_fd=dir_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"not a regular file: {name}")
        if info.st_size > MAX_HELPER_BYTES:
            raise ValueError(f"helper exceeds size limit: {name}")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            data = handle.read(MAX_HELPER_BYTES + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > MAX_HELPER_BYTES:
        raise ValueError(f"helper exceeds size limit: {name}")
    return data


def remote_build_context(script_dir: Path) -> dict[str, bytes]:
    """Generate the remote agent and relay build context (no host bridge, no Chromium)."""
    files: dict[str, bytes] = {
        _FILE_AGENT: CONTAINERFILE_AGENT.encode("utf-8"),
        _FILE_RELAY: CONTAINERFILE_RELAY.encode("utf-8"),
        _FILE_OPENCODE_JSON: OPENCODE_SANDBOX_REMOTE_JSON.encode("utf-8"),
        "zshrc": ZSHRC.encode("utf-8"),
        "bridge-open": BRIDGE_OPEN_REMOTE.encode("utf-8"),
        "gitconfig": REMOTE_GITCONFIG.encode("utf-8"),
        "gitignore_global": b"",
        "oh-my-zsh-pinned.receipt": REMOTE_OHMYZSH_RECEIPT.encode("utf-8"),
    }
    root_fd = os.open(script_dir, _DIR_OPEN_FLAGS)
    try:
        for name in _REMOTE_HELPER_FILES:
            files[name] = _read_regular_in_dir(root_fd, name)
    finally:
        os.close(root_fd)
    return files


def remote_build_context_hashes(context: Mapping[str, bytes]) -> dict[str, str]:
    """Compute exact content hashes for remote agent and relay image builds."""
    agent_hasher = sha256()
    for name in _AGENT_HASH_ORDER:
        agent_hasher.update(context[name])
    return {
        "agent": agent_hasher.hexdigest(),
        "relay": sha256(context[_FILE_RELAY]).hexdigest(),
    }


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2 or args[0] != "emit":
        sys.stderr.write("usage: templates.py emit <name>\n")
        return 2
    try:
        content = emit_local_template(args[1])
    except ValueError as exc:
        sys.stderr.write(f"{exc}\n")
        return 2
    sys.stdout.buffer.write(content.encode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
