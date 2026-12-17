#!/usr/bin/env bash
set -euo pipefail

# Proposed protected DB anchor: db932fce2b5f72f056ce2c87fe5fbad369098649 (tree daee747f276be14354eec3e41536395d9445fb93).
# Held strictly until independent S/G amendment+source CLEAR and separate queue operating allocation.
fail_fixed() {
    printf 'prepare_error: %s\n' "$1" >&2
    exit "$2"
}

if [[ $# != 1 || $1 != /* ]]; then
    fail_fixed invalid_args 2
fi

source_repo=$1
revision=db932fce2b5f72f056ce2c87fe5fbad369098649
expected_tree=daee747f276be14354eec3e41536395d9445fb93
remote=https://github.com/gorban/opencode-sandbox.git

export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0
mkdir -m 0700 -- "$source_repo" 2>/dev/null || fail_fixed mkdir_failed 1
/usr/bin/git -c core.hooksPath=/dev/null init --quiet "$source_repo" >/dev/null 2>&1 || fail_fixed git_init_failed 1
/usr/bin/git -C "$source_repo" -c credential.helper= \
    -c core.hooksPath=/dev/null fetch --quiet --no-tags --depth=1 "$remote" "$revision" >/dev/null 2>&1 || fail_fixed git_fetch_failed 1
got_rev=$(/usr/bin/git -C "$source_repo" rev-parse FETCH_HEAD 2>/dev/null || true)
[[ "$got_rev" == "$revision" ]] || fail_fixed commit_mismatch 1
got_tree=$(/usr/bin/git -C "$source_repo" rev-parse 'FETCH_HEAD^{tree}' 2>/dev/null || true)
[[ "$got_tree" == "$expected_tree" ]] || fail_fixed tree_mismatch 1
/usr/bin/git -C "$source_repo" -c core.hooksPath=/dev/null checkout --quiet --detach "$revision" >/dev/null 2>&1 || fail_fixed checkout_failed 1
dirty=$(/usr/bin/git -C "$source_repo" status --porcelain --untracked-files=all 2>/dev/null || printf 'error')
[[ -z "$dirty" ]] || fail_fixed dirty_worktree 1
