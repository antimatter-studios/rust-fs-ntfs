#!/usr/bin/env bash
# Exercise the real sibling tasks against an upstream that serves refs but
# refuses a direct request for an unadvertised commit (rust-fs-core#628).
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
sandbox="$(mktemp -d)"
trap 'rm -rf "$sandbox"' EXIT
export GIT_CONFIG_GLOBAL="$sandbox/gitconfig" GIT_CONFIG_NOSYSTEM=1
unset LINUX_HARNESS_SHA
git config --global user.name test
git config --global user.email test@example.invalid
git config --global init.defaultBranch main
git config --global protocol.version 0
git config --global advice.detachedHead false

origin="$sandbox/origin"
git init -q "$origin"
git -C "$origin" commit -q --allow-empty -m older
older="$(git -C "$origin" rev-parse HEAD)"
git -C "$origin" commit -q --allow-empty -m tagged
tagged="$(git -C "$origin" rev-parse HEAD)"
git -C "$origin" tag v1
git -C "$origin" tag -a -m latest latest
git -C "$origin" switch -qc side "$older"
git -C "$origin" commit -q --allow-empty -m unrelated
unrelated="$(git -C "$origin" rev-parse HEAD)"
git -C "$origin" switch -q main
git -C "$origin" config uploadpack.allowReachableSHA1InWant false
git -C "$origin" config uploadpack.allowAnySHA1InWant false
git -C "$origin" config uploadpack.allowTipSHA1InWant false

git init -q "$sandbox/probe"
if git -C "$sandbox/probe" fetch --quiet "file://$origin" "$older" >"$sandbox/probe.log" 2>&1 ||
   ! grep -Eq 'unadvertised object|not our ref' "$sandbox/probe.log"; then
    echo "FAIL the upstream must refuse the unadvertised commit by ID" >&2
    cat "$sandbox/probe.log" >&2
    exit 1
fi

task_body() {
    awk -v task="  $1:" '
        $0 == task { found = 1; next }
        found && /^  [a-z][a-z:_-]*:$/ { exit }
        found && /^      - \|$/ { inside = 1; next }
        found && inside { sub(/^        /, ""); print }
    ' "$repo/chores.yml" |
        sed -E "s#https://[^ ]+\.git#file://$origin#g; s#\{\{\.LINUX_HARNESS_REF\}\}#latest#g; s#\{\{\.[A-Z_]+_REF\}\}#v1#g"
}

sync="$(task_body siblings)"
check="$(task_body siblings:check)"
[[ -n "$sync" && -n "$check" && "$sync$check" != *'{{'* ]]

root="$sandbox/root"
checkout="$root/ntfs"
harness="$root/fs-linux-test-harness"
git init -q "$checkout"
git -C "$checkout" commit -q --allow-empty -m ntfs
git -C "$checkout" worktree add -q --detach "$sandbox/worktrees/ntfs"

failures=0
fail() {
    printf 'FAIL %s\n' "$*" >&2
    failures=$((failures + 1))
}

run() { (cd "$1" && LINUX_HARNESS_SHA="$2" bash -c "$3") 2>&1; }

if ! out="$(run "$checkout" "$older" "$sync")" ||
   [[ "$(git -C "$harness" rev-parse HEAD 2>/dev/null)" != "$older" ]]; then
    fail "a fresh harness must check out the requested ancestor $older through refs/tags/latest: $out"
fi

if out="$(run "$checkout" "$unrelated" "$sync")" ||
   [[ "$out" != *"$unrelated"* || "$out" != *"$tagged"* ]]; then
    fail "an unrelated pin must fail naming $unrelated and $tagged: $out"
elif [[ "$(git -C "$harness" rev-parse HEAD)" != "$older" ]]; then
    fail "rejecting an unrelated pin must leave the harness on $older"
fi

if ! out="$(run "$sandbox/worktrees/ntfs" "$older" "$sync")" ||
   ! out="$(run "$sandbox/worktrees/ntfs" "$older" "$check")" ||
   [[ -e "$sandbox/worktrees/fs-linux-test-harness" ]]; then
    fail "a linked worktree must sync and check the same siblings as the main checkout: $out"
fi
if out="$(run "$checkout" "$tagged" "$check")"; then
    fail "siblings:check must fail when HEAD differs from the requested pin: $out"
fi

if [[ "$failures" -ne 0 ]]; then
    exit 1
fi
echo "PASS the harness sibling follows the named tag, checks the pin and shares the main checkout's sibling root"
