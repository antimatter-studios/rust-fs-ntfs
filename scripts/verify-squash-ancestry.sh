#!/usr/bin/env bash
# Verify the recorded inputs to a squash before replaying an upper layer.
set -euo pipefail

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

[[ $# -eq 5 ]] || fail "Usage: $0 OLD_BASE LOWER_HEAD UPPER_HEAD SQUASH MAIN"
base=$(git rev-parse --verify --end-of-options "$1^{commit}")
lower=$(git rev-parse --verify --end-of-options "$2^{commit}")
upper=$(git rev-parse --verify --end-of-options "$3^{commit}")
squash=$(git rev-parse --verify --end-of-options "$4^{commit}")
main=$(git rev-parse --verify --end-of-options "$5^{commit}")

git merge-base --is-ancestor "$base" "$lower" ||
    fail 'The recorded base is not an ancestor of the lower head'
git merge-base --is-ancestor "$lower" "$upper" ||
    fail 'The lower head is not an ancestor of the upper head'
git merge-base --is-ancestor "$squash" "$main" ||
    fail 'The squash is not an ancestor of main'
[[ $(git show -s --format=%P "$squash") == "$base" ]] ||
    fail 'The squash does not have the recorded base as its sole parent'
lower_tree=$(git rev-parse "$lower^{tree}")
squash_tree=$(git rev-parse "$squash^{tree}")
[[ "$lower_tree" == "$squash_tree" ]] || fail 'The lower head and squash trees differ'

printf 'Verified squash %s with tree %s\n' "$squash" "$squash_tree"
