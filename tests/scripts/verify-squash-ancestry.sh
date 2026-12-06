#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
cd "$scratch"
git init -q
git config user.name 'Fixture'
git config user.email fixture@example.invalid

git commit -qm base --allow-empty
base=$(git rev-parse HEAD)
printf 'lower\n' > lower
git add lower
git commit -qm lower
lower=$(git rev-parse HEAD)
printf 'upper\n' > upper
git add upper
git commit -qm upper
upper=$(git rev-parse HEAD)

git checkout -q --detach "$base"
git merge -q --squash "$lower" >/dev/null
git commit -qm 'squash lower'
squash=$(git rev-parse HEAD)
git commit -qm 'advance main' --allow-empty
main=$(git rev-parse HEAD)

verify() {
    bash "$root/scripts/verify-squash-ancestry.sh" "$@"
}

if ! verify "$base" "$lower" "$upper" "$squash" "$main"; then
    echo 'expected the exact squash to be accepted' >&2
    exit 1
fi

reject() {
    local expected=$1 output
    shift
    if output=$(verify "$@" 2>&1) || [[ "$output" != *"$expected"* ]]; then
        printf 'expected refusal containing %s, got %s\n' "$expected" "$output" >&2
        exit 1
    fi
}

reject 'trees differ' "$base" "$upper" "$upper" "$squash" "$main"
reject 'not an ancestor of the upper head' "$base" "$lower" "$main" "$squash" "$main"
reject 'not an ancestor of main' "$base" "$lower" "$upper" "$squash" "$base"
reject 'does not have the recorded base as its sole parent' "$lower" "$upper" "$upper" "$squash" "$main"

echo 'verify-squash-ancestry: 5 cases passed'
