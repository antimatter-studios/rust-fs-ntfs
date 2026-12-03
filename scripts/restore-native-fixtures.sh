#!/usr/bin/env bash
# Restore the current run's Windows-authored fixture ZIP directly into sparse files.
set -euo pipefail

name=ntfs-windows-native-read-fixtures
archive="$(mktemp "${RUNNER_TEMP:?}/ntfs-fixtures.XXXXXX")"
trap 'rm -f -- "$archive"' EXIT
api="${GITHUB_API_URL:?}/repos/${GITHUB_REPOSITORY:?}/actions"
request=(curl --fail --silent --show-error --retry 5
    -H "Authorization: Bearer ${GH_TOKEN:?}"
    -H 'Accept: application/vnd.github+json')

artifacts="$("${request[@]}" "$api/runs/${GITHUB_RUN_ID:?}/artifacts?name=$name")"
artifact="$(jq -er --arg name "$name" '
    [.artifacts[] | select(.name == $name and .expired == false)] |
    if length == 1 then .[0] else error("expected one live fixture artifact") end |
    [.id, .digest] |
    @tsv
' <<< "$artifacts")"
IFS=$'\t' read -r id digest <<< "$artifact"
if [[ ! "$id" =~ ^[0-9]+$ || ! "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    echo "fixture artifact $name has an invalid ID or SHA-256 digest" >&2
    exit 1
fi
"${request[@]}" --location --output "$archive" "$api/artifacts/$id/zip"
printf '%s  %s\n' "${digest#sha256:}" "$archive" | sha256sum --check
python3 scripts/unpack-native-fixtures.py "$archive" test-disks
