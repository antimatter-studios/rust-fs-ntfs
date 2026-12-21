#!/usr/bin/env bash
# Give `path` on `image` a new owner SID through
# descriptor_edit::plan_io / write_io (`rust-ntfs security-edit --owner`),
# so the file's quota charge moves to the new owner's `$O`/`$Q` entries
# (#1586, ACCESS-06).
#
# The new owner is NETWORK SERVICE (S-1-5-20), which a volume Windows
# formatted and tracked quotas on does not map yet.
set -euo pipefail

binary=$1
image=$2
path=$3

# Git Bash must not turn an NTFS path like /f into C:/Program Files/Git/f.
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'
out="$("$binary" security-edit "$image" "$path" --owner S-1-5-20)"

after="$(printf '%s\n' "$out" | sed -n 's/^after //p')"
[[ "$after" =~ ^[0-9a-f]+$ ]] || {
    echo "mac-security-edit-owner: $binary security-edit reported no after descriptor: $out" >&2
    exit 1
}
# S-1-5-20 in its on-disk SID bytes: revision 1, one sub-authority,
# identifier authority 5, sub-authority 20.
sid_hex="010100000000000514000000"
[[ "$after" == *"$sid_hex"* ]] || {
    echo "mac-security-edit-owner: $path's edited descriptor does not carry S-1-5-20: $out" >&2
    exit 1
}
