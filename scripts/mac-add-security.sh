#!/usr/bin/env bash
# Make `count` files `s0000`.. under `parent` and give each its own security
# descriptor through `rust-ntfs security-id <image> <path> sd:<hex>`, so this
# crate appends that many entries to $Secure:$SDS and its mirror and indexes
# each in $SII and $SDH (#1586, ACCESS-02). One more file, `dup`, takes the
# first file's descriptor again, which must reuse its id and add nothing.
#
# Each descriptor is self-relative: owner S-1-5-21-1586-2-3-(1000+i), group
# BUILTIN\Administrators, and a DACL granting the owner full control.
set -euo pipefail

binary=$1
image=$2
parent=$3
count=$4

[[ $count =~ ^[0-9]+$ ]] || { echo "count must be a nonnegative integer" >&2; exit 2; }

le16() { printf '%02x%02x' $(($1 & 255)) $((($1 >> 8) & 255)); }
le32() { printf '%02x%02x%02x%02x' $(($1 & 255)) $((($1 >> 8) & 255)) $((($1 >> 16) & 255)) $((($1 >> 24) & 255)); }
owner_sid() { printf '0105000000000005%s%s%s%s%s' "$(le32 21)" "$(le32 1586)" "$(le32 2)" "$(le32 3)" "$(le32 $((1000 + $1)))"; }
descriptor() {
    local owner group ace acl
    owner=$(owner_sid "$1")                                  # 28 bytes, at 20
    group="01020000000000052000000020020000"                 # 16 bytes, at 48
    ace="0000$(le16 36)$(le32 0x1F01FF)$owner"               # 36 bytes
    acl="0200$(le16 44)$(le16 1)0000$ace"                    # 44 bytes, at 64
    printf '01000480%s%s%s%s%s%s%s' "$(le32 20)" "$(le32 48)" "$(le32 0)" "$(le32 64)" "$owner" "$group" "$acl"
}

parent=${parent%/}
for ((i = 0; i < count; i++)); do
    printf -v name 's%04d' "$i"
    # Git Bash must not turn the volume path into C:/Program Files/Git/...
    MSYS_NO_PATHCONV=1 "$binary" touch "$image" "${parent:-/}" "$name" >/dev/null
    MSYS_NO_PATHCONV=1 "$binary" security-id "$image" "$parent/$name" "sd:$(descriptor "$i")"
done
if ((count > 0)); then
    MSYS_NO_PATHCONV=1 "$binary" touch "$image" "${parent:-/}" dup >/dev/null
    MSYS_NO_PATHCONV=1 "$binary" security-id "$image" "$parent/dup" "sd:$(descriptor 0)"
fi
