#!/usr/bin/env bash
# Edit the stored security descriptor of `path` on `image` through
# descriptor_edit::plan_io / write_io, and write `{image}.manifest` for
# Windows to recheck through GetFileSecurityW and Get-FileHash (#1586,
# ACCESS-04).
#
# The edit protects the DACL, sets the group to LOCAL SYSTEM (S-1-5-18),
# and inserts at index 0 a deny ACE for Everyone (S-1-1-0) refusing
# FILE_WRITE_DATA (0x2). The edited descriptor is added to $Secure and the
# file's security id points at it.
set -euo pipefail

binary=$1
image=$2
path=$3

# Git Bash must not turn an NTFS path like /f into C:/Program Files/Git/f.
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'
out="$("$binary" security-edit "$image" "$path" \
    --dacl-protected true \
    --group S-1-5-18 \
    --insert-ace 0:deny:0:2:S-1-1-0)"

after="$(printf '%s\n' "$out" | sed -n 's/^after //p')"
[[ "$after" =~ ^[0-9a-f]+$ ]] || {
    echo "mac-edit-security: $binary security-edit reported no after descriptor: $out" >&2
    exit 1
}

# `kept` is the four bytes mac-write wrote to /f; its SHA-256 is
# 79f076ab...ca8c96. The manifest line makes Windows read the file data
# back with Get-FileHash after the descriptor edit.
manifest="${image}.manifest"
printf 'file\t%s\t4\t%s\n' "$path" 79f076abdd19a752db7267bfff2f9022161d120dea919fdaca2ffdfc24ca8c96 >"$manifest"
printf 'descriptor\t%s\t%s\n' "$path" "$after" >>"$manifest"
