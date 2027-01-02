#!/usr/bin/env bash
# Create the four WSL special-file kinds and a whiteout under `parent`
# through `rust-ntfs special`, so Windows chkdsk can grade a volume
# holding all of them (#1196, #1586 ACCESS-11).
#
# The FIFO, socket, character device 1:3, block device 8:1 and whiteout
# (character device 0:0) each carry its WSL reparse tag, explicit $LXMOD
# mode and, for a device, its 4-byte $LXDEV device number.
set -euo pipefail

binary=$1
image=$2
parent=$3

# Git Bash must not turn an NTFS path like /fifo into C:/Program Files/Git/fifo.
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'
"$binary" special "$image" "$parent" fifo fifo --mode 0640
"$binary" special "$image" "$parent" socket socket --mode 0660
"$binary" special "$image" "$parent" char-device character --mode 0600 --major 1 --minor 3
"$binary" special "$image" "$parent" block-device block --mode 0660 --major 8 --minor 1
"$binary" special "$image" "$parent" whiteout whiteout
