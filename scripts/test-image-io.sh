# shellcheck shell=bash
# Disk-backed image helpers for the shell tests.
copy_image() {
    case "$OSTYPE" in
        linux*) cp --reflink=auto --sparse=always -- "$1" "$2" ;;
        *) cp -- "$1" "$2" ;;
    esac
}

unpack_image() {
    case "$OSTYPE" in
        linux*) (set -o pipefail; gzip -dc -- "$1" | dd of="$2" bs=4096 iflag=fullblock conv=sparse status=none) ;;
        *) gzip -dc -- "$1" >"$2" ;;
    esac
}
