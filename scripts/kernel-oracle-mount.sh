#!/usr/bin/env bash
# Run one ntfs3 mount on the disposable guest's local disk.
set -euo pipefail

[[ "${FLTH_GUEST:-}" == 1 ]] || { echo "kernel oracle requires its guest" >&2; exit 1; }
image="$(realpath -e -- "${1:?image path required}")"
options="${2:?mount mode required}"
command="${3:?oracle command required}"
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
if [[ "$image" != "$repo"/test-disks/* || ! -f "$image" ]]; then
    echo "kernel oracle image must be a regular file under $repo/test-disks: $image" >&2
    exit 1
fi

case "$options" in
    ro) loop_options=(--read-only) ;;
    rw) loop_options=() ;;
    *) echo "kernel oracle mount mode must be ro or rw: $options" >&2; exit 1 ;;
esac
scratch=/var/tmp
if [[ "$(realpath -e -- "$scratch")" != "$scratch" ]]; then
    echo "kernel oracle scratch must resolve to $scratch" >&2
    exit 1
fi
case "$(findmnt -n -o FSTYPE --target "$scratch")" in
    ext4 | xfs | btrfs) ;;
    *) echo "kernel oracle scratch requires a guest-local disk filesystem" >&2; exit 1 ;;
esac

work=""
loop=""
stop_status=0
check_signal() {
    if (( stop_status != 0 )); then
        exit "$stop_status"
    fi
}
cleanup() {
    local status=$?
    trap - EXIT
    trap '' HUP INT TERM
    if [[ -n "$work" ]]; then
        if mountpoint -q "$work/mnt" && ! umount "$work/mnt"; then
            echo "kernel oracle could not unmount $work/mnt; scratch retained at $work" >&2
            exit 1
        fi
        if [[ -n "$loop" ]] && ! losetup -d "$loop"; then
            echo "kernel oracle could not detach $loop; scratch retained at $work" >&2
            exit 1
        fi
        rm -rf -- "$work"
    fi
    exit "$status"
}
trap cleanup EXIT
# Let resource assignments finish before reacting to a signal. Cleanup
# needs the directory and loop names even if the signal arrived mid-command.
trap 'stop_status=129' HUP
trap 'stop_status=130' INT
trap 'stop_status=143' TERM
work="$(mktemp -d "$scratch/ntfs3-oracle.XXXXXX")"
check_signal
mnt="$work/mnt"
mkdir "$mnt"
cp --reflink=auto --sparse=always -- "$image" "$work/image"
check_signal

modprobe ntfs3
marker="kernel-oracle-mount-$(basename "$work")"
printf '%s\n' "$marker" | tee /dev/kmsg >/dev/null
loop="$(losetup --find --show "${loop_options[@]}" "$work/image")"
check_signal
mount -t ntfs3 -o "$options" "$loop" "$mnt"
check_signal
(cd "$mnt" && MNT="$mnt" bash -euo pipefail -c "$command")
umount "$mnt"
losetup -d "$loop"
loop=""
check_signal
if [[ "$options" == rw ]]; then
    cp --reflink=auto --sparse=always -- "$work/image" "$image"
fi
check_signal
dmesg | sed -n "/$marker/,\$p" | sed 1d | grep -i ntfs3 | sed 's/^\[[^]]*\] *//; s/^/dmesg\t\t/' || true
