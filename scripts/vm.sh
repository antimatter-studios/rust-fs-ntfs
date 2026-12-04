#!/usr/bin/env bash
# vm.sh status|up|down|exec -- drive the Windows test VM: fs-windows-test-harness's
# persistent Windows guest under QEMU (KVM on Linux, HVF on Apple Silicon).
#
# Called by the chore vm:* tasks, which own WHEN each runs (`deps: [vm:up]`);
# this file owns HOW. Every command is the harness's scripts/local-vm.py, run
# in place from the sibling `chore siblings` keeps at HARNESS_REF. Nothing of
# it is copied here, so the harness can change how it runs the guest without
# this repository chasing it.
#
#   status   what the guest is doing, as local-vm.py reports it
#   up       start the guest if it is not running (a running one is reused,
#            with the same boot and disk), then wait until it answers SSH
#   down [--save]
#            shut down and discard this boot, or keep it as the reset point
#   exec -- COMMAND...
#            run COMMAND on this host with the guest's ssh and scp first on
#            PATH. Inside it, VM_HOST=fswth-local reaches the guest with its
#            own key and known_hosts. Only one NTFS command may use the
#            guest at a time because they share images and diagnostics.
#
# Settings come from .test-env (loaded by chore's dotenv, or by this script
# when run directly):
#   VM_STATE   the guest's state directory, when it is not the harness's
#              architecture-specific default under ~/.local/share/fs-windows-test-harness
#
# Setting the guest up: docs/qemu-vm.md in fs-windows-test-harness, then
# scripts/setup-windows-vm.sh through `vm.sh exec`.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HARNESS="$REPO/../fs-windows-test-harness"

if [ -z "${VM_STATE:-}" ] && [ -f "$REPO/.test-env" ]; then
    # Run directly rather than through chore: read the same file.
    while IFS= read -r line; do
        line="${line#export }"
        case "$line" in VM_STATE=*)
            val="${line#*=}"; val="${val#\"}"; val="${val%\"}"
            export "VM_STATE=$val" ;;
        esac
    done < "$REPO/.test-env"
fi

fail() { printf 'vm: %s\n' "$1" >&2; shift; for l in "$@"; do printf '    %s\n' "$l" >&2; done; exit 1; }

[ -f "$HARNESS/scripts/local-vm.py" ] ||
    fail "no scripts/local-vm.py in $HARNESS" "run \`chore siblings\` to check out fs-windows-test-harness at HARNESS_REF"

local_vm() {
    python3 "$HARNESS/scripts/local-vm.py" ${VM_STATE:+--state "$VM_STATE"} "$@"
}

# The harness now permits concurrent exec calls. NTFS commands share their
# guest workdir, where vm:clean removes every image. Keep the original
# per-guest exclusion and refuse shutdown while an NTFS command owns it.
local_vm_exclusive() {
    python3 -c '
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys

provider, state, *args = sys.argv[1:]
command = [sys.executable, provider]
if state:
    command.extend(["--state", state])
try:
    status = json.loads(subprocess.check_output([*command, "status"]))
except subprocess.CalledProcessError as error:
    sys.exit(error.returncode)

lock_path = Path(status["state"]) / "rust-fs-ntfs.lock"
try:
    lock_fd = os.open(lock_path, os.O_CREAT | os.O_WRONLY, 0o600)
    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    sys.exit("vm: another NTFS command owns this guest")
except OSError as error:
    sys.exit(f"vm: cannot lock this guest: {error}")
os.set_inheritable(lock_fd, True)
os.execv(command[0], [*command, *args])
' "$HARNESS/scripts/local-vm.py" "${VM_STATE:-}" "$@"
}

case "${1:-}" in
    status) local_vm status ;;
    # The guest answers SSH 23-33 s after a cold boot on a Pi (the harness's
    # validation reports), so ten minutes is a guest that is not coming up.
    up)     local_vm up && local_vm wait --timeout 600 ;;
    down)
        shift
        local_vm_exclusive down "$@" ;;
    exec)
        shift
        [ "${1:-}" = "--" ] && shift
        [ "$#" -gt 0 ] || fail "exec needs a command: vm.sh exec -- COMMAND..."
        local_vm_exclusive exec -- "$@" ;;
    *)      fail "usage: vm.sh status | up | down [--save] | exec -- COMMAND..." ;;
esac
