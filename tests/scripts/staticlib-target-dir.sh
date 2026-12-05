#!/usr/bin/env bash
# `chore staticlib` stages the library cargo actually built: from target/ by
# default, and from $CARGO_TARGET_DIR when that is set (#1403 INFRA-08, #1282).
#
# Runs the task's real commands from chores.yml, in order, with stub `cargo`
# and `rustup` on PATH, in a scratch copy of the layout (repo + ../rust-fs-core).
# Controls: a stale library left in the default target/ must not be staged when
# the override is set, and a build that produces nothing must fail the task.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

python3 - "$REPO/chores.yml" "$WORK/cmds.sh" <<'PY'
import sys
import yaml

with open(sys.argv[1], encoding="utf-8") as source:
    doc = yaml.safe_load(source)
task = doc["tasks"]["staticlib"]
values = dict(doc.get("vars", {}))
values.update(task.get("vars", {}))
lines = []
for cmd in task["cmds"]:
    for name, value in values.items():
        cmd = cmd.replace("{{." + name + "}}", str(value))
    if "{{" in cmd:
        raise SystemExit(f"FAIL unrendered template in staticlib command: {cmd}")
    lines.append(cmd)
with open(sys.argv[2], "w", encoding="utf-8") as out:
    out.write("set -e\n" + "\n".join(lines) + "\n")
PY

mkdir -p "$WORK/bin" "$WORK/rust-fs-core/include"
echo '/* fs_core */' > "$WORK/rust-fs-core/include/fs_core.h"
printf '#!/bin/sh\nexit 0\n' > "$WORK/bin/rustup"
# The stub builds what cargo would: lib<name>.a under the target directory
# cargo uses, which is $CARGO_TARGET_DIR when set and target/ otherwise.
cat > "$WORK/bin/cargo" <<'SH'
#!/bin/sh
[ -n "${STUB_BUILDS_NOTHING:-}" ] && exit 0
triple=""
while [ $# -gt 0 ]; do
    [ "$1" = "--target" ] && triple="$2"
    shift
done
dir="${CARGO_TARGET_DIR:-target}/$triple/release"
mkdir -p "$dir"
echo "built in ${CARGO_TARGET_DIR:-target}" > "$dir/libfs_ntfs.a"
SH
chmod +x "$WORK/bin/rustup" "$WORK/bin/cargo"

fresh_repo() {
    rm -rf "$WORK/repo"
    mkdir -p "$WORK/repo/include"
    echo '/* fs_ntfs */' > "$WORK/repo/include/fs_ntfs.h"
}

run_task() {
    (cd "$WORK/repo" && PATH="$WORK/bin:$PATH" sh "$WORK/cmds.sh") >"$WORK/out.log" 2>&1
}

fail() { echo "FAIL $*"; cat "$WORK/out.log" 2>/dev/null || true; exit 1; }

# 1. Default: staged from target/.
fresh_repo
unset CARGO_TARGET_DIR
run_task || fail "staticlib failed with the default target directory"
[ "$(cat "$WORK/repo/dist/libfs_ntfs.a")" = "built in target" ] \
    || fail "default: staged library is not the one built in target/"
[ -f "$WORK/repo/dist/include/fs_ntfs.h" ] && [ -f "$WORK/repo/dist/include/fs_core.h" ] \
    || fail "default: headers were not staged"
echo "ok default target directory"

# 2. Override, with a stale library in the default target/ as a decoy.
fresh_repo
mkdir -p "$WORK/repo/target/aarch64-apple-darwin/release"
echo stale > "$WORK/repo/target/aarch64-apple-darwin/release/libfs_ntfs.a"
CARGO_TARGET_DIR="$WORK/override" run_task \
    || fail "staticlib failed with CARGO_TARGET_DIR set"
[ "$(cat "$WORK/repo/dist/libfs_ntfs.a")" = "built in $WORK/override" ] \
    || fail "override: staged '$(cat "$WORK/repo/dist/libfs_ntfs.a")', not the library built in CARGO_TARGET_DIR"
echo "ok CARGO_TARGET_DIR override, stale default ignored"

# 3. A build that produces nothing fails the task.
fresh_repo
if STUB_BUILDS_NOTHING=1 CARGO_TARGET_DIR="$WORK/empty" run_task; then
    fail "missing artifact: staticlib succeeded with no library built"
fi
echo "ok missing artifact fails"

echo "staticlib-target-dir: all checks passed"
