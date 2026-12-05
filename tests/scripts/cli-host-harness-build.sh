#!/usr/bin/env bash
# test:cli:host builds the harness first, and its floor is the cli group's
# exact size, so a receipt of fewer passing cases than the group holds --
# an earlier, smaller floor -- cannot stand in for the full one (#1403
# INFRA-02). The object ID, timestamp and security id cases must be in it.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
python3 - "$REPO/chores.yml" "$REPO/fs-windows-test-harness.toml" <<'PY'
import re
import sys
import tomllib
import yaml

with open(sys.argv[1], encoding="utf-8") as source:
    task = yaml.safe_load(source)["tasks"]["test:cli:host"]
with open(sys.argv[2], "rb") as source:
    group = tomllib.load(source)["groups"]["cli"]

dependencies = task.get("deps", [])
if "build:cli" not in dependencies:
    raise SystemExit("FAIL test:cli:host must build the rust-ntfs harness through build:cli")

for case in ("cli-objid-win-verify-chkdsk", "cli-times-win-verify-chkdsk",
             "cli-windows-1-security-id-win-verify-chkdsk"):
    if case not in group:
        raise SystemExit(f"FAIL the cli group lost {case}")

command = " ".join(str(c) for c in task.get("cmds", []))
floors = re.findall(r"--floor\s+(\d+)", command)
if floors != [str(len(group))]:
    raise SystemExit(f"FAIL test:cli:host floor is {floors or 'missing'}, but the cli group "
                     f"holds {len(group)} cases: the floor must be the group's exact size")
print(f"cli-host-harness-build: the host tier builds the harness and needs all {len(group)} cli cases")
PY
