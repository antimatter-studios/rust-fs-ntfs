#!/usr/bin/env bash
# The Linux guest uses the harness's QEMU engine and needs no box cache.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
failed=0
if git -C "$ROOT" grep -n -i -E 'vagrant|box-cache' -- .github chores.yml scripts fs-linux-test-harness.toml; then
    echo "FAIL: Linux guest CI still contains retired box setup" >&2
    failed=1
else
    status=$?
    [ "$status" -eq 1 ] || exit "$status"
fi

python3 - "$ROOT" <<'PY' || failed=1
import sys
from pathlib import Path

import yaml

workflow = yaml.safe_load((Path(sys.argv[1]) / ".github/workflows/ci.yml").read_text())
job = workflow["jobs"]["kernel"]
assert job.get("env", {}).get("FLTH_ENGINE", workflow.get("env", {}).get("FLTH_ENGINE")) == "qemu", (
    "kernel oracle CI must explicitly select the QEMU engine"
)
for step in job["steps"]:
    assert step.get("env", {}).get("FLTH_ENGINE", "qemu") == "qemu", (
        f"kernel step {step.get('name', step.get('uses'))} overrides the QEMU engine"
    )
PY
[ "$failed" -eq 0 ] || exit 1
echo "linux-harness-qemu: QEMU is explicit and retired box setup is absent"
