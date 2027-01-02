#!/usr/bin/env bash
# The Windows gate must create all four WSL special-file kinds and a
# whiteout and have Windows chkdsk grade the volume (#1196, #1586 ACCESS-11).
set -euo pipefail
cd "$(dirname "$0")/../.."
python3 - <<'PY'
import json
from pathlib import Path

name = "mac-format-mac-special-files-win-chkdsk"
matrix = json.loads(Path("test-matrix.json").read_text())
scenario = matrix["scenarios"].get(name)
assert scenario is not None, "the WSL special-file Windows scenario is missing"
recipe = scenario["recipe"]
assert [step["op"] for step in recipe] == [
    "init-image",
    "mac-format",
    "mac-create-special",
    "ship-to-vm",
    "win-chkdsk",
], recipe
assert recipe[2].get("parent") == "/"
assert recipe[-1] == {
    "op": "win-chkdsk",
    "modes": "readonly,/scan",
    "verdict_shape": "Clean",
    "keep_image": "false",
}
config = Path("fs-windows-test-harness.toml").read_text()
assert "[ops.mac-create-special]" in config, "mac-create-special is not wired into the harness"
assert "bash scripts/mac-create-special.sh" in config
ci = Path(".github/workflows/ci.yml").read_text()
assert f"bash scripts/run-matrix.sh {name} \\" in ci, "the Windows gate never runs the scenario"

# The script drives every kind through `rust-ntfs special` with the exact
# mode and device numbers the scenario's note promises.
work = Path("tmp/wsl-special-matrix")
work.mkdir(parents=True, exist_ok=True)
capture = work / "calls"
capture.write_text("")
fake = work / "fake"
fake.write_text(
    '#!/usr/bin/env bash\n'
    'printf "%s\\n" "$*" >> "$CAPTURE"\n'
)
fake.chmod(0o755)
import os, subprocess
env = dict(os.environ, CAPTURE=str(capture.resolve()))
subprocess.run(
    ["bash", "scripts/mac-create-special.sh", str(fake), "volume.img", "/"],
    check=True,
    env=env,
)
calls = capture.read_text().splitlines()
want = [
    "special volume.img / fifo fifo --mode 0640",
    "special volume.img / socket socket --mode 0660",
    "special volume.img / char-device character --mode 0600 --major 1 --minor 3",
    "special volume.img / block-device block --mode 0660 --major 8 --minor 1",
    "special volume.img / whiteout whiteout",
]
assert calls == want, (calls, want)
print("wsl-special-matrix: all checks passed")
PY
