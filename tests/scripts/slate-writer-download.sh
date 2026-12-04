#!/usr/bin/env bash
# Exercise the exact Windows workflow preflight with a partial artifact.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
python3 - "$root/.github/workflows/slate-oracle.yml" <<'PY'
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import yaml

steps = yaml.safe_load(Path(sys.argv[1]).read_text())["jobs"]["windows-cases"]["steps"]
download = next(i for i, step in enumerate(steps) if step.get("uses", "").startswith("actions/download-artifact@"))
preflight = steps[download + 1]
assert preflight.get("name") == "Check the Slate writer artifact", preflight
assert preflight["shell"] == "bash"
assert "if" not in preflight

with tempfile.TemporaryDirectory() as work:
    artifact = Path(work) / steps[download]["with"]["path"] / "slate-writer"
    (artifact / "images").mkdir(parents=True)
    (artifact / "lab-source").mkdir()
    case = "cli-write-at-win-verify-chkdsk"
    image = artifact / "images" / f"{case}.img"
    lab = artifact / "lab-source" / "slate-write-lab-source.img"
    receipt = lab.with_suffix(".img.json")
    (artifact / "captures.tsv").write_text(
        f"case\tscenario\timage\tsha256\n{case}\t{case}\t{image.name}\t{'a' * 64}\n"
    )
    lab.write_bytes(b"prepared")
    receipt.write_text("{}")

    env = {**os.environ, "WRITER_ARTIFACT": "slate-writer-cases-test"}
    def run():
        return subprocess.run(
            ["bash", "-e", "-o", "pipefail", "-c", preflight["run"]],
            cwd=work, env=env, text=True, capture_output=True,
        )

    result = run()
    assert result.returncode != 0, "accepted a missing writer image"
    assert case in result.stderr and image.name in result.stderr, result.stderr

    image.touch()
    result = run()
    assert result.returncode != 0, "accepted an empty writer image"
    assert case in result.stderr and image.name in result.stderr, result.stderr

    image.write_bytes(b"captured")
    result = run()
    assert result.returncode == 0, result.stderr

    receipt.unlink()
    result = run()
    assert result.returncode != 0, "accepted a missing lab receipt"
    assert case in result.stderr and receipt.name in result.stderr, result.stderr
PY
echo 'slate-writer-download.sh: all checks passed'
