#!/usr/bin/env bash
# Catch a test source left out of the combined binary or Cargo's target list.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
python3 - "$root" <<'PY'
import collections
import pathlib
import re
import sys
import tomllib

root = pathlib.Path(sys.argv[1])
manifest = tomllib.loads((root / "Cargo.toml").read_text())
assert manifest["package"]["autotests"] is False
tests = root / "tests"
modules = re.findall(r"^mod (\w+);$", (tests / "main.rs").read_text(), re.M)
modules.remove("common")
registered = collections.Counter(modules + [target["name"] for target in manifest["test"]])
sources = collections.Counter(path.stem for path in tests.glob("*.rs"))
assert registered == sources, (
    f"unregistered integration tests: {dict(sources - registered)}; "
    f"extra registrations: {dict(registered - sources)}"
)
print(f"integration targets: {sum(sources.values()) - 1} test sources registered once")
PY
