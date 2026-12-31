#!/usr/bin/env bash
# A release is created as a draft with its crate, and published by release-cli
# only once every tool is attached (rust-fs-core#674, #675).
#
# release-cli's attach job is the last writer: it expects a caller that attaches
# its .crate to create the release with `gh release create --draft` and pass
# `crate: true`, so the release stays a draft until core has verified every
# asset and only then becomes public/latest. The publish job must also be a
# `needs:` of the `cli` job, so the crate is attached before release-cli runs.
#
# The publish job's own step is run against a stand-in `gh`, not only scanned:
# it must create a draft when no release exists, reuse the release on a re-run,
# and upload the packaged crate.
#
#   bash tests/scripts/test-release-is-created-as-a-draft.sh
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORKFLOW="$REPO/.github/workflows/release.yml"

fail() { echo "FAIL  $*" >&2; exit 1; }

command -v python3 >/dev/null 2>&1 || fail "python3 is required"
python3 -c 'import yaml' 2>/dev/null ||
    fail "the python3 yaml module is required (pip install pyyaml)"

SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT HUP INT TERM
mkdir -p "$SANDBOX/bin" "$SANDBOX/target/package"
: > "$SANDBOX/target/package/rust-fs-ntfs-1.2.3.crate"

cat > "$SANDBOX/bin/gh" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$GH_LOG"
case "$1 $2" in
    "release view") exit "${GH_VIEW_STATUS:-0}" ;;
    "release edit"|"release create"|"release upload") exit 0 ;;
    *) echo "stand-in gh: unknown command: $*" >&2; exit 1 ;;
esac
EOF
chmod +x "$SANDBOX/bin/gh"

python3 - "$WORKFLOW" "$SANDBOX" <<'PY' || fail "release.yml does not create its release as a draft with its crate"
import os, re, sys, yaml

workflow, out = sys.argv[1:]
source = open(workflow).read()
doc = yaml.safe_load(source) or {}
jobs = doc.get("jobs") or {}

def need(condition, message):
    if not condition:
        sys.exit(message)

cli = jobs.get("cli") or {}
with_inputs = cli.get("with") or {}
need(with_inputs.get("crate") is True,
     "release jobs.cli must pass `crate: true`: release-cli must refuse to publish without the .crate")

needs = cli.get("needs") or []
if isinstance(needs, str):
    needs = [needs]
need("crates-publish" in needs,
     "release jobs.cli must need `crates-publish` so the .crate exists before release-cli publishes")

pin = re.search(
    r"uses:\s*antimatter-studios/rust-fs-core/\.github/workflows/release-cli\.yml"
    r"@([0-9a-f]{40})\s+#\s*v(\d+)\.(\d+)\.(\d+)", source)
need(pin is not None,
     "release jobs.cli must pin release-cli by a full commit SHA with its `# vX.Y.Z` core release tag")
version = tuple(int(part) for part in pin.groups()[1:])
need(version >= (0, 8, 0),
     f"release jobs.cli pins release-cli v{'.'.join(map(str, version))}, older than v0.8.0 that carries the `crate` input")

publish = jobs.get("crates-publish") or {}
perms = publish.get("permissions") or {}
need(perms.get("contents") == "write",
     "release jobs.crates-publish must hold `contents: write` to create the draft and upload the .crate")

steps = publish.get("steps") or []
attest = [i for i, s in enumerate(steps)
          if str(s.get("uses", "")).startswith("actions/attest-build-provenance@")]
creates = [i for i, s in enumerate(steps)
           if "gh release create" in str(s.get("run", ""))]
need(len(creates) == 1, f"release jobs.crates-publish must have one step that creates the release, found {len(creates)}")
need(attest and min(attest) < creates[0],
     "release jobs.crates-publish must attest the crate before attaching it to the release")
run = steps[creates[0]]["run"]
need("--draft" in run,
     "release jobs.crates-publish must create the GitHub release with `--draft`")
need("gh release upload" in run and "target/package/*.crate" in run,
     "release jobs.crates-publish must upload `target/package/*.crate` to the release")

open(os.path.join(out, "step.sh"), "w").write(run)
PY

run_step() {
    local expected="$1" log="$2"
    : > "$log"
    (
        cd "$SANDBOX" &&
        PATH="$SANDBOX/bin:$PATH" \
        GH_LOG="$log" \
        GH_VIEW_STATUS="$expected" \
        GH_TOKEN=stand-in \
        GH_REPO=antimatter-studios/rust-fs-ntfs \
        GITHUB_REF_NAME=v1.2.3 \
        GITHUB_REPOSITORY=antimatter-studios/rust-fs-ntfs \
        RUNNER_TEMP="$SANDBOX" \
        bash --noprofile --norc -eo pipefail "$SANDBOX/step.sh"
    ) > "$SANDBOX/step.log" 2>&1
    local status=$?
    [ "$status" -eq 0 ] || fail "the publish release step failed (status $status):"$'\n'"$(cat "$SANDBOX/step.log")"
}

run_step 1 "$SANDBOX/fresh.log"
grep -qE '^release create v1\.2\.3 .*--draft( |$)' "$SANDBOX/fresh.log" ||
    fail "a fresh release was not created with --draft:"$'\n'"$(cat "$SANDBOX/fresh.log")"
grep -qE '^release upload v1\.2\.3 target/package/rust-fs-ntfs-1\.2\.3\.crate --clobber$' "$SANDBOX/fresh.log" ||
    fail "the packaged .crate was not uploaded to the release:"$'\n'"$(cat "$SANDBOX/fresh.log")"

run_step 0 "$SANDBOX/existing.log"
! grep -q '^release create ' "$SANDBOX/existing.log" ||
    fail "an existing release was created a second time:"$'\n'"$(cat "$SANDBOX/existing.log")"
grep -q '^release edit v1\.2\.3 ' "$SANDBOX/existing.log" ||
    fail "an existing release was not updated in place:"$'\n'"$(cat "$SANDBOX/existing.log")"
grep -qE '^release upload v1\.2\.3 target/package/rust-fs-ntfs-1\.2\.3\.crate --clobber$' "$SANDBOX/existing.log" ||
    fail "the packaged .crate was not uploaded on a re-run:"$'\n'"$(cat "$SANDBOX/existing.log")"

echo "PASS  the release is created as a draft, the crate uploaded, and release-cli publishes it last"
