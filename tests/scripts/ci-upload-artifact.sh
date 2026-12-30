#!/usr/bin/env bash
# Artifact uploads go through rust-fs-core's waiting action, and every job
# that runs a tier keeps its log.
#
# actions/upload-artifact gives up at once on a refused connection, so a
# passing job can go red after its tests finished (rust-fs-core#680). The
# shared action waits boundedly for the artifact service before uploading
# once. Every upload in every workflow must call it, never
# actions/upload-artifact directly, and no upload may tolerate its own
# failure with continue-on-error.
#
# A job that runs a tier writes its whole run to tmp/logs/<tier>.log and
# prints one verdict line naming it. On a runner that log disappears unless
# it is uploaded, so every job that runs a tier must upload tmp/logs/
# through the shared action.
#
# The scan is proven to refuse before it is trusted: synthetic workflows
# cover a direct upload, continue-on-error, a tier job that keeps no log,
# and a tier upload pointed at the wrong path, and a good workflow.
#
#   bash tests/scripts/ci-upload-artifact.sh
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
pass=0
fail=0

ok()  { pass=$((pass + 1)); }
bad() { fail=$((fail + 1)); printf 'FAIL %s\n' "$*"; }

command -v python3 >/dev/null 2>&1 || { echo "FAIL python3 is required" >&2; exit 1; }
python3 -c 'import yaml' 2>/dev/null ||
    { echo "FAIL the python3 yaml module is required (pip install pyyaml)" >&2; exit 1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# check WORKFLOW... -> prints one line per violation, nothing when clean.
check() {
    python3 - "$@" <<'PY'
import re, sys, yaml

CORE = "antimatter-studios/rust-fs-core/.github/actions/upload-artifact@"
DIRECT = "actions/upload-artifact"
TIER = re.compile(r"rust-fs-core/scripts/tier\.sh|(^|[\s;&|])chore\s+test(:[a-z-]+)?(\s|$)")

violations = []
for path in sys.argv[1:]:
    doc = yaml.safe_load(open(path)) or {}
    for name, job in (doc.get("jobs") or {}).items():
        steps = (job or {}).get("steps") or []
        for at, step in enumerate(steps):
            uses = str(step.get("uses", ""))
            if uses == DIRECT or uses.startswith(DIRECT + "@"):
                violations.append(
                    f"{path}: job {name} step {at}: uploads directly with "
                    f"'{uses}'; use {CORE}latest"
                )
            if uses.startswith(CORE):
                if "continue-on-error" in step:
                    violations.append(
                        f"{path}: job {name} step {at}: upload sets continue-on-error"
                    )
        runs_a_tier = any(TIER.search(str(s.get("run", ""))) for s in steps)
        if not runs_a_tier:
            continue
        kept = False
        for step in steps:
            uses = str(step.get("uses", ""))
            if not uses.startswith(CORE):
                continue
            path_value = str((step.get("with") or {}).get("path", ""))
            paths = [p.rstrip("/") for p in path_value.split()]
            if any(p == "tmp/logs" or p.startswith("tmp/logs/") for p in paths):
                kept = True
        if not kept:
            violations.append(
                f"{path}: job {name}: runs a tier and keeps no tmp/logs upload "
                f"through {CORE}latest"
            )

for line in violations:
    print(line)
sys.exit(1 if violations else 0)
PY
}

# Count real workflow jobs that run a tier, and real upload steps.
count_real() {
    python3 - "$REPO" <<'PY'
import glob, re, sys, yaml
core = "antimatter-studios/rust-fs-core/.github/actions/upload-artifact@"
tier = re.compile(r"rust-fs-core/scripts/tier\.sh|(^|[\s;&|])chore\s+test(:[a-z-]+)?(\s|$)")
tier_jobs = 0
uploads = 0
for path in sorted(glob.glob(sys.argv[1] + "/.github/workflows/*.yml")):
    doc = yaml.safe_load(open(path)) or {}
    for name, job in (doc.get("jobs") or {}).items():
        steps = (job or {}).get("steps") or []
        if any(tier.search(str(s.get("run", ""))) for s in steps):
            tier_jobs += 1
        for step in steps:
            u = str(step.get("uses", ""))
            if u == "actions/upload-artifact" or u.startswith("actions/upload-artifact@") or u.startswith(core):
                uploads += 1
print(tier_jobs, uploads)
PY
}

read -r tier_jobs uploads < <(count_real)
[ "${tier_jobs:-0}" -ge 4 ] && ok \
    || bad "found $tier_jobs jobs that run a tier, expected at least 4 -- the scan finds nothing to check"
[ "${uploads:-0}" -ge 8 ] && ok \
    || bad "found $uploads upload steps, expected at least 8 -- the scan finds nothing to check"

# --- The real workflows. -----------------------------------------------------
out="$(check "$REPO"/.github/workflows/*.yml)" || true
if [ -z "$out" ]; then
    ok "every workflow uploads through the shared action and every tier job keeps its log"
else
    bad "real workflows:"$'\n'"$out"
fi

# --- Controls: the scan refuses what it exists to refuse. --------------------
cat > "$work/direct.yml" <<'EOF'
on: pull_request
jobs:
  unit:
    runs-on: ubuntu-latest
    steps:
      - run: bash ../rust-fs-core/scripts/tier.sh --refuse-skips unit -- cargo test --lib
      - uses: actions/upload-artifact@v4
        with:
          name: test-logs
          path: tmp/logs/
EOF
if out="$(check "$work/direct.yml")"; then
    bad "a direct actions/upload-artifact upload is accepted"
else
    case "$out" in
        *"uploads directly with 'actions/upload-artifact@v4'"*) ok ;;
        *) bad "a direct upload is refused with the wrong reason: $out" ;;
    esac
fi

cat > "$work/missing-log.yml" <<'EOF'
on: pull_request
jobs:
  unit:
    runs-on: ubuntu-latest
    steps:
      - run: bash ../rust-fs-core/scripts/tier.sh --refuse-skips unit -- cargo test --lib
EOF
if out="$(check "$work/missing-log.yml")"; then
    bad "a tier job that keeps no log is accepted"
else
    case "$out" in
        *"runs a tier and keeps no tmp/logs upload"*) ok ;;
        *) bad "a tier job keeping no log is refused with the wrong reason: $out" ;;
    esac
fi

cat > "$work/wrong-path.yml" <<'EOF'
on: pull_request
jobs:
  unit:
    runs-on: ubuntu-latest
    steps:
      - run: bash ../rust-fs-core/scripts/tier.sh --refuse-skips unit -- cargo test --lib
      - uses: antimatter-studios/rust-fs-core/.github/actions/upload-artifact@latest
        with:
          name: test-logs
          path: fixtures/
EOF
if out="$(check "$work/wrong-path.yml")"; then
    bad "a tier upload pointed at the wrong path is accepted"
else
    case "$out" in
        *"runs a tier and keeps no tmp/logs upload"*) ok ;;
        *) bad "a wrong-path tier upload is refused with the wrong reason: $out" ;;
    esac
fi

cat > "$work/continue-on-error.yml" <<'EOF'
on: pull_request
jobs:
  unit:
    runs-on: ubuntu-latest
    steps:
      - run: bash ../rust-fs-core/scripts/tier.sh --refuse-skips unit -- cargo test --lib
      - uses: antimatter-studios/rust-fs-core/.github/actions/upload-artifact@latest
        continue-on-error: true
        with:
          name: test-logs
          path: tmp/logs/
EOF
if out="$(check "$work/continue-on-error.yml")"; then
    bad "an upload with continue-on-error is accepted"
else
    case "$out" in
        *"upload sets continue-on-error"*) ok ;;
        *) bad "continue-on-error on an upload is refused with the wrong reason: $out" ;;
    esac
fi

cat > "$work/good.yml" <<'EOF'
on: pull_request
jobs:
  unit:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      - run: bash ../rust-fs-core/scripts/tier.sh --refuse-skips unit -- cargo test --lib
      - name: upload test logs
        if: always()
        uses: antimatter-studios/rust-fs-core/.github/actions/upload-artifact@latest
        with:
          name: test-logs
          path: tmp/logs/
          if-no-files-found: error
          retention-days: 7
          include-hidden-files: true
EOF
if out="$(check "$work/good.yml")"; then
    ok "a shared-action tier upload is accepted"
else
    bad "a good workflow is refused: $out"
fi

if [ "$fail" -gt 0 ]; then
    echo "ci-upload-artifact: $pass passed, $fail failed"
    exit $(( fail > 0 ))
fi
echo "ci-upload-artifact: $pass checks passed"
