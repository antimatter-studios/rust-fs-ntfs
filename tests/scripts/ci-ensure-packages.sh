#!/usr/bin/env bash
# Every package install is rust-fs-core's script, run in place from the sibling
# checkout and only after that checkout put it there.
#
# The script's own behaviour is rust-fs-core's test, beside the script
# (tests/scripts/test-ci-ensure-packages.sh there): this repository carries no
# copy of it any more, and a case here would assert what core already does.
#
# ntfs's one other apt route is the no-root one in scripts/install-user-tools.sh,
# which unpacks debs rather than installing them and cannot run core's script. It
# builds the Ubuntu-only options itself, so its cases stay here.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
core="$repo/../rust-fs-core/scripts/ci-ensure-packages.sh"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

failed=0
# Cases that ran, so a copy that lost one of them says so.
cases=0
fail() { echo "FAIL  $*" >&2; failed=1; }

# Keep workflow installs on core's path as script callers do.
reaches_apt_directly() {
    grep -nE 'apt-get .*\b(update|install)\b' "$1"/*.yml || :
}
# The caller's own checkout has no such script, so a call that resolves there
# runs nothing at all.
copies_in_the_caller() {
    grep -nE 'run: .*\bbash scripts/ci-ensure-packages\.sh' "$1"/*.yml || :
}
# The one call site shape, on the line a one-line caller runs: core's script, in
# place, with the prefix its caller supplies.
calls_without_via() {
    grep -hE 'run: .*\bbash \.\./rust-fs-core/scripts/ci-ensure-packages\.sh' "$1"/*.yml |
        grep -vE 'ci-ensure-packages\.sh --via ' || :
}
# EVERY CALL, one line or a `run: |` block: it is core's script in place, it
# names the prefix its caller supplies, and IT COMES AFTER THE CHECKOUT. A call
# before the sibling exists runs nothing, and the build it makes possible then
# fails with the package missing.
call_sites() {
    python3 - "$1" <<'PY'
import glob
import os
import sys

import yaml

problems = []
for path in sorted(glob.glob(os.path.join(sys.argv[1], "*.yml"))):
    with open(path) as handle:
        workflow = yaml.safe_load(handle) or {}
    for name, job in (workflow.get("jobs") or {}).items():
        steps = (job or {}).get("steps") or []
        runs = [step.get("run", "") or "" for step in steps]
        # `chore siblings`, the named clone, or the job's own clone of the
        # sibling at chores.yml's pin.
        checkout = [
            i for i, (step, run) in enumerate(zip(steps, runs))
            if "chore siblings" in run
            or step.get("name") == "clone rust-fs-core sibling"
            or ("git clone" in run and "rust-fs-core" in run)
        ]
        calls = [
            i for i, run in enumerate(runs)
            if "scripts/ci-ensure-packages.sh" in run
        ]
        for call in calls:
            where = f"{os.path.basename(path)} {name}"
            if "bash ../rust-fs-core/scripts/ci-ensure-packages.sh" not in runs[call]:
                problems.append(
                    f"{where}: the package guard does not run core's script in "
                    f"place from ../rust-fs-core"
                )
            if 'ci-ensure-packages.sh --via "$CI_APT_WRAPPER"' not in runs[call]:
                problems.append(
                    f"{where}: the package guard does not name --via "
                    f"\"$CI_APT_WRAPPER\""
                )
            if not checkout or call < min(checkout):
                problems.append(
                    f"{where}: the package guard runs before the core checkout"
                )
print("\n".join(problems))
PY
}
# A CALL TO THE DELETED COPY. scripts/apt-ubuntu.sh is gone, and a step that
# still names it runs nothing while reporting success.
names_the_deleted_script() {
    grep -rn --exclude-dir=.git -E 'scripts/apt-ubuntu\.sh' "$@" 2>/dev/null || :
}
# The no-root route's updates read Ubuntu's own list and no other (#1427),
# through a copy of the list, and with the retries every call names.
restricted_update() {
    local line
    grep -qE '(^| )update$' "$1" || { fail "$2: no apt-get update ran"; return; }
    while IFS= read -r line; do
        case "$line" in
            *"Dir::Etc::sourcelist="*"Dir::Etc::sourceparts=- "*"Acquire::Retries=3 "*) ;;
            *) fail "$2: apt-get reads every source list: $line" ;;
        esac
    done < "$1"
}

# 1. No workflow installs a package by itself.
if [[ -n "$(reaches_apt_directly "$repo/.github/workflows")" ]]; then
    fail "workflow package setup must use core's scripts/ci-ensure-packages.sh:" \
        "$(reaches_apt_directly "$repo/.github/workflows")"
fi
# 2. No workflow runs this checkout's own copy, which no longer exists.
if [[ -n "$(copies_in_the_caller "$repo/.github/workflows")" ]]; then
    fail "a workflow runs scripts/ci-ensure-packages.sh from this checkout, which" \
        "has none: $(copies_in_the_caller "$repo/.github/workflows")"
fi
# 3. Every call is core's script, in place, with the caller's prefix, after the
#    checkout: the four guards above, asserted at every call site.
problems="$(call_sites "$repo/.github/workflows")"
if [[ -n "$problems" ]]; then
    fail "$problems"
fi
if [[ -n "$(calls_without_via "$repo/.github/workflows")" ]]; then
    fail "a one-line call does not name --via:" \
        "$(calls_without_via "$repo/.github/workflows")"
fi
# 4. The deleted script is gone, and nothing still names it: a step that does
#    reports success while installing nothing.
if [[ -e "$repo/scripts/apt-ubuntu.sh" ]]; then
    fail "scripts/apt-ubuntu.sh is back; core's script is the one package install"
fi
stale="$(names_the_deleted_script "$repo/.github" "$repo/scripts" "$repo/test-disks" "$repo/chores.yml")"
if [[ -n "$stale" ]]; then
    fail "a file still names scripts/apt-ubuntu.sh, which is deleted:" "$stale"
fi
cases=4

# The sibling's copy takes `--via`, which is the shape every call site names.
# A sibling that is not checked out here leaves the pin unproven rather than
# failing a developer's run: CI checks it out with `chore siblings` first.
if [[ -f "$core" ]]; then
    grep -q -- '--via' "$core" ||
        fail "the pinned ../rust-fs-core has no scripts/ci-ensure-packages.sh that takes --via"
else
    echo "note  ../rust-fs-core is not checked out; the pinned copy is unproven here"
fi

# A guard that cannot fail is indistinguishable from no guard: the same checks,
# driven against a copy of the workflows this test breaks. Each control breaks a
# shape a different way, and one of them a multi-line `run: |` block rather than
# a `run:` line, so the guards are not passing on the one-line cases alone.
mkdir -p "$work/workflows"
cp "$repo"/.github/workflows/*.yml "$work/workflows/"

sed -i 's/ --via [^ ]*//' "$work/workflows/ci.yml"
if [[ -z "$(calls_without_via "$work/workflows")" ]]; then
    fail "the call-site guard passes a copy that calls the script without --via"
fi
cp "$repo"/.github/workflows/*.yml "$work/workflows/"
sed -i 's/ --via [^ ]*//' "$work/workflows/logfile-checkpoint-drift.yml"
problems="$(call_sites "$work/workflows")"
if [[ "$problems" != *"does not name --via"* ]]; then
    fail "the call-site guard passes a run: | block that calls the script without --via"
fi
cp "$repo"/.github/workflows/*.yml "$work/workflows/"
sed -i 's/\.\.\/rust-fs-core\/scripts\/ci-ensure-packages\.sh/scripts\/ci-ensure-packages.sh/' \
    "$work/workflows/ci.yml"
if [[ -z "$(copies_in_the_caller "$work/workflows")" ]]; then
    fail "the in-place guard passes a copy that runs the caller's own script"
fi
cp "$repo"/.github/workflows/*.yml "$work/workflows/"
sed -i 's/ci-ensure-packages\.sh/apt-get install/' "$work/workflows/ci.yml"
if [[ -z "$(reaches_apt_directly "$work/workflows")" ]]; then
    fail "the apt-get guard passes a copy that installs by itself"
fi
cp "$repo"/.github/workflows/*.yml "$work/workflows/"
sed -i 's|\.\./rust-fs-core/scripts/ci-ensure-packages\.sh|scripts/apt-ubuntu.sh|' \
    "$work/workflows/ci.yml"
if [[ -z "$(names_the_deleted_script "$work/workflows")" ]]; then
    fail "the deleted-script guard passes a copy that still calls it"
fi
cp "$repo"/.github/workflows/*.yml "$work/workflows/"
python3 - "$work/workflows/ci.yml" <<'PY'
import sys

import yaml

path = sys.argv[1]
with open(path) as handle:
    workflow = yaml.safe_load(handle)
steps = workflow["jobs"]["python-abi"]["steps"]
call = next(
    i for i, step in enumerate(steps)
    if "../rust-fs-core/scripts/ci-ensure-packages.sh" in (step.get("run") or "")
)
# Before the checkout that puts the sibling on disk, where the guard must fail.
steps.insert(0, steps.pop(call))
with open(path, "w") as handle:
    yaml.safe_dump(workflow, handle, sort_keys=False)
PY
problems="$(call_sites "$work/workflows")"
if [[ "$problems" != *"before the core checkout"* ]]; then
    fail "the ordering guard passes a copy that calls the script before the core checkout"
fi

# Stand-ins: apt-get records its arguments and the source list it was given.
mkdir -p "$work/stubs"
cat > "$work/stubs/apt-get" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$APT_LOG"
case " $* " in
    *" update "*) status="${UPDATE_STATUS:-0}" ;;
    *) status="${INSTALL_STATUS:-0}" ;;
esac
for arg in "$@"; do
    case "$arg" in Dir::Etc::sourcelist=*) cat "${arg#*=}" > "$APT_LOG.sources" ;; esac
done
exit "$status"
STUB
cat > "$work/stubs/sudo" <<'STUB'
#!/usr/bin/env bash
exec "$@"
STUB
# install-user-tools.sh reaches apt on Linux, for a python3 with no yaml.
cat > "$work/stubs/uname" <<'STUB'
#!/usr/bin/env bash
case "${1:-}" in -m) echo x86_64 ;; *) echo Linux ;; esac
STUB
printf '#!/usr/bin/env bash\nexit 1\n' > "$work/stubs/python3"
chmod +x "$work/stubs/"*
printf 'Types: deb\nURIs: http://archive.ubuntu.com/ubuntu/\nSuites: noble\n' > "$work/ubuntu.sources"

# 5. THE NO-ROOT ROUTE, which builds the Ubuntu-only options itself.
cases=$((cases + 1))
log="$work/user-tools.log"
: > "$log"
status=0
APT_LOG="$log" APT_UBUNTU_SOURCES="$work/ubuntu.sources" USER_TOOLS_DIR="$work/user-tools" \
    GITHUB_PATH="$work/github-path" GITHUB_ENV="$work/github-env" PATH="$work/stubs:$PATH" \
    bash "$repo/scripts/install-user-tools.sh" pyyaml > "$work/user-tools.out" 2>&1 || status=$?
restricted_update "$log" user-tools
# user_apt reads apt's answer with mapfile, which bash 3.2 (macOS) lacks.
if bash -c 'type mapfile' > /dev/null 2>&1 && [ "$status" -ne 0 ]; then
    fail "install-user-tools.sh exited $status: $(tail -n 3 "$work/user-tools.out")"
fi
for environment in github-hosted self-hosted; do
    scheme=http
    [ "$environment" = self-hosted ] && scheme=https
    log="$work/user-tools-$environment.log"
    : > "$log"
    APT_LOG="$log" APT_UBUNTU_SOURCES="$work/ubuntu.sources" RUNNER_ENVIRONMENT="$environment" \
        USER_TOOLS_DIR="$work/user-tools" GITHUB_PATH="$work/github-path" \
        GITHUB_ENV="$work/github-env" PATH="$work/stubs:$PATH" \
        bash "$repo/scripts/install-user-tools.sh" pyyaml > "$work/user-tools.out" 2>&1 || :
    restricted_update "$log" "user-tools $environment"
    grep -qx "URIs: $scheme://archive.ubuntu.com/ubuntu/" "$log.sources" ||
        fail "user-tools $environment: the source list does not use $scheme"
done

# An unreachable source does not stop it; a package apt cannot find does.
user_tools() {
    : > "$log"
    status=0
    env APT_LOG="$log" APT_UBUNTU_SOURCES="$work/ubuntu.sources" USER_TOOLS_DIR="$work/user-tools" \
        GITHUB_PATH="$work/github-path" GITHUB_ENV="$work/github-env" PATH="$work/stubs:$PATH" "$@" \
        bash "$repo/scripts/install-user-tools.sh" pyyaml > "$work/user-tools.out" 2>&1 || status=$?
}
if bash -c 'type mapfile' > /dev/null 2>&1; then
    user_tools UPDATE_STATUS=100
    [ "$status" -eq 0 ] || fail "install-user-tools.sh: a failed update ended it: $(tail -n 3 "$work/user-tools.out")"
    grep -q '::warning::apt-get update failed' "$work/user-tools.out" ||
        fail "install-user-tools.sh: the failed update is not reported"
    user_tools INSTALL_STATUS=100
    [ "$status" -ne 0 ] || fail "install-user-tools.sh: a package apt cannot find was accepted"
fi

# 6. A runner with no Ubuntu source list fails by name and runs no apt-get.
cases=$((cases + 1))
log="$work/missing.log"
: > "$log"
if GITHUB_ACTIONS=true APT_LOG="$log" APT_UBUNTU_SOURCES="$work/absent.sources" \
    USER_TOOLS_DIR="$work/user-tools" GITHUB_PATH="$work/github-path" \
    GITHUB_ENV="$work/github-env" PATH="$work/stubs:$PATH" \
    bash "$repo/scripts/install-user-tools.sh" pyyaml 2> "$work/missing.err"; then
    fail "a missing Ubuntu source list was accepted"
fi
grep -q 'absent.sources is missing' "$work/missing.err" || fail "the missing source list is not named"
[ ! -s "$log" ] || fail "apt-get ran with no Ubuntu source list"

[ "$failed" -eq 0 ] || exit 1
echo "ci packages: $cases cases passed"
