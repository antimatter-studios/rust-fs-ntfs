#!/usr/bin/env bash
# Every workflow gets chore from rust-fs-core's install-chore action, at a
# version that keeps a verified copy for an outage (#1664).
#
# Every way to a chore release ends at GitHub's release storage. When that
# host answered HTTP 504 for minutes, jobs failed before testing anything,
# and a retry that lasts seconds does not cover it. The action checks each
# download against its release's checksums.txt, keeps the last one that
# passed in actions/cache, and installs that in an outage. rust-fs-core's own
# tests inject the outage and a tampered copy. What this repository has to
# hold is that no workflow goes around the action:
#
#   - no step downloads a chore release itself;
#   - the action is named at `latest`, the tag core's release moves, or, in a
#     job that holds a write token (test-write-jobs-pinned.sh), at a commit
#     with its release beside it as `# vX.Y.Z`;
#   - that release is newer than v0.7.1, the last one with no kept copy.
#
# scripts/install-user-tools.sh is not a workflow's own download: it checks a
# committed SHA-256, and .github/actions/user-tools keeps what it installed.
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

fail() { echo "FAIL  $*" >&2; exit 1; }

command -v python3 >/dev/null 2>&1 || fail "python3 is required"
python3 -c 'import yaml' 2>/dev/null ||
    fail "the python3 yaml module is required (pip install pyyaml)"

# Every violation in the files named, one per line, then how many steps use
# the action.
scan() {
    python3 - "$@" <<'PY'
import re, sys, yaml

ACTION = "antimatter-studios/rust-fs-core/.github/actions/install-chore"
DOWNLOAD = re.compile(r"antimatter-studios/chore(?![\w-])|chore/releases/")
LAST_WITHOUT_A_COPY = (0, 7, 1)

used = 0
for path in sys.argv[1:]:
    text = open(path).read()
    doc = yaml.safe_load(text) or {}
    lists = [(f"job {n}", j.get("steps")) for n, j in (doc.get("jobs") or {}).items()]
    lists.append(("the action", (doc.get("runs") or {}).get("steps")))
    for name, steps in lists:
        where = f"{path}: {name}"
        for step in steps or []:
            run = "\n".join(l for l in str(step.get("run", "")).splitlines()
                            if not l.lstrip().startswith("#"))
            if DOWNLOAD.search(run):
                print(f"{where}: downloads a chore release itself")
            uses = str(step.get("uses", ""))
            action, _, ref = uses.partition("@")
            if not action.endswith("/install-chore"):
                continue
            used += 1
            if action != ACTION:
                print(f"{where}: {uses} is not rust-fs-core's action")
            elif re.fullmatch(r"[0-9a-f]{40}", ref):
                # YAML drops the comment, so the release is read from the text.
                said = re.findall(re.escape(uses) + r"[ \t]+#[ \t]*v(\d+)\.(\d+)\.(\d+)\b", text)
                if len(said) != text.count(uses):
                    print(f"{where}: {uses} does not name its release")
                elif any(tuple(map(int, v)) <= LAST_WITHOUT_A_COPY for v in said):
                    print(f"{where}: {uses} is a release that keeps no copy")
            elif ref != "latest":
                print(f"{where}: {uses} is neither latest nor a commit")
print(f"used {used}")
PY
}

SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT HUP INT TERM

CORE=antimatter-studios/rust-fs-core/.github/actions/install-chore
SHA=0123456789abcdef0123456789abcdef01234567

# expect WHAT STEP WANTED: the complaint WANTED about a job of that one step,
# or none when WANTED is empty.
expect() {
    local got
    printf 'jobs:\n  j:\n    steps:\n%s\n' "$2" > "$SANDBOX/w.yml"
    got="$(scan "$SANDBOX/w.yml")" || fail "the scan itself failed on $1"
    got="$(grep -v '^used ' <<<"$got")"
    if [[ -z "$3" ]]; then
        [[ -z "$got" ]] || fail "$1 was refused: $got"
    else
        [[ "$got" == *"$3"* ]] || fail "$1: wanted '$3', got '$got'"
    fi
}

# --- 1. The scan refuses what it exists to refuse. ------------------------
expect "a raw download" \
    '      - run: curl -fsSL https://github.com/antimatter-studios/chore/releases/download/v1.0.0/x | tar xz' \
    "downloads a chore release itself"
expect "a gh download" '      - run: gh release download -R antimatter-studios/chore' \
    "downloads a chore release itself"
expect "a copy of the action" '      - uses: ./.github/actions/install-chore' "is not rust-fs-core's action"
expect "a branch" "      - uses: $CORE@main" "is neither latest nor a commit"
expect "a tag" "      - uses: $CORE@v0.8.0" "is neither latest nor a commit"
expect "a commit with no release" "      - uses: $CORE@$SHA" "does not name its release"
expect "a commit from before the kept copy" "      - uses: $CORE@$SHA # v0.7.1" "keeps no copy"
expect "a commit that keeps a copy" "      - uses: $CORE@$SHA # v0.7.2" ""
expect "a later minor release" "      - uses: $CORE@$SHA # v0.10.0" ""
expect "latest" "      - uses: $CORE@latest" ""
expect "a comment in a script" \
    $'      - run: |\n          # see github.com/antimatter-studios/chore/releases/\n          chore siblings' ""

# --- 2. The real workflows and actions. -----------------------------------
shopt -s nullglob
files=("$REPO"/.github/workflows/*.y{,a}ml "$REPO"/.github/actions/*/action.y{,a}ml)
[[ ${#files[@]} -gt 0 ]] || fail "no workflows under .github"

found="$(scan "${files[@]}")" || fail "the scan itself failed"
used="$(sed -n 's/^used //p' <<<"$found")"
found="$(grep -v '^used ' <<<"$found")"
if [[ -n "$found" ]]; then
    echo "FAIL  chore is installed with no verified copy kept for an outage:" >&2
    printf '%s\n' "${found//$REPO\//}" >&2
    exit 1
fi
[[ "$used" -gt 0 ]] || fail "no step uses install-chore; the scan is looking in the wrong place"

echo "PASS  all $used chore installs come from the action that keeps a verified copy"
