# tests/cli/lib.sh — what every tests/cli/test-*.sh sources.
#
# The house style: `ok`/`fail`, a `fails` counter, `set -uo pipefail` (not
# -e, so later checks still run after one fails), a sandbox under the
# repository's tmp/, and `finish` last, which prints the count
# scripts/test-floor.sh reads and the trailing `<name>: all checks passed`
# line scripts/test-cli.sh requires.
#
# The tools are whatever PATH finds: scripts/test-cli.sh has already made
# sure they are ours before any file runs.
set -uo pipefail

NAME="$(basename "$0" .sh)"
REPO="$(cd "$(dirname "$0")/../.." && pwd -P)"
# On Windows (Git Bash) the tools are Windows programs and cannot open /d/a/...;
# D:/a/... is the same directory in a form both they and bash read.
if command -v cygpath >/dev/null 2>&1; then REPO="$(cygpath -m "$REPO")"; fi
CRATE="$(sed -n 's/^name *= *"\(.*\)"/\1/p' "$REPO/Cargo.toml" | head -n 1)"

# shellcheck source=scripts/test-image-io.sh
source "$REPO/scripts/test-image-io.sh"

passed=0
fails=0
ok() { passed=$((passed + 1)); }
fail() {
    echo "FAIL  $NAME: $*" >&2
    fails=$((fails + 1))
}

# check DESCRIPTION COMMAND...: ok if COMMAND succeeds, else fail naming it.
check() {
    local what="$1"
    shift
    if "$@"; then ok; else fail "$what"; fi
}

# jq_check DESCRIPTION FILTER FILE: ok if jq -e FILTER holds for FILE.
# FILE is read on stdin, so bash opens it: a Windows jq cannot open the /proc
# path that <(...) is there.
jq_check() {
    local what="$1" filter="$2" file="$3"
    if jq -e "$filter" <"$file" >/dev/null 2>&1; then
        ok
    else
        fail "$what: jq -e '$filter' is false for: $(head -c 2000 "$file")"
    fi
}

mkdir -p "$REPO/tmp"
SANDBOX="$(mktemp -d "$REPO/tmp/cli-$NAME.XXXXXX")"
if command -v cygpath >/dev/null 2>&1; then
    SANDBOX="$(cygpath -m "$SANDBOX")"
    # jq.exe ends every line it prints with CRLF, and a listing built from
    # it then never equals one built in bash. pipefail keeps jq -e's status.
    jq() { command jq "$@" | tr -d '\r'; }
fi
trap 'rm -rf "$SANDBOX"' EXIT HUP INT TERM

finish() {
    if [ "$fails" -gt 0 ]; then
        echo "test result: FAILED. $passed passed; $fails failed"
        exit 1
    fi
    echo "test result: ok. $passed passed; 0 failed"
    echo "$NAME: all checks passed"
    exit 0
}
