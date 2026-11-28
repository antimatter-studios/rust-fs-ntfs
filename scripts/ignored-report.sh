#!/usr/bin/env bash
# The report on the #[ignore]d tests, read from the output of a run with
# `-- --ignored`: each ignored test's line, then the verdict.
#
# usage: ignored-report.sh LOG
#
# The ignored tests are known defects, so this REPORTS rather than gates (see
# `test:ignored` in chores.yml): a pass is the signal that a defect is fixed and
# its test should lose the attribute. `chore test:ignored` writes the log with
# one `cargo test -- --ignored`; CI's full suite writes it with
# scripts/cargo-test-each.py --ignored-log, while each test program still
# exists, so the programs are not built a second time.
set -u

log="${1:?usage: ignored-report.sh LOG}"
if [ ! -f "$log" ]; then
    echo "test:ignored: $log does not exist, so no ignored test ran" >&2
    exit 1
fi
grep -aE '^test .* \.\.\. (ok|FAILED)' "$log" || true
passed=$(grep -acE '^test .* \.\.\. ok' "$log" || true)
if [ "${passed:-0}" -gt 0 ]; then
    echo "test:ignored: $passed ignored test(s) PASSED -- the defect each documents is fixed; drop its #[ignore]" >&2
else
    echo "test:ignored: every ignored test still fails, which is what 'known defect' means"
fi
