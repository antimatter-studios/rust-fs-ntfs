#!/usr/bin/env bash
# scripts/job-memory.sh reports the most a job held that reclaim cannot drop,
# sampled while it ran, and fails a job over its limit or with an OOM kill.
# The cgroup is a stand-in directory whose memory.stat this test rewrites, so
# the job's memory rises and falls on the test's terms.
#
# The second half holds ci.yml to the pair: a job that does work on a Linux
# runner starts the sampler after its checkout and ends with the report under
# `if: always()`, so a job that failed still says what it held. The gate jobs
# only pick a runner, `ci-ok` only judges the others, and a Windows or macOS
# runner has no cgroup v2 to read, so none of those measures anything.
#
# Both halves are proven to refuse before they are trusted: the arithmetic is
# asked for a peak over the limit and no OOM kills, and the workflow check is
# given a job that lacks the start, lacks the report, reports only on success,
# or starts the sampler before its checkout.
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
fails=0
ok()   { echo "ok $*"; }
fail() { echo "not ok $*" >&2; fails=$(( fails + 1 )); }

mkdir -p "$REPO/tmp"
sandbox="$(mktemp -d "$REPO/tmp/job-memory.XXXXXX")"
trap 'bash "$REPO/scripts/job-memory.sh" report >/dev/null 2>&1; rm -rf "$sandbox"' EXIT
cg="$sandbox/cgroup"
mkdir "$cg"
export JOB_MEMORY_CGROUP="$cg" JOB_MEMORY_STATE="$sandbox/state" JOB_MEMORY_INTERVAL=0.1
mib=1048576
stat() { # anon shmem kernel file, in MiB
    printf 'anon %d\nfile %d\nkernel %d\nshmem %d\n' $(($1 * mib)) $(($4 * mib)) $(($3 * mib)) $(($2 * mib)) >"$cg/memory.stat.new"
    mv -f "$cg/memory.stat.new" "$cg/memory.stat"
}
echo $((4096 * mib)) >"$cg/memory.max"
echo $((4096 * mib)) >"$cg/memory.peak"
printf 'low 0\nhigh 0\nmax 3\noom 0\noom_kill 0\n' >"$cg/memory.events"
jm() { bash "$REPO/scripts/job-memory.sh" "$@"; }

# A job that rises to 2000 MiB held and falls again: the peak is reported.
stat 100 0 10 3000
jm start >/dev/null
stat 1700 250 50 2000
sleep 0.5
stat 200 0 20 3500
out="$(jm report)"
status=$?
if [ "$status" -eq 0 ]; then ok "a job under its limit passes"; else fail "status $status under the limit: $out"; fi
case "$out" in
*"held at most 2000 MiB (anon 1700, shmem 250, kernel 50)"*) ok "the peak sampled while it ran is reported, not what it ended on" ;;
*) fail "expected a 2000 MiB peak, got: $out" ;;
esac
case "$out" in
*"cgroup peak 4096 MiB including reclaimable page cache; 0 OOM kills, 3 times at the limit"*) ok "the cgroup's own peak and events are shown" ;;
*) fail "expected the cgroup peak line, got: $out" ;;
esac

# A peak names the processes that held it: a reading just over a limit says
# nothing about which step held the memory, and the three heads that failed that
# way (4165, 4177 and 4233 MiB) all passed every check.
stat 100 0 10 0
sleep 30 &
sleeper=$!
printf '%s\n' "$sleeper" >"$cg/cgroup.procs"
jm start >/dev/null
stat 3000 100 40 0
sleep 0.5
out="$(jm report)"
kill "$sleeper" 2>/dev/null || true
rm -f "$cg/cgroup.procs"
case "$out" in
*"the largest processes when it peaked (RSS KiB, pid, command):"*) ok "the peak names the processes that held it" ;;
*) fail "expected the peak's largest processes, got: $out" ;;
esac
case "$out" in
*" sleep 30"*) ok "and their command lines" ;;
*) fail "expected the sleeping process's command line, got: $out" ;;
esac

# Over the limit fails, naming the issue.
stat 100 0 10 0
jm start >/dev/null
stat 4000 200 100 0
sleep 0.5
out="$(jm report 2>&1)"
status=$?
if [ "$status" -ne 0 ] && [[ "$out" == *"over its 4096 MiB"* ]]; then
    ok "a job holding more than its limit fails"
else
    fail "status $status over the limit: $out"
fi

# AN UNCAPPED CGROUP IS NOT JUDGED. Where the runner caps the job at the limit
# the workflow names, the cgroup is the measurement; where it does not, the cgroup
# is a parent summing every job in it, and the figure is not this job's. Five
# heads failed that way at 4165-4233 MiB with every step passing.
echo max >"$cg/memory.max"
stat 100 0 10 0
jm start >/dev/null
stat 4200 200 100 0
sleep 0.5
out="$(jm report 4096 2>&1)"
status=$?
if [ "$status" -eq 0 ] && [[ "$out" == *"cgroup uncapped"* ]]; then
    ok "an uncapped cgroup's figure is printed, not judged"
else
    fail "status $status on an uncapped cgroup: $out"
fi
echo $((4096 * mib)) >"$cg/memory.max"

# An OOM kill fails, whatever the sample.
stat 100 0 10 0
printf 'max 9\noom 1\noom_kill 1\n' >"$cg/memory.events"
jm start >/dev/null
out="$(jm report 2>&1)"
status=$?
if [ "$status" -ne 0 ] && [[ "$out" == *"killed for want of memory"* ]]; then
    ok "an OOM kill fails the job"
else
    fail "status $status after an OOM kill: $out"
fi

# No cgroup v2 figures: unknown, not over.
out="$(JOB_MEMORY_CGROUP="$sandbox/none" jm report 2>&1)"
status=$?
if [ "$status" -eq 0 ] && [[ "$out" == *"memory is unknown"* ]]; then
    ok "a runner without cgroup v2 figures passes and says so"
else
    fail "status $status without figures: $out"
fi

# The sampler stops when the job reports.
stat 100 0 10 0
printf 'oom_kill 0\n' >"$cg/memory.events"
# alive <pid> -- is that process still the sampler, rather than a zombie its
# parent has not reaped yet or a number no live process holds? A killed
# process answers kill -0 until it is reaped, and a reused number answers for
# a process that is not the sampler at all, so the state decides; kill -0 is
# the fallback for a host with no ps.
alive() {
    local st
    if st="$(ps -o stat= -p "$1" 2>/dev/null)"; then
        st="${st// /}"
        [ -n "$st" ] && [ "${st#Z}" = "$st" ]
    else
        kill -0 "$1" 2>/dev/null
    fi
}
jm start >/dev/null
pid="$(cat "$sandbox/state.pid")"
jm report >/dev/null
# It is stopped by its own report; the wait is for the reaping, not for the
# stopping, and start's removing the previous pid from the file is what makes
# the pid read here this sampler's (the family's xfs run 48951861375 held a
# recycled pid for ten seconds).
for _ in $(seq 50); do
    alive "$pid" || break
    sleep 0.1
done
if alive "$pid"; then fail "the sampler $pid outlived the report"; else ok "the report stops the sampler"; fi

# --- Every job that does work carries the pair. -------------------------------
command -v python3 >/dev/null 2>&1 || { echo "not ok python3 is required" >&2; exit 1; }
python3 -c 'import yaml' 2>/dev/null ||
    { echo "not ok the python3 yaml module is required (pip install pyyaml)" >&2; exit 1; }

# check WORKFLOW -> one line per job that does work and does not carry the
# pair, and exits 1 if there is any.
check() {
    python3 - "$1" <<'PY'
import sys, yaml

# The jobs that measure nothing. A *-gate job only picks a runner with
# `runner-gate pick` and `ci-ok` only judges the others. A Windows or macOS
# runner has no cgroup v2 for the probe to read, so it could only report
# that the figure is unknown, and `validate-mkfs-windows` is one verdict
# step on a runner another job already measured.
NOT_MEASURED = {
    "python-volume-info-windows",
    "darwin-cross",
    "windows-native-read-fixtures",
    "windows-4kn-fixture",
    "validate-mkfs-windows-run",
    "validate-mkfs-windows",
}


def light(name):
    return name == "ci-ok" or name.endswith("-gate") or name in NOT_MEASURED


doc = yaml.safe_load(open(sys.argv[1])) or {}
jobs = doc.get("jobs") or {}

bad, heavy = [], 0
for name, job in jobs.items():
    if light(name):
        continue
    heavy += 1
    steps = (job or {}).get("steps") or []
    runs = [str(step.get("run") or "") for step in steps]
    checkout = [i for i, step in enumerate(steps) if "actions/checkout@" in str(step.get("uses") or "")]
    starts = [i for i, run in enumerate(runs) if "job-memory.sh start" in run]
    reports = [i for i, run in enumerate(runs) if "job-memory.sh report" in run]
    problems = []
    if len(starts) != 1:
        problems.append(f"{len(starts)} start steps, not one")
    if len(reports) != 1:
        problems.append(f"{len(reports)} report steps, not one")
    if len(starts) == 1 and len(checkout) != 1:
        problems.append("no single actions/checkout to sample after")
    if len(starts) == 1 and len(checkout) == 1 and starts[0] < checkout[0]:
        problems.append("starts the sampler before its checkout, so the script is not there")
    if len(starts) == 1 and len(reports) == 1 and starts[0] > reports[0]:
        problems.append("reports before it starts the sampler")
    if len(reports) == 1:
        # `always()` and `!cancelled()` are the same fact here: the report
        # runs after a failed step, not after the run was cancelled.
        condition = str(steps[reports[0]].get("if") or "").replace("${{", "").replace("}}", "").strip()
        if condition not in ("always()", "!cancelled()"):
            problems.append("the report runs only on success, so a failed job says nothing")
    if problems:
        bad.append(f"{name} ({'; '.join(problems)})")

# The scan finds something to check: a workflow that wrapped nothing would
# otherwise pass by having no work in it.
if heavy < 8:
    print(f"only {heavy} jobs do work; the scan finds nothing to check")
    sys.exit(1)

for line in bad:
    print(line)
sys.exit(1 if bad else 0)
PY
}

WORKFLOW="$REPO/.github/workflows/ci.yml"
if out="$(check "$WORKFLOW")"; then
    ok "every job that does work starts the sampler after its checkout and reports unconditionally"
else
    fail "these jobs do not carry the pair: $out"
fi

# --- The check refuses what it exists to refuse. -----------------------------
write() {
    {
        printf 'on: pull_request\njobs:\n'
        # Eight jobs that do work, so the scan has something to check.
        for n in 1 2 3 4 5 6 7 8; do
            printf '  job%s:\n    runs-on: ubuntu-latest\n    steps:\n' "$n"
            printf '%s\n' "$2"
            printf '      - name: cargo test\n        run: cargo test\n'
        done
        cat <<'EOF'
  unit-gate:
    runs-on: ubuntu-latest
    steps:
      - run: runner-gate pick linux-x64
  ci-ok:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
EOF
    } >"$sandbox/$1.yml"
}

write none '      - uses: actions/checkout@v4
      - name: Memory the job held
        if: always()
        run: |
          scripts/job-memory.sh report 4096'
write no-report '      - uses: actions/checkout@v4
      - name: Sample the memory the job holds
        run: scripts/job-memory.sh start'
write on-success '      - uses: actions/checkout@v4
      - name: Sample the memory the job holds
        run: scripts/job-memory.sh start
      - name: Memory the job held
        if: success()
        run: |
          scripts/job-memory.sh report 4096'
write before-checkout '      - name: Sample the memory the job holds
        run: scripts/job-memory.sh start
      - uses: actions/checkout@v4
      - name: Memory the job held
        if: always()
        run: |
          scripts/job-memory.sh report 4096'
write good '      - uses: actions/checkout@v4
      - name: Sample the memory the job holds
        run: scripts/job-memory.sh start
      - name: Memory the job held
        if: always()
        run: |
          scripts/job-memory.sh report 4096'

for shape in none no-report on-success before-checkout; do
    if check "$sandbox/$shape.yml" >/dev/null; then
        fail "a job whose pair is '$shape' is accepted"
    else
        ok "a job whose pair is '$shape' is refused"
    fi
done
if check "$sandbox/good.yml" >/dev/null; then
    ok "a job that samples after its checkout and reports under always() is accepted"
else
    fail "a job that carries the pair is accepted"
fi

[ "$fails" -eq 0 ] || { echo "$fails failed" >&2; exit 1; }
