#!/usr/bin/env bash
# One failed clone of the $LogFile oracle's git dependency does not fail a job
# that has compared nothing yet (#1682).
#
# scripts/logfile-record-oracle takes its independent decoder from GitHub by
# revision, and cargo gave up on the first SSL error. This runs the steps of
# every workflow job that builds the oracle, as written and in order, against
# a cargo that clones nothing and fails as many clones as it is told to:
#
#   one failed clone    every comparison still runs, and the job passes
#   no clone succeeds   the job fails after a bounded number of tries, names
#                       the dependency, and no comparison is reported as run
#
# Each failed try is printed as "attempt N" with its time, and every job
# clones through the same command.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
command -v python3 >/dev/null 2>&1 || { echo 'FAIL python3 is required'; exit 1; }
python3 -c 'import yaml' 2>/dev/null || { echo 'FAIL the python3 yaml module is required (pip install pyyaml)'; exit 1; }

python3 - "$ROOT" <<'PY'
import glob, os, re, shutil, subprocess, sys, tempfile
import yaml

root = sys.argv[1]
ORACLE = "logfile-record-oracle"
DEPENDENCY = "sootmark-ntfslog"
MOST_TRIES = 10
# The jobs that build the oracle today. Any other is found and held too.
KNOWN = {("ci.yml", "test-linux-x64"), ("ci.yml", "integration"),
         ("logfile-checkpoint-drift.yml", "compare"),
         ("logfile-nonzero-links.yml", "nonzero-links")}

# Every cargo command on the oracle but `fmt` needs the clone, once per job.
CARGO = r'''#!/usr/bin/env bash
case " $* " in *logfile-record-oracle*) ;; *) exit 0 ;; esac
[ "$1" = fmt ] && exit 0
if [ ! -e "$STATE/cloned" ]; then
    echo try >> "$STATE/tries"
    if [ "$(wc -l < "$STATE/tries")" -le "$FAILURES" ]; then
        echo 'error: failed to get `sootmark-ntfslog` as a dependency of package `logfile-record-oracle v0.1.0`' >&2
        echo '  SSL error: unknown error; class=Ssl (16)' >&2
        exit 101
    fi
    touch "$STATE/cloned"
fi
[ "$1" = test ] && echo "cargo $*" >> "$STATE/compared"
exit 0
'''
# The compare scripts need the captures, so here each is its cargo command.
COMPARE = '''#!/usr/bin/env bash
set -euo pipefail
cargo build --manifest-path scripts/logfile-record-oracle/Cargo.toml
echo "$0" >> "$STATE/compared"
'''
faults = []


def scripts_of(run):
    """This repository's own scripts that a step runs."""
    found = re.findall(r"(?<![\w./-])(?:\./)?(scripts/[\w./-]+\.sh)\b", run)
    return [path for path in found if os.path.isfile(os.path.join(root, path))]


def builds_oracle(step):
    run = step.get("run", "")
    texts = [run]
    for path in scripts_of(run):
        with open(os.path.join(root, path), encoding="utf-8") as handle:
            texts.append(handle.read())
    return any(ORACLE in text for text in texts)


def executable(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.chmod(path, 0o755)


def lines(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as handle:
        return handle.read().splitlines()


def run_job(where, steps, failures):
    """Run the steps as the runner does, with the first `failures` clones failing."""
    result = {"failed": None, "cloned_by": None, "tries": 0, "output": ""}
    with tempfile.TemporaryDirectory() as work:
        tree, stubs, state = (os.path.join(work, d) for d in ("tree", "bin", "state"))
        os.makedirs(state)
        executable(os.path.join(stubs, "cargo"), CARGO)
        executable(os.path.join(stubs, "sleep"), "#!/bin/sh\nexit 0\n")
        os.makedirs(os.path.join(tree, "scripts", ORACLE))
        for name in ("Cargo.toml", "Cargo.lock"):
            shutil.copy(os.path.join(root, "scripts", ORACLE, name), os.path.join(tree, "scripts", ORACLE))
        for step in steps:
            for path in scripts_of(step["run"]):
                if os.path.basename(path).startswith("compare-"):
                    executable(os.path.join(tree, path), COMPARE)
                else:
                    os.makedirs(os.path.dirname(os.path.join(tree, path)), exist_ok=True)
                    shutil.copy(os.path.join(root, path), os.path.join(tree, path))
        for step in steps:
            condition = re.sub(r"[\s${}]", "", str(step.get("if", "success()")))
            if condition not in ("success()", "always()", "!cancelled()"):
                faults.append(f"{where}: '{step.get('name')}' runs only if {step['if']}, which this test cannot judge")
                continue
            if result["failed"] and condition == "success()":
                continue
            env = {"PATH": stubs + os.pathsep + os.environ["PATH"], "HOME": work,
                   "STATE": state, "FAILURES": str(failures)}
            flags = ["-eo", "pipefail"] if step.get("shell") == "bash" else ["-e"]
            ran = subprocess.run(["bash", *flags, "-c", step["run"]], cwd=tree, env=env,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            tries = len(lines(os.path.join(state, "tries")))
            if result["cloned_by"] is None and tries:
                # The step that needed the clone first: its tries and its words.
                result.update(cloned_by=step["run"].strip(), tries=tries, output=ran.stdout)
            if ran.returncode != 0 and not result["failed"]:
                result["failed"] = step.get("name", step["run"])
        result["compared"] = lines(os.path.join(state, "compared"))
    return result


def unprinted(result, failed_tries):
    """The failed tries with no line giving their number and time."""
    return [n for n in range(1, failed_tries + 1)
            if not any(re.search(rf"\battempt {n}\b", line) and re.search(r"\d\d:\d\d:\d\d", line)
                       for line in result["output"].splitlines())]


jobs = {}
for path in sorted(glob.glob(os.path.join(root, ".github/workflows/*.yml"))):
    with open(path, encoding="utf-8") as handle:
        for name, job in (yaml.safe_load(handle).get("jobs") or {}).items():
            steps = [step for step in job.get("steps", []) if builds_oracle(step)]
            if steps:
                jobs[(os.path.basename(path), name)] = steps
for file, name in sorted(KNOWN - jobs.keys()):
    faults.append(f"{file} {name}: no step builds {ORACLE}; if it moved, move this test's list with it")

paths = {}
for (file, name), steps in jobs.items():
    where = f"{file} {name}"
    for step in steps:
        if "continue-on-error" in step:
            faults.append(f"{where}: '{step.get('name')}' carries continue-on-error, so it may not fail the job")

    healthy = run_job(where, steps, 0)
    if healthy["failed"] or not healthy["compared"]:
        faults.append(f"{where}: with no failed clone, failed at {healthy['failed']!r} after {len(healthy['compared'])} comparisons")
        continue
    paths.setdefault(healthy["cloned_by"], []).append(where)

    once = run_job(where, steps, 1)
    if once["failed"] or once["compared"] != healthy["compared"]:
        faults.append(f"{where}: one failed clone failed '{once['failed']}', and {len(once['compared'])}"
                      f" of {len(healthy['compared'])} comparisons ran")
    if unprinted(once, 1):
        faults.append(f"{where}: the failed clone is not printed as an attempt with its time")

    never = run_job(where, steps, 10**6)
    if not never["failed"]:
        faults.append(f"{where}: no clone succeeded and the job passed")
    if never["compared"]:
        faults.append(f"{where}: no clone succeeded and {len(never['compared'])} comparisons were reported as run")
    if DEPENDENCY not in never["output"]:
        faults.append(f"{where}: no clone succeeded and the failure does not name {DEPENDENCY}")
    if never["tries"] > MOST_TRIES:
        faults.append(f"{where}: cloned {never['tries']} times before failing, more than {MOST_TRIES}")
    missing = unprinted(never, never["tries"])
    if missing:
        faults.append(f"{where}: failed attempts {missing} of {never['tries']} are not printed with their time")

if len(paths) > 1:
    faults.append(f"the jobs clone {DEPENDENCY} through {len(paths)} different commands, not one")

for fault in faults:
    print("FAIL " + fault)
if faults:
    sys.exit(1)
print(f"PASS one failed clone of {DEPENDENCY} is tried again, in {len(jobs)} jobs")
PY
