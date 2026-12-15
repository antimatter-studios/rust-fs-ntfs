import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[2]
RUNNER = ROOT / "scripts/run-fixture-process.py"
# How long the watchdog may take, past its own deadline, to start, kill the
# child's tree and return. Its own termination waits up to 10 s (the job's
# grace, then the process wait), and a slow Windows runner with real-time
# scanning starts each interpreter in seconds. These tests are about the
# watchdog's deadline, so the outer bound must never be the one that fires:
# run 47368627073 gave it 5 s past a 20 s deadline, and that ran out first.
KILL_ALLOWANCE_SECONDS = 60


class FixtureProcess(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # The first PowerShell process on a fresh hosted runner is slow to
        # start and to compile the phase timer. A case that paid that cost
        # reached its overall deadline before its phase deadline, so run one
        # empty phase first, outside every case's deadline. The job timeout
        # bounds this call. A case that needs PowerShell still fails without it.
        pwsh = shutil.which("pwsh")
        if pwsh:
            helper = str(ROOT / "test-disks/windows-fixture.ps1").replace("'", "''")
            subprocess.run(
                [pwsh, "-NoProfile", "-Command",
                 f"$ErrorActionPreference = 'Stop'; . '{helper}'; "
                 "Invoke-FixturePhase -PhaseName warm-up -PhaseTimeoutSeconds 30 -PhaseAction { }"],
                check=True,
            )

    def setUp(self):
        self.sandbox = tempfile.TemporaryDirectory(prefix="fixture process ")
        self.addCleanup(self.sandbox.cleanup)
        self.work = pathlib.Path(self.sandbox.name)
        self.logs = self.work / "logs"
        self.lifecycle = self.work / "lifecycle.log"

    def run_child(self, source, timeout=10, executable=None, watch_phases=False):
        executable = executable or sys.executable
        suffix = ".ps1" if pathlib.Path(executable).stem == "pwsh" else ".py"
        script = self.work / ("child fixture" + suffix)
        script.write_text(source, encoding="utf-8")
        arguments = [executable, str(script)]
        if suffix == ".ps1":
            arguments = [executable, "-NoProfile", "-File", str(script)]
        outer = max(timeout, 1) + KILL_ALLOWANCE_SECONDS
        try:
            return subprocess.run(
                [sys.executable, str(RUNNER), "--timeout-seconds", str(timeout),
                 "--log-dir", str(self.logs), "--lifecycle", str(self.lifecycle),
                 *(["--watch-phases"] if watch_phases else []), "--", *arguments],
                capture_output=True, text=True, timeout=outer,
            )
        except subprocess.TimeoutExpired as error:
            self.fail(f"the watchdog did not return within {KILL_ALLOWANCE_SECONDS}s of its "
                      f"{timeout}s deadline: {error.stdout!r} {error.stderr!r}")

    def report(self):
        return json.loads((self.logs / "result.json").read_text(encoding="utf-8"))

    def test_success_retains_both_streams_and_paths_with_spaces(self):
        result = self.run_child("import sys\nprint('fixture stdout')\nprint('fixture stderr', file=sys.stderr)\n")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.logs / "stdout.log").read_text().strip(), "fixture stdout")
        self.assertEqual((self.logs / "stderr.log").read_text().strip(), "fixture stderr")
        self.assertEqual(self.report()["exit_code"], 0)
        self.assertFalse(self.report()["timed_out"])

    def test_native_failure_preserves_status_and_diagnostics(self):
        result = self.run_child("import sys\nprint('native failed', file=sys.stderr)\nsys.exit(7)\n")
        self.assertEqual(result.returncode, 7, result.stdout + result.stderr)
        self.assertEqual(self.report()["exit_code"], 7)
        self.assertIn("native failed", (self.logs / "stderr.log").read_text())

    def test_phase_deadline_ends_the_producer_before_its_overall_deadline(self):
        source = (
            "import json,os,pathlib,time\n"
            "print('before the stall', flush=True)\n"
            "phase = {'id': 'phase-7', 'name': 'win-read', 'seconds': 1}\n"
            "state = pathlib.Path(os.environ['NTFS_FIXTURE_PHASE_STATE'])\n"
            "state.write_text(json.dumps(phase))\n"
            "time.sleep(0.5)\n"
            "state.write_text('{')\n"
            "time.sleep(30)\n"
        )
        result = self.run_child(source, timeout=20, watch_phases=True)
        self.assertEqual(result.returncode, 124, result.stdout + result.stderr)
        self.assertLess(self.report()["elapsed_seconds"], 15)
        self.assertEqual(self.report()["timed_out_phase"], "win-read")
        self.assertIn("win-read", result.stderr)
        self.assertIn("before the stall", result.stdout, "the job log lost the producer's output")

    def test_blocked_dotnet_phase_and_its_descendant_end_at_the_phase_deadline(self):
        pwsh = shutil.which("pwsh")
        self.assertIsNotNone(pwsh, "install PowerShell with chore setup:tools")

        def quoted(value):
            return "'" + str(value).replace("'", "''") + "'"

        marker = self.work / "descendant-survived"
        ready = self.work / "descendant-started"
        leaf = self.work / "leaf.py"
        # The leaf writes `ready` as soon as it starts, and a busy Windows runner
        # takes seconds to start it: run 49249238541's fixed harness phase timed
        # out at 3 s before the leaf had written anything, so "the descendant
        # never started" was the runner's speed, not the watchdog's. The phase
        # deadline fits a slow start now, and the leaf's own marker is beyond it,
        # so the kill still lands before the marker and after `ready`.
        leaf.write_text(
            "import pathlib,sys,time\n"
            "pathlib.Path(sys.argv[1]).write_text('ready')\n"
            "time.sleep(40)\n"
            "pathlib.Path(sys.argv[2]).write_text('alive')\n",
            encoding="utf-8",
        )
        source = (
            "$ErrorActionPreference = 'Stop'\n"
            f". {quoted(ROOT / 'test-disks/windows-fixture.ps1')}\n"
            "Write-FixturePhase test-fixture attach\n"
            "Invoke-FixturePhase -PhaseName attach -PhaseTimeoutSeconds 20 -PhaseAction {\n"
            "    $start = [Diagnostics.ProcessStartInfo]::new()\n"
            f"    $start.FileName = {quoted(sys.executable)}\n"
            "    $start.UseShellExecute = $false\n"
            f"    foreach ($a in {quoted(leaf)}, {quoted(ready)}, {quoted(marker)}) {{ $start.ArgumentList.Add($a) }}\n"
            "    $null = [Diagnostics.Process]::Start($start)\n"
            "    [Threading.Thread]::Sleep(60000)\n"
            "}\n"
        )
        # The overall deadline leaves room for a slow runner to start PowerShell
        # and load the helper before the phase begins: run 47443583897 spent
        # 22 s there and hit the overall deadline first. The phase (20 s plus
        # the watchdog's grace) still ends the producer well before 70 s.
        result = self.run_child(source, timeout=70, executable=pwsh, watch_phases=True)
        self.assertEqual(result.returncode, 124, result.stdout + result.stderr)
        self.assertEqual(self.report().get("timed_out_phase"), "attach", self.report())
        self.assertLess(self.report()["elapsed_seconds"], 68)
        self.assertIn("test-fixture attach", self.lifecycle.read_text())
        self.assertTrue(ready.exists(), "the descendant never started, so nothing was proven")
        # The leaf's own marker is at 40 s; the wait runs past it so a survivor
        # would have written by now.
        time.sleep(25)
        self.assertFalse(marker.exists(), "the blocked phase's descendant outlived the watchdog")

    def test_finished_phases_leave_a_normal_run_and_its_artifact(self):
        pwsh = shutil.which("pwsh")
        self.assertIsNotNone(pwsh, "install PowerShell with chore setup:tools")
        helper = str(ROOT / "test-disks/windows-fixture.ps1").replace("'", "''")
        artifact = self.work / "artifact"
        target = str(artifact).replace("'", "''")
        source = (
            "$ErrorActionPreference = 'Stop'\n"
            f". '{helper}'\n"
            "foreach ($n in 1..20) {\n"
            "    Invoke-FixturePhase -PhaseName \"quick-$n\" -PhaseTimeoutSeconds 30 -PhaseAction { }\n"
            "}\n"
            f"[IO.File]::WriteAllText('{target}', 'built')\n"
        )
        # 20 phases at 30 s each, and a busy Windows runner starts the
        # interpreter and runs each `quick-$n` phase in seconds: run 49426413981
        # gave the whole child 20 s and it was killed at 124 with every phase
        # still passing its own deadline. 90 s leaves each phase its own 30 s.
        result = self.run_child(source, timeout=90, executable=pwsh, watch_phases=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(artifact.read_text(), "built")
        self.assertEqual((self.logs / "phase.json").read_text().strip(), "null")

    def test_uninterruptible_phase_is_killed_and_retains_its_last_phase(self):
        pwsh = shutil.which("pwsh")
        self.assertIsNotNone(pwsh, "install PowerShell with chore setup:tools")
        helper = str(ROOT / "test-disks/windows-fixture.ps1").replace("'", "''")
        lifecycle = str(self.lifecycle).replace("'", "''")
        source = (
            "$ErrorActionPreference = 'Stop'\n"
            f". '{helper}'\n"
            f"[IO.File]::WriteAllText('{lifecycle}', 'phase=blocking-storage state=started')\n"
            "Invoke-FixturePhase -PhaseName blocking-storage -PhaseTimeoutSeconds 1 -PhaseAction {\n"
            "    [Threading.Thread]::Sleep(120000)\n"
            "}\n"
        )
        # The phase blocks for longer than ANY overall deadline below, so the
        # watchdog's overall deadline is the one that always ends it, on a
        # fast runner and a slow one alike. That deadline itself leaves room
        # for a slow Windows runner to start PowerShell and load the helper
        # before the child writes its lifecycle line: run 48908736256 spent
        # the whole 20 s there, and this case then failed on
        # `lifecycle.log` never having been written rather than on the phase
        # it is about. The phase's own 1 s timer cannot stop a
        # `[Threading.Thread]::Sleep`, which is the point of the case.
        deadline = 40
        started = time.monotonic()
        result = self.run_child(source, timeout=deadline, executable=pwsh)
        self.assertEqual(result.returncode, 124, result.stdout + result.stderr)
        self.assertLess(time.monotonic() - started, deadline + KILL_ALLOWANCE_SECONDS)
        self.assertTrue(self.report()["timed_out"])
        self.assertIsNotNone(self.report()["exit_code"])
        self.assertTrue(
            self.lifecycle.exists(),
            "the killed run left no lifecycle log, so nothing says which phase it was in",
        )
        self.assertIn("phase=blocking-storage state=started", self.lifecycle.read_text())
        self.assertIn("phase=blocking-storage state=started", result.stderr)

    def test_timeout_kills_descendants_not_just_the_parent(self):
        marker = self.work / "descendant survived"
        ready = self.work / "descendant started"
        # A busy Windows runner starts the fixture's interpreter in seconds, and
        # the kill must still land before the descendant's marker: run 49294275692
        # gave the child 1 s to spawn and write `ready`, and it had not. The
        # deadline and the descendant's own sleep move together, so the kill stays
        # well before the marker (8 s against 15 s) whatever the runner's speed.
        descendant = f"import pathlib,time; time.sleep(15); pathlib.Path({str(marker)!r}).write_text('alive')"
        source = (
            "import pathlib,subprocess,sys,time\n"
            f"subprocess.Popen([sys.executable, '-c', {descendant!r}])\n"
            f"pathlib.Path({str(ready)!r}).write_text('ready')\n"
            "time.sleep(30)\n"
        )
        result = self.run_child(source, timeout=8)
        self.assertEqual(result.returncode, 124, result.stdout + result.stderr)
        self.assertTrue(ready.exists())
        time.sleep(12)
        self.assertFalse(marker.exists(), "the owned descendant outlived the watchdog")

    def test_timeout_kills_orphans_started_up_to_the_deadline(self):
        # Until the deadline the fixture starts intermediate processes in a
        # tight loop. Each starts a leaf and exits at once, so every leaf
        # but the last is an orphan before the watchdog fires. A kill that
        # walks parent links from the fixture process (taskkill /T) cannot
        # reach an orphan; only ownership taken at creation (a Windows job
        # object, a POSIX process group) can.
        #
        # The deadline leaves room for a slow Windows runner to start the
        # fixture's interpreter and one intermediate before it fires: run
        # 49008974139 gave it 1 s, and no orphan existed yet when it ended.
        # A leaf writes only once the test releases it, after the watchdog
        # has returned, so a longer deadline cannot let an early leaf write
        # before the kill and pass for a survivor.
        leaves = self.work / "leaves"
        leaves.mkdir()
        orphaned = self.work / "first orphan started"
        release = self.work / "release the leaves"
        leaf = (
            "import pathlib,sys,time\n"
            "release = pathlib.Path(sys.argv[2])\n"
            "end = time.monotonic() + 300\n"
            "while not release.exists() and time.monotonic() < end:\n"
            "    time.sleep(0.1)\n"
            "pathlib.Path(sys.argv[1]).write_text('alive')\n"
        )
        middle = f"import subprocess,sys; subprocess.Popen([sys.executable, '-c', {leaf!r}, *sys.argv[1:]])"
        source = (
            "import pathlib,subprocess,sys\n"
            f"leaves = pathlib.Path({str(leaves)!r})\n"
            "started = 0\n"
            "while True:\n"
            f"    subprocess.run([sys.executable, '-c', {middle!r}, str(leaves / f'leaf {{started}}'), {str(release)!r}])\n"
            "    started += 1\n"
            "    if started == 1:\n"
            f"        pathlib.Path({str(orphaned)!r}).write_text('orphaned')\n"
        )
        result = self.run_child(source, timeout=15)
        self.assertEqual(result.returncode, 124, result.stdout + result.stderr)
        self.assertTrue(orphaned.exists(), "no orphan was started before the deadline")
        release.write_text("released")
        time.sleep(5)
        survivors = sorted(path.name for path in leaves.iterdir())
        self.assertEqual(survivors, [], "orphaned descendants outlived the watchdog")

    def test_invalid_timeout_is_refused(self):
        result = self.run_child("raise SystemExit('must not run')", timeout=0)
        self.assertEqual(result.returncode, 2)
        self.assertIn("timeout", result.stderr)

    def test_failed_launch_has_a_retained_verdict(self):
        result = self.run_child("", executable=str(self.work / "missing executable"))
        self.assertEqual(result.returncode, 127, result.stdout + result.stderr)
        self.assertIsNone(self.report()["exit_code"])
        self.assertIn("missing executable", self.report()["error"])


if __name__ == "__main__":
    unittest.main()
