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


class FixtureProcess(unittest.TestCase):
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
        return subprocess.run(
            [sys.executable, str(RUNNER), "--timeout-seconds", str(timeout),
             "--log-dir", str(self.logs), "--lifecycle", str(self.lifecycle),
             *(["--watch-phases"] if watch_phases else []), "--", *arguments],
            capture_output=True, text=True, timeout=25,
        )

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
            "phase = {'id': 'phase-7', 'name': 'win-read', 'seconds': 1}\n"
            "state = pathlib.Path(os.environ['NTFS_FIXTURE_PHASE_STATE'])\n"
            "state.write_text(json.dumps(phase))\n"
            "time.sleep(0.5)\n"
            "state.write_text('{')\n"
            "time.sleep(30)\n"
        )
        started = time.monotonic()
        result = self.run_child(source, timeout=15, watch_phases=True)
        self.assertEqual(result.returncode, 124, result.stdout + result.stderr)
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(self.report()["timed_out_phase"], "win-read")
        self.assertIn("win-read", result.stderr)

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
            "    [Threading.Thread]::Sleep(30000)\n"
            "}\n"
        )
        started = time.monotonic()
        result = self.run_child(source, timeout=20, executable=pwsh)
        self.assertEqual(result.returncode, 124, result.stdout + result.stderr)
        self.assertLess(time.monotonic() - started, 60)
        self.assertTrue(self.report()["timed_out"])
        self.assertIsNotNone(self.report()["exit_code"])
        self.assertIn("phase=blocking-storage state=started", self.lifecycle.read_text())
        self.assertIn("phase=blocking-storage state=started", result.stderr)

    def test_powershell_phase_deadline_covers_uninterruptible_storage(self):
        pwsh = shutil.which("pwsh")
        self.assertIsNotNone(pwsh, "install PowerShell with chore setup:tools")
        helper = str(ROOT / "test-disks/windows-fixture.ps1").replace("'", "''")
        source = (
            "$ErrorActionPreference = 'Stop'\n"
            f". '{helper}'\n"
            "Write-FixturePhase test-fixture attach\n"
            "Invoke-FixturePhase -PhaseName attach -PhaseTimeoutSeconds 1 -PhaseAction {\n"
            "    [Threading.Thread]::Sleep(30000)\n"
            "}\n"
        )
        result = self.run_child(source, timeout=20, executable=pwsh, watch_phases=True)
        self.assertEqual(result.returncode, 124, result.stdout + result.stderr)
        self.assertEqual(self.report()["timed_out_phase"], "attach")
        self.assertLess(self.report()["elapsed_seconds"], 15)
        self.assertIn("test-fixture attach", self.lifecycle.read_text())

    def test_timeout_kills_descendants_not_just_the_parent(self):
        marker = self.work / "descendant survived"
        ready = self.work / "descendant started"
        descendant = f"import pathlib,time; time.sleep(3); pathlib.Path({str(marker)!r}).write_text('alive')"
        source = (
            "import pathlib,subprocess,sys,time\n"
            f"subprocess.Popen([sys.executable, '-c', {descendant!r}])\n"
            f"pathlib.Path({str(ready)!r}).write_text('ready')\n"
            "time.sleep(30)\n"
        )
        result = self.run_child(source, timeout=1)
        self.assertEqual(result.returncode, 124, result.stdout + result.stderr)
        self.assertTrue(ready.exists())
        time.sleep(3.5)
        self.assertFalse(marker.exists(), "the owned descendant outlived the watchdog")

    def test_timeout_kills_orphans_started_up_to_the_deadline(self):
        # Until the deadline the fixture starts intermediate processes in a
        # tight loop. Each starts a leaf and exits at once, so every leaf
        # but the last is an orphan before the watchdog fires. A kill that
        # walks parent links from the fixture process (taskkill /T) cannot
        # reach an orphan; only ownership taken at creation (a Windows job
        # object, a POSIX process group) can.
        leaves = self.work / "leaves"
        leaves.mkdir()
        orphaned = self.work / "first orphan started"
        leaf = "import pathlib,sys,time; time.sleep(3); pathlib.Path(sys.argv[1]).write_text('alive')"
        middle = f"import subprocess,sys; subprocess.Popen([sys.executable, '-c', {leaf!r}, sys.argv[1]])"
        source = (
            "import pathlib,subprocess,sys\n"
            f"leaves = pathlib.Path({str(leaves)!r})\n"
            "started = 0\n"
            "while True:\n"
            f"    subprocess.run([sys.executable, '-c', {middle!r}, str(leaves / f'leaf {{started}}')])\n"
            "    started += 1\n"
            "    if started == 1:\n"
            f"        pathlib.Path({str(orphaned)!r}).write_text('orphaned')\n"
        )
        result = self.run_child(source, timeout=1)
        self.assertEqual(result.returncode, 124, result.stdout + result.stderr)
        self.assertTrue(orphaned.exists(), "no orphan was started before the deadline")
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
