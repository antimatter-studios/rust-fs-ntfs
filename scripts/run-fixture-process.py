"""Bound a fixture producer independently of its PowerShell pipeline."""

import argparse
import json
import os
import pathlib
import signal
import subprocess
import sys
import time


def deadline(value):
    seconds = int(value)
    if not 1 <= seconds <= 240:
        raise argparse.ArgumentTypeError("timeout must be between 1 and 240 seconds")
    return seconds


def terminate_tree(process, diagnostics):
    errors = []
    try:
        if os.name == "nt":
            taskkill = pathlib.Path(os.environ["SystemRoot"]) / "System32/taskkill.exe"
            killed = subprocess.run(
                [str(taskkill), "/PID", str(process.pid), "/T", "/F"],
                stdout=diagnostics, stderr=subprocess.STDOUT, timeout=10, check=False,
            )
            if killed.returncode != 0:
                errors.append(f"taskkill exited {killed.returncode}")
            if process.poll() is None:
                process.kill()
        else:
            os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except (OSError, KeyError, subprocess.TimeoutExpired) as error:
        errors.append(str(error))
        try:
            if process.poll() is None:
                process.kill()
        except OSError as kill_error:
            errors.append(str(kill_error))
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        errors.append("the owned fixture process did not exit after termination")
    return errors


def last_phase(path):
    try:
        with path.open("rb") as stream:
            stream.seek(0, os.SEEK_END)
            stream.seek(max(0, stream.tell() - 8192))
            lines = stream.read().decode("utf-8", errors="replace").splitlines()
        return lines[-1] if lines else "lifecycle log is empty"
    except OSError as error:
        return f"lifecycle log unavailable: {error}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeout-seconds", type=deadline, required=True)
    parser.add_argument("--log-dir", type=pathlib.Path, required=True)
    parser.add_argument("--lifecycle", type=pathlib.Path, required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    arguments = parser.parse_args()
    command = arguments.command
    if command[:1] == ["--"]:
        command = command[1:]
    if not command:
        parser.error("a fixture command is required after --")

    arguments.log_dir.mkdir(parents=True, exist_ok=True)
    result = {"exit_code": None, "timed_out": False, "pid": None, "error": ""}
    started = time.monotonic()
    verdict = 127
    with (arguments.log_dir / "stdout.log").open("wb") as stdout:
        with (arguments.log_dir / "stderr.log").open("wb") as stderr:
            options = (
                {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
                if os.name == "nt" else {"start_new_session": True}
            )
            try:
                process = subprocess.Popen(command, stdout=stdout, stderr=stderr, **options)
            except OSError as error:
                result["error"] = f"cannot launch {command[0]}: {error}"
            else:
                result["pid"] = process.pid
                try:
                    result["exit_code"] = process.wait(timeout=arguments.timeout_seconds)
                    verdict = result["exit_code"]
                    if verdict < 0:
                        verdict = 128 - verdict
                except subprocess.TimeoutExpired:
                    result["timed_out"] = True
                    errors = terminate_tree(process, stderr)
                    result["exit_code"] = process.returncode
                    result["error"] = "; ".join(errors)
                    verdict = 124 if process.returncode is not None else 125
    result["elapsed_seconds"] = round(time.monotonic() - started, 3)
    result["last_phase"] = last_phase(arguments.lifecycle)
    (arguments.log_dir / "result.json").write_text(
        json.dumps(result, indent=2) + "\n", encoding="utf-8",
    )
    if result["timed_out"]:
        print(f"fixture-process: timed out after {arguments.timeout_seconds}s; {result['last_phase']}", file=sys.stderr)
    elif not result["error"]:
        print(f"fixture-process: exited {verdict} after {result['elapsed_seconds']}s")
    if result["error"]:
        print(f"fixture-process: {result['error']}", file=sys.stderr)
    print(f"fixture-process: diagnostics retained in {arguments.log_dir}")
    return verdict


if __name__ == "__main__":
    raise SystemExit(main())
