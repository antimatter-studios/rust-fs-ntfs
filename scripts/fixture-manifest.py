"""Write and check the SHA-256 manifest of a fixture artifact.

actions/download-artifact can end its step with success before it has written
every file (actions/download-artifact#454). Run 47351656101 downloaded
ntfs-windows-native-read-fixtures for 93 s, never logged the completion line,
and the job went on with a partial test-disks; the next step failed for a
missing file, blaming the producer. The producer now lists every file it
uploads with its SHA-256, and each consumer checks the list right after the
download, so a short download fails there and says so.

  write MANIFEST --paths-from-env NAME [--github-output KEY]
      Hash every file under the paths in environment variable NAME (one per
      line, files or directories) into MANIFEST, as `sha256<TAB>path` with
      the path relative to MANIFEST's directory. With --github-output, also
      set KEY in $GITHUB_OUTPUT to those paths plus MANIFEST, for an upload
      step's `path:`, so the list is written once.
  check MANIFEST --artifact NAME
      Every file MANIFEST lists exists beside it with that SHA-256.
"""

import argparse
import hashlib
import os
import pathlib
import sys
import uuid


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def files_under(path):
    if path.is_dir():
        return sorted(child for child in path.rglob("*") if child.is_file())
    return [path]


def write(arguments):
    manifest = arguments.manifest
    listed = [line.strip() for line in os.environ.get(arguments.paths_from_env, "").splitlines()]
    listed = [line for line in listed if line]
    if not listed:
        sys.exit(f"fixture-manifest: ${arguments.paths_from_env} lists no fixture paths")
    base = manifest.parent.resolve()
    rows = {}
    for entry in listed:
        path = pathlib.Path(entry)
        if not path.exists():
            sys.exit(f"fixture-manifest: {entry} was not produced")
        for file in files_under(path):
            if file.resolve() == manifest.resolve():
                continue
            try:
                relative = file.resolve().relative_to(base).as_posix()
            except ValueError:
                sys.exit(f"fixture-manifest: {file} is outside {manifest.parent}, where the manifest is")
            rows[relative] = sha256(file)
    manifest.write_text("".join(f"{rows[path]}\t{path}\n" for path in sorted(rows)), encoding="utf-8", newline="\n")
    print(f"fixture-manifest: {len(rows)} file(s) listed in {manifest}")
    if arguments.github_output:
        output = os.environ.get("GITHUB_OUTPUT")
        if not output:
            sys.exit("fixture-manifest: --github-output needs $GITHUB_OUTPUT")
        delimiter = f"EOF_{uuid.uuid4().hex}"
        paths = "\n".join([*listed, manifest.as_posix()])
        with open(output, "a", encoding="utf-8") as stream:
            stream.write(f"{arguments.github_output}<<{delimiter}\n{paths}\n{delimiter}\n")


def check(arguments):
    manifest = arguments.manifest
    incomplete = f"artifact download incomplete: {arguments.artifact}"
    if not manifest.is_file():
        print(f"{incomplete}: its manifest {manifest} is missing", file=sys.stderr)
        return 1
    rows = [line.split("\t", 1) for line in manifest.read_text(encoding="utf-8").splitlines() if line]
    if not rows or any(len(row) != 2 for row in rows):
        print(f"{incomplete}: its manifest {manifest} is empty or malformed", file=sys.stderr)
        return 1
    missing, wrong = [], []
    for expected, relative in rows:
        path = manifest.parent / relative
        if not path.is_file():
            missing.append(relative)
        elif sha256(path) != expected:
            wrong.append(relative)
    if missing or wrong:
        print(f"{incomplete}: {len(missing)} of {len(rows)} file(s) missing, "
              f"{len(wrong)} with the wrong SHA-256", file=sys.stderr)
        for relative in missing:
            print(f"  missing: {relative}", file=sys.stderr)
        for relative in wrong:
            print(f"  wrong SHA-256: {relative}", file=sys.stderr)
        return 1
    print(f"fixture-manifest: {arguments.artifact}: all {len(rows)} file(s) present with their SHA-256")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    writing = commands.add_parser("write")
    writing.add_argument("manifest", type=pathlib.Path)
    writing.add_argument("--paths-from-env", required=True)
    writing.add_argument("--github-output")
    checking = commands.add_parser("check")
    checking.add_argument("manifest", type=pathlib.Path)
    checking.add_argument("--artifact", required=True)
    arguments = parser.parse_args()
    if arguments.command == "write":
        write(arguments)
        return 0
    return check(arguments)


if __name__ == "__main__":
    raise SystemExit(main())
