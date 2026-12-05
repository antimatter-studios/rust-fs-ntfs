#!/usr/bin/env python3
"""Every test a cargo test log ran, by name, with its outcome.

    test-outcomes.py list LOG [OUT]      write `name<TAB>outcome`, sorted
    test-outcomes.py compare BASE NEW    list added, removed and changed tests

A count says how many tests passed, not which. Two runs with the same count
can still differ: one test lost and another gained, or a pass that became an
ignore. This list names every one, so two runs can be compared test by test.

A name is the test's target as cargo's `Running` line gives it, without the
build hash, then `::`, then libtest's test name:

    tests/ads.rs::reads_named_stream                    ok
    unittests src/lib.rs::attr_io::tests::iter_stops    ok
    Doc-tests fs_ntfs::src/lib.rs - open (line 12)      ok

The target is part of the name because two test files may hold tests of the
same name. For the combined integration executable, the first module names
the original target file so lists can still be compared across the change.
The outcome is libtest's word: `ok`, `FAILED` or `ignored`.

`list` fails, writing nothing, when the log does not account for itself: a
target whose `running N tests` disagrees with the outcomes found under it,
a test that has two outcomes, or a log with no tests at all. A list that
quietly missed a line would hide exactly the change it exists to show.

`compare` exits 0 only when both lists hold the same names with the same
outcomes, and prints each difference otherwise. Both lists must contain at
least one test, unique names, and recognized outcomes.
"""
import re
import sys

ANSI = re.compile(r"\x1b\[[0-9;]*m")
RUNNING = re.compile(r"^\s+Running (.+?)(?: \([^()]*\))?$")
DOCTESTS = re.compile(r"^\s+(Doc-tests \S+)$")
COUNT = re.compile(r"^running (\d+) tests?$")
OUTCOME = re.compile(r"^test (.+) \.\.\. (ok|FAILED|ignored)(?:, .*)?$")


def parse(path):
    outcomes = {}
    target = None
    expected = {}
    seen = {}
    with open(path, encoding="utf-8", errors="replace") as log:
        for raw in log:
            line = ANSI.sub("", raw.rstrip("\n"))
            m = RUNNING.match(line) or DOCTESTS.match(line)
            if m:
                target = m.group(1)
                if target in expected:
                    raise SystemExit(f"test-outcomes: {path}: target ran twice: {target}")
                expected[target] = None
                seen[target] = 0
                continue
            m = COUNT.match(line)
            if m and target is not None and expected[target] is None:
                expected[target] = int(m.group(1))
                continue
            m = OUTCOME.match(line)
            if m:
                if target is None:
                    raise SystemExit(f"test-outcomes: {path}: a test outcome before any target: {line}")
                test = m.group(1)
                if target.replace("\\", "/") == "tests/main.rs":
                    module, sep, nested_name = test.partition("::")
                    if not sep:
                        raise SystemExit(f"test-outcomes: {path}: missing integration module: {test}")
                    name = f"tests/{module}.rs::{nested_name}"
                else:
                    name = f"{target}::{test}"
                if name in outcomes:
                    raise SystemExit(f"test-outcomes: {path}: two outcomes for {name}")
                outcomes[name] = m.group(2)
                seen[target] += 1
    for target, want in expected.items():
        if want is None:
            raise SystemExit(f"test-outcomes: {path}: {target} has no `running N tests` line")
        if seen[target] != want:
            raise SystemExit(
                f"test-outcomes: {path}: {target} ran {want} tests but {seen[target]} outcomes were found")
    if not outcomes:
        raise SystemExit(f"test-outcomes: {path}: no test outcomes found")
    return outcomes


def read_list(path):
    rows = {}
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            name, sep, outcome = line.rstrip("\n").rpartition("\t")
            if not sep or not name or "\t" in name:
                raise SystemExit(f"test-outcomes: {path}:{n}: not `name<TAB>outcome`")
            if outcome not in ("ok", "FAILED", "ignored"):
                raise SystemExit(f"test-outcomes: {path}:{n}: invalid outcome {outcome!r}")
            if name in rows:
                raise SystemExit(f"test-outcomes: {path}:{n}: duplicate test {name}")
            rows[name] = outcome
    if not rows:
        raise SystemExit(f"test-outcomes: {path}: no test outcomes found")
    return rows


def main(argv):
    if len(argv) in (2, 3) and argv[0] == "list":
        outcomes = parse(argv[1])
        text = "".join(f"{name}\t{outcomes[name]}\n" for name in sorted(outcomes))
        if len(argv) == 3:
            with open(argv[2], "w", encoding="utf-8") as out:
                out.write(text)
        else:
            sys.stdout.write(text)
        return 0
    if len(argv) == 3 and argv[0] == "compare":
        base, new = read_list(argv[1]), read_list(argv[2])
        added = sorted(set(new) - set(base))
        removed = sorted(set(base) - set(new))
        changed = sorted(n for n in set(base) & set(new) if base[n] != new[n])
        for name in added:
            print(f"added\t{name}\t{new[name]}")
        for name in removed:
            print(f"removed\t{name}\t{base[name]}")
        for name in changed:
            print(f"changed\t{name}\t{base[name]} -> {new[name]}")
        print(f"test-outcomes: {len(base)} before, {len(new)} after: "
              f"{len(added)} added, {len(removed)} removed, {len(changed)} changed")
        return 1 if added or removed or changed else 0
    print(__doc__.split("\n\n")[1], file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
