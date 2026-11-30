#!/usr/bin/env python3
"""Keep disk images on disk in the Rust tests.

Three things are refused unless the allowlist names them with a reason:

- a whole-file read (`std::fs::read` and its spellings) in the tests and
  the source files that read images;
- an in-memory image device: a type implementing `BlockIo`, `BlockRead` or
  `BlockDevice` whose storage is a `Vec<u8>`, a byte array or a map, with no
  file behind it, in the tests, the fuzz harness and the library's own
  `#[cfg(test)]` code;
- a byte buffer larger than 1 MiB made with `vec![...; N]`, where `N` is a
  constant the file spells out: a whole volume held in memory.

A toy device of a few KiB that models one structure belongs in the
allowlist with the reason it is small.
"""

import argparse
import pathlib
import re
import sys


def masked(source):
    pattern = re.compile(
        r'//[^\n]*|/\*|r(\#*)".*?"\1|'
        r"'(?:\\(?:u\{[0-9A-Fa-f_]+\}|x[0-9A-Fa-f]{2}|[^\n])|[^'\\\n])'|"
        r'"(?:\\.|[^"\\])*"',
        flags=re.S,
    )
    pieces = []
    position = 0
    while match := pattern.search(source, position):
        pieces.append(source[position:match.start()])
        end = match.end()
        if match[0] == "/*":
            depth = 1
            while depth and end < len(source):
                if source.startswith("/*", end):
                    depth += 1
                    end += 2
                elif source.startswith("*/", end):
                    depth -= 1
                    end += 2
                else:
                    end += 1
        pieces.append(re.sub(r"[^\n]", " ", source[match.start():end]))
        position = end
    pieces.append(source[position:])
    return "".join(pieces)


def normalized(expression):
    return re.sub(r"\s+", "", expression)


def calls(source):
    code = masked(source)
    modules = {"fs"}
    names = set()
    for imports in re.findall(r"use\s+(?:::)?std\s*::([^;]+);", code):
        if not re.search(r"\bfs\b", imports):
            continue
        modules.update(re.findall(r"\bfs\s+as\s+(\w+)", imports))
        for match in re.finditer(r"\bread\b(?:\s+as\s+(\w+))?", imports):
            names.add(match[1] or "read")
    qualified = r"(?:std\s*::\s*)?(?:" + "|".join(sorted(modules)) + r")\s*::\s*read"
    alternatives = [qualified, *map(re.escape, sorted(names))]
    pattern = r"(?<![\w:.])(?:::)?(?:" + "|".join(alternatives) + r")(?:\s*::\s*<[^;(){}]*>)?\s*\("
    for match in re.finditer(pattern, code):
        position = match.end()
        depth = 1
        while position < len(code) and depth:
            depth += (code[position] == "(") - (code[position] == ")")
            position += 1
        yield source.count("\n", 0, match.start()) + 1, normalized(source[match.start():position])


MIB = 1 << 20
DEVICE_TRAITS = ("BlockIo", "BlockRead", "BlockDevice")
FILE_BACKED = re.compile(r"\b(?:File|FileDevice|PathIo|ScratchVolume|ImageSnapshot|PatchedImage|ImageBytes)\b")
WRAPPERS = re.compile(r"^(?:(?:std|core|alloc)\s*::\s*)?(?:(?:sync|rc|cell|boxed)\s*::\s*)?"
                      r"(?:Arc|Rc|Mutex|RwLock|RefCell|Cell|Box|UnsafeCell)\s*<(.*)>$", re.S)
STORAGE = re.compile(r"^(?:Vec\s*<\s*u8\s*>|\[\s*u8\s*;.*\]|(?:(?:std\s*::\s*)?collections\s*::\s*)?(?:BTreeMap|HashMap)\s*<.*>)$", re.S)


def matching(code, start, opening, closing):
    """The index just past the bracket that closes the one at `start`."""
    depth = 0
    for position in range(start, len(code)):
        if code[position] == opening:
            depth += 1
        elif code[position] == closing:
            depth -= 1
            if depth == 0:
                return position + 1
    return len(code)


def top_level(text, separator=","):
    """`text` split at separators outside any bracket."""
    pieces, depth, current = [], 0, []
    for character in text:
        if character in "<([{":
            depth += 1
        elif character in ">)]}":
            depth -= 1
        if character == separator and depth == 0:
            pieces.append("".join(current))
            current = []
        else:
            current.append(character)
    pieces.append("".join(current))
    return [piece.strip() for piece in pieces if piece.strip()]


def field_types(body, named):
    for field in top_level(body):
        field = re.sub(r"#\[[^\]]*\]", "", field).strip()
        field = re.sub(r"^pub(?:\s*\([^)]*\))?\s+", "", field)
        if named:
            name, colon, kind = field.partition(":")
            if not colon:
                continue
            field = kind
        yield field.strip()


def is_storage(kind):
    while (wrapped := WRAPPERS.match(kind.strip())):
        kind = wrapped[1]
    return bool(STORAGE.match(kind.strip()))


def type_definitions(code, name):
    """Each struct or enum `name` in `code`: its offset and field types."""
    for match in re.finditer(r"\b(struct|enum)\s+" + re.escape(name) + r"\b", code):
        position = match.end()
        if code[position:].lstrip().startswith("<"):
            position = matching(code, code.index("<", position), "<", ">")
        rest = code[position:]
        opening = re.search(r"[({;]", rest)
        if not opening or opening[0] == ";":
            yield match.start(), match[1], []
            continue
        start = position + opening.start()
        end = matching(code, start, *("()" if opening[0] == "(" else "{}"))
        body = code[start + 1:end - 1]
        if match[1] == "struct":
            yield match.start(), match[1], list(field_types(body, opening[0] == "{"))
            continue
        kinds = []
        for variant in top_level(body):
            payload = re.search(r"[({]", variant)
            if payload:
                close = matching(variant, payload.start(), *("()" if payload[0] == "(" else "{}"))
                kinds.extend(field_types(variant[payload.start() + 1:close - 1], payload[0] == "{"))
        yield match.start(), match[1], kinds


def memory_devices(code):
    """In-memory image devices: (offset, `struct Name`) for each."""
    names = set()
    traits = "|".join(DEVICE_TRAITS)
    pattern = r"\bimpl\b(?:\s*<[^{]*?>)?\s+(?:[\w:]+\s*::\s*)?(?:" + traits + r")\b(?:\s*<[^{]*?>)?\s+for\s+&?\s*(?:mut\s+)?(\w+)"
    for match in re.finditer(pattern, code):
        names.add(match[1])
    for name in sorted(names):
        for start, keyword, kinds in type_definitions(code, name):
            if any(is_storage(kind) for kind in kinds) and not any(FILE_BACKED.search(kind) for kind in kinds):
                yield start, f"{keyword} {name}"


def evaluate(expression, constants, depth=0):
    """The value of a constant length expression, or None."""
    expression = re.sub(r"\bas\s+(?:usize|u64|u32|i64|i32)\b", "", expression)
    expression = expression.replace("_", "") if re.fullmatch(r"[\d_]+", expression.strip()) else expression
    expression = re.sub(r"(?<=\d)_(?=\d)", "", expression)
    expression = re.sub(r"\b(\d+)(?:u8|u16|u32|u64|usize|i32|i64)\b", r"\1", expression)
    if depth < 4:
        for name in set(re.findall(r"\b[A-Za-z_]\w*\b", expression)):
            if name in constants:
                value = evaluate(constants[name], constants, depth + 1)
                if value is None:
                    return None
                expression = re.sub(r"\b" + name + r"\b", str(value), expression)
    if not re.fullmatch(r"[\d\s+*()<>-]+", expression) or not re.search(r"\d", expression):
        return None
    try:
        value = eval(expression, {"__builtins__": {}})
    except Exception:
        return None
    return value if isinstance(value, int) else None


def large_buffers(code):
    """`vec![value; N]` with a constant N above 1 MiB: (offset, expression)."""
    for match in re.finditer(r"\bvec!\s*\[", code):
        end = matching(code, match.end() - 1, "[", "]")
        parts = top_level(code[match.end():end - 1], ";")
        if len(parts) != 2:
            continue
        before = code[:match.start()]
        constants = {}
        for definition in re.finditer(r"\b(?:const|let|static)\s+(?:mut\s+)?(\w+)\s*(?::\s*[\w<>\[\]; ]+)?=\s*([^;]+);", before):
            constants[definition[1]] = definition[2]
        size = evaluate(parts[1], constants)
        if size is not None and size > MIB:
            yield match.start(), code[match.start():end]


def test_regions(source, code, path, test_files):
    """The spans of `code` compiled only for tests: all of it outside src/,
    or a file `lib.rs` declares under `#[cfg(test)]`; otherwise each
    `#[cfg(test)]` module."""
    if not path.startswith("src/") or path in test_files:
        return [(0, len(code))]
    regions = []
    for match in re.finditer(r"#\[cfg\(test\)\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{", code):
        regions.append((match.start(), matching(code, match.end() - 1, "{", "}")))
    return regions


def cfg_test_files(root):
    """Source files the library compiles only under `#[cfg(test)]`."""
    files = set()
    for parent in (root / "src").rglob("*.rs"):
        code = masked(parent.read_text(encoding="utf-8"))
        for match in re.finditer(r"#\[cfg\(test\)\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*;", code):
            directory = parent.parent if parent.name in ("lib.rs", "main.rs", "mod.rs") else parent.with_suffix("")
            for candidate in (directory / f"{match[1]}.rs", directory / match[1] / "mod.rs"):
                if candidate.exists():
                    files.add(candidate.relative_to(root).as_posix())
    return files


def memory_images(source, path, test_files):
    """In-memory devices and whole-volume buffers in the test code of one
    file: (line, expression, what) for each."""
    code = masked(source)
    for start, end in test_regions(source, code, path, test_files):
        region = code[start:end]
        for offset, expression in memory_devices(region):
            yield source.count("\n", 0, start + offset) + 1, normalized(expression), "in-memory image device"
        for offset, expression in large_buffers(region):
            yield source.count("\n", 0, start + offset) + 1, normalized(source[start + offset:start + offset + len(expression)]), "volume-sized buffer"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parent.parent)
    args = parser.parse_args()
    allowlist = args.root / "tests/scripts/whole-read-allowlist.txt"
    allowed = {}
    for number, line in enumerate(allowlist.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        entry, separator, reason = line.partition(" # ")
        parts = entry.split(":", 2)
        if not separator or not reason.strip() or len(parts) != 3 or not parts[1].isdigit():
            print(f"{allowlist}:{number}: expected path:line:call # small-file reason", file=sys.stderr)
            return 1
        path, line, expression = parts
        allowed[(path, int(line), normalized(expression))] = reason
    violations = 0
    seen = set()
    paths = list((args.root / "tests").rglob("*.rs"))
    paths.extend(path for path in [
        args.root / "src/mft_inventory.rs",
        args.root / "src/cli/ntfs/inventory.rs",
        args.root / "src/rescue.rs",
        args.root / "src/cli/ntfs/device.rs",
        args.root / "src/index_slack.rs",
    ] if path.exists())
    for path in sorted(paths):
        relative = path.relative_to(args.root).as_posix()
        for line, expression in calls(path.read_text(encoding="utf-8")):
            key = (relative, line, expression)
            seen.add(key)
            if key not in allowed:
                print(f"{relative}:{line}: whole-file read {expression}; use common's streaming image helpers", file=sys.stderr)
                violations += 1
    test_files = cfg_test_files(args.root) if (args.root / "src").is_dir() else set()
    device_paths = []
    for directory in ("tests", "src", "fuzz"):
        if (args.root / directory).is_dir():
            device_paths.extend(
                path for path in (args.root / directory).rglob("*.rs")
                if "target" not in path.relative_to(args.root).parts
            )
    for path in sorted(device_paths):
        relative = path.relative_to(args.root).as_posix()
        for line, expression, what in memory_images(path.read_text(encoding="utf-8"), relative, test_files):
            key = (relative, line, expression)
            seen.add(key)
            if key not in allowed:
                print(f"{relative}:{line}: {what} {expression}; keep the volume on disk (common::ScratchVolume)", file=sys.stderr)
                violations += 1
    for path, line, expression in sorted(allowed.keys() - seen):
        print(f"{allowlist}: stale exception {path}:{line}:{expression}", file=sys.stderr)
        violations += 1
    if violations:
        return 1
    print("whole-image reads: every whole-file read, in-memory device and volume-sized buffer has a small-file exception")
    return 0


if __name__ == "__main__":
    sys.exit(main())
