#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
mkdir -p "$scratch/tests/scripts"
printf '# No exceptions\n' > "$scratch/tests/scripts/whole-read-allowlist.txt"
for call in 'std::fs::read(&image)' 'fs::read(&disk)' $'std::fs::read(\n &unknown\n)' \
    'use std::fs::read; read(&image)' 'use std::fs::read as load; load(&image)' \
    'use std::fs::{self, read as load}; load(&image)' 'use std::fs as diskfs; diskfs::read(&image)' \
    '::std::fs::read(&image)' 'use std::{fs::read as load}; load(&image)' \
    'use std::{fs as diskfs}; diskfs::read(&image)' 'use std :: fs :: read as load; load(&image)' \
    'std::fs::read::<_>(&image)' 'use std::fs::read as load; load::<_>(&image)'; do
    printf 'fn example() { %s; }\n' "$call" > "$scratch/tests/example.rs"
    if python3 "$ROOT/scripts/check-whole-image-reads.py" --root "$scratch" > "$scratch/result" 2>&1; then
        echo "whole-image guard missed: $call" >&2
        exit 1
    fi
    grep -q 'tests/example.rs:1:' "$scratch/result"
done
printf 'fn example() { std::fs::read(&tiny_seed); }\n' > "$scratch/tests/example.rs"
printf 'tests/example.rs:1:std::fs::read(&tiny_seed) # A fixed eight-byte regression seed.\n' \
    > "$scratch/tests/scripts/whole-read-allowlist.txt"
python3 "$ROOT/scripts/check-whole-image-reads.py" --root "$scratch"
printf '\nfn example() { std::fs::read(&tiny_seed); }\n' > "$scratch/tests/example.rs"
if python3 "$ROOT/scripts/check-whole-image-reads.py" --root "$scratch" > "$scratch/result" 2>&1; then
    echo "whole-image guard allowed a different call site to reuse an exception" >&2
    exit 1
fi
grep -q 'tests/example.rs:2:' "$scratch/result"
printf '# No exceptions\n' > "$scratch/tests/scripts/whole-read-allowlist.txt"
printf 'const EXAMPLE: &str = "std::fs::read(&image)"; // fs::read(&disk)\n' > "$scratch/tests/example.rs"
python3 "$ROOT/scripts/check-whole-image-reads.py" --root "$scratch"
mkdir -p "$scratch/src"
printf 'fn example() { std::fs::read(&image); }\n' > "$scratch/src/mft_inventory.rs"
if python3 "$ROOT/scripts/check-whole-image-reads.py" --root "$scratch" > "$scratch/result" 2>&1; then
    echo "whole-image guard missed a source-embedded unit-test read" >&2
    exit 1
fi
grep -q 'src/mft_inventory.rs:1:' "$scratch/result"
rm -f "$scratch/src/mft_inventory.rs"
printf '# No exceptions\n' > "$scratch/tests/scripts/whole-read-allowlist.txt"
# In-memory image devices and volume-sized buffers are refused wherever
# test code lives: tests/, the fuzz harness, and src/'s #[cfg(test)] code.
refused() {
    local file="$1" source="$2" line="${3:-1}"
    mkdir -p "$(dirname "$scratch/$file")"
    printf '%s\n' "$source" > "$scratch/$file"
    if python3 "$ROOT/scripts/check-whole-image-reads.py" --root "$scratch" > "$scratch/result" 2>&1; then
        echo "whole-image guard missed an in-memory image in $file: $source" >&2
        exit 1
    fi
    grep -q "$file:$line:" "$scratch/result"
    rm -f "$scratch/$file"
}
accepted() {
    local file="$1" source="$2"
    mkdir -p "$(dirname "$scratch/$file")"
    printf '%s\n' "$source" > "$scratch/$file"
    if ! python3 "$ROOT/scripts/check-whole-image-reads.py" --root "$scratch" > "$scratch/result" 2>&1; then
        echo "whole-image guard refused what it should accept in $file: $source" >&2
        cat "$scratch/result" >&2
        exit 1
    fi
    rm -f "$scratch/$file"
}
refused tests/example.rs 'struct Mem(Vec<u8>); impl BlockIo for Mem {}'
refused tests/example.rs 'struct MemDev { buf: Vec<u8> } impl fs_ntfs::block_io::BlockIo for MemDev {}'
refused tests/example.rs 'struct Memory(Arc<Mutex<Vec<u8>>>); impl BlockRead for Memory {}'
refused tests/example.rs 'struct Sparse { blocks: std::collections::BTreeMap<u64, Vec<u8>> } impl fs_core::BlockDevice for Sparse {}'
refused tests/example.rs 'enum Volume { Bytes(Vec<u8>) } impl BlockIo for Volume {}'
refused tests/example.rs $'const SIZE: u64 = 64 * 1024 * 1024;\nfn f() { let v = vec![0u8; SIZE as usize]; }' 2
refused tests/example.rs 'fn f() { let v = vec![0; 8 << 20]; }'
refused tests/example.rs 'fn f() { let v = vec![0u8; 16 * 1024 * 1024]; }'
refused fuzz/shared/example.rs 'pub struct Disk(pub Vec<u8>); impl BlockIo for Disk {}'
refused src/example.rs $'fn live() {}\n#[cfg(test)]\nmod tests {\n    struct Dev(Vec<u8>);\n    impl BlockIo for Dev {}\n}' 4
accepted src/example.rs 'struct Cache(Vec<u8>); impl BlockIo for Cache {}'
accepted tests/example.rs 'struct Overlay { file: File, changed: BTreeMap<u64, Vec<u8>> } impl BlockIo for Overlay {}'
accepted tests/example.rs 'struct Counting<T> { inner: T, reads: usize } impl<T: BlockIo> BlockIo for Counting<T> {}'
accepted tests/example.rs 'fn f() { let chunk = vec![0u8; 1 << 20]; let n = vec![0; len]; }'
accepted tests/example.rs 'fn f() { let text = "struct Mem(Vec<u8>); impl BlockIo for Mem {}"; }'
printf 'tests/example.rs:1:structToy # A 4 KiB toy device modelling one record.\n' \
    > "$scratch/tests/scripts/whole-read-allowlist.txt"
accepted tests/example.rs 'struct Toy(Vec<u8>); impl BlockIo for Toy {}'
printf 'struct Toy(Vec<u8>); impl BlockIo for Toy {}\n' > "$scratch/tests/example.rs"
printf 'tests/example.rs:1:structToy # A 4 KiB toy device modelling one record.\ntests/example.rs:1:structGone # Removed.\n' \
    > "$scratch/tests/scripts/whole-read-allowlist.txt"
if python3 "$ROOT/scripts/check-whole-image-reads.py" --root "$scratch" > "$scratch/result" 2>&1; then
    echo "whole-image guard kept a stale device exception" >&2
    exit 1
fi
grep -q 'stale exception tests/example.rs:1:structGone' "$scratch/result"
rm -f "$scratch/tests/example.rs"
python3 - "$ROOT" <<'PY'
import runpy
import sys

calls = runpy.run_path(sys.argv[1] + "/scripts/check-whole-image-reads.py")["calls"]
for source in [
    """let quote = '"'; fs::read(&image); let end = "done";""",
    """fn example<'a>(value: &'a str) { fs::read(&image); }""",
    """/* outer /* inner */ "quoted */ fs::read(&image); let end = "done";""",
    '''let doc = r#"fs::read(&not_a_call)"#; fs::read(&image);''',
]:
    assert len(list(calls(source))) == 1, source
assert not list(calls("/* outer /* inner */ fs::read(&not_a_call) */"))
PY
python3 "$ROOT/scripts/check-whole-image-reads.py" --root "$ROOT"
