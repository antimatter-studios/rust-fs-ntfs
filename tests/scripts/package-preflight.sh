#!/usr/bin/env bash
# The licence and provenance preflight for what ships (#1469, #1402
# PLATFORM-10). cargo-deny (ci.yml) already holds every dependency's licence
# to the permissive allow-list; this holds the rest:
#
# 1. The published crate carries no binary file that NOTICE does not
#    account for, no disk image, nothing from vendor/, and no text file
#    under a GPL, LGPL or AGPL grant or carrying one of those licences.
# 2. The shipped tools link neither the vendored ntfs reader nor an oracle:
#    those are test-only, run in disposable environments, and are not
#    production linkage.
# 3. The release tarball ships NOTICE (the Windows data the binary embeds)
#    and THIRD-PARTY-LICENSES.md (every linked crate's notices) beside
#    LICENSE-*.
# 4. THIRD-PARTY-LICENSES.md is current and lists no copyleft licence.
#
# Each check is also run on a bad input, which it must refuse.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
fails=0
ok() { echo "ok $1"; }
fail() { echo "FAIL package-preflight: $1" >&2; fails=$((fails + 1)); }

# files_ok ROOT LIST: every listed file under ROOT is text, or a binary
# ROOT/NOTICE names; none is a disk image or under vendor/, and no text file
# is copyleft: an SPDX line whose every alternative is GPL, LGPL or AGPL, a
# "licensed under the terms of the GNU ... General Public License" grant, or
# the licence text itself. Naming those licences in prose (this policy, an
# oracle's description) is not a grant. The patterns are written so they do
# not match their own source, since this file is published too.
files_ok() {
    python3 - "$1" "$2" <<'EOF'
import os, re, sys
root, listing = sys.argv[1], sys.argv[2]
notice = open(os.path.join(root, "NOTICE"), encoding="utf-8").read()
image = re.compile(r"\.(img|vhdx?|vmdk|qcow2|raw|iso|dmg|e01|aff4?)(\.(gz|xz|zst))?$", re.I)
spdx = re.compile(r"SPDX-License-Identifier[:]\s*([^\n]*)", re.I)
copyleft_id = re.compile(r"\b(?:A|L)?GPL", re.I)
grant = re.compile(r"under\s+the\s+terms\s+of\s+(?:version\s+\S+\s+of\s+)?the\s+GNU\s+"
                   r"(?:Lesser\s+|Library\s+|Affero\s+)?General\s+Public\s+License", re.I)
licence_text = re.compile(r"GNU\s+(?:LESSER\s+|LIBRARY\s+|AFFERO\s+)?GENERAL\s+PUBLIC\s+LICENSE\s+Version\s+\d")
comment = re.compile(r"(?m)^[ \t]*(?:/\*+|\*+/?|//+!?|#+|;+|--|%+)?[ \t]?")

def copyleft(text):
    for m in spdx.finditer(text):
        alternatives = re.split(r"\s+OR\s+", m.group(1).strip(" */#-").replace("(", " ").replace(")", " "), flags=re.I)
        if all(copyleft_id.search(a) for a in alternatives):
            return f"SPDX {m.group(1).strip(' */#-')!r}"
    joined = comment.sub("", text)
    if grant.search(joined):
        return "a GNU General Public License grant"
    if licence_text.search(joined):
        return "the GNU General Public License text"
    return None

bad = []
for rel in open(listing).read().split():
    path = os.path.join(root, rel)
    if rel.startswith("vendor/"):
        bad.append(f"{rel}: vendor/ is test-only and must not be published")
    elif image.search(rel):
        bad.append(f"{rel}: a disk image in the published crate")
    elif os.path.isfile(path) and os.path.getsize(path) > 0:
        with open(path, "rb") as f:
            data = f.read()
        binary = b"\0" in data[:8192]
        if binary and rel not in notice:
            bad.append(f"{rel}: a binary file NOTICE does not account for")
        elif not binary:
            why = copyleft(data.decode("utf-8", "replace"))
            if why:
                bad.append(f"{rel}: carries {why}; the published crate ships permissive files only")
for b in bad:
    print(b, file=sys.stderr)
sys.exit(1 if bad else 0)
EOF
}

# 1. The published crate's files.
if (cd "$ROOT" && cargo package --list --allow-dirty --quiet) >"$scratch/package" 2>"$scratch/err"; then
    if files_ok "$ROOT" "$scratch/package" 2>"$scratch/why"; then
        ok "the published crate holds no unaccounted binary, image, vendored or copyleft file ($(wc -l <"$scratch/package") files)"
    else
        fail "the published crate: $(cat "$scratch/why")"
    fi
    grep -qx NOTICE "$scratch/package" || fail "the published crate does not carry NOTICE"
    # The controls, in a scratch root holding this NOTICE: an unaccounted
    # binary, an image and a vendored file are refused; a binary NOTICE
    # names is accepted.
    mkdir -p "$scratch/root/src"
    cp "$ROOT/NOTICE" "$scratch/root/NOTICE"
    printf 'stray\0binary' >"$scratch/root/stray.bin"
    printf 'named\0binary' >"$scratch/root/src/upcase-canonical.bin"
    for extra in stray.bin test-disks/volume.img vendor/ntfs/src/lib.rs; do
        echo "$extra" >"$scratch/control"
        if files_ok "$scratch/root" "$scratch/control" 2>/dev/null; then
            fail "the file check accepted $extra"
        else
            ok "the file check refuses $extra"
        fi
    done
    echo src/upcase-canonical.bin >"$scratch/control"
    files_ok "$scratch/root" "$scratch/control" \
        && ok "the file check accepts a binary NOTICE names" \
        || fail "the file check refused a binary NOTICE names"
    # The copyleft controls (#1469, PLATFORM-10). Each phrase is split with a
    # line break or a joined string, so this published script does not carry
    # the grant it tests for. Refused: a GPL header wrapped over comment lines,
    # an LGPL grant in a block comment, SPDX GPL and AGPL lines, an SPDX
    # choice of two copyleft licences, and the GPL's own text.
    id="SPDX-License-Identifier"
    printf '// This program is free software; you can redistribute it and/or\n// modify it under the terms of the GNU General\n// Public License as published by the Free Software Foundation.\n' \
        >"$scratch/root/src/gpl-header.rs"
    printf '/*\n * This library is distributed under the terms\n * of the GNU Lesser General Public License.\n */\n' >"$scratch/root/src/lgpl.h"
    printf '/* %s: GPL-2.0-only */\n' "$id" >"$scratch/root/src/spdx-gpl.c"
    printf '# %s: AGPL-3.0-or-later\n' "$id" >"$scratch/root/src/spdx-agpl.py"
    printf '// %s: GPL-2.0-only OR LGPL-2.1-or-later\n' "$id" >"$scratch/root/src/spdx-either.rs"
    printf '                    GNU GENERAL PUBLIC LICENSE\n                       Version 3, 29 June 2007\n' >"$scratch/root/COPYING"
    for extra in src/gpl-header.rs src/lgpl.h src/spdx-gpl.c src/spdx-agpl.py src/spdx-either.rs COPYING; do
        echo "$extra" >"$scratch/control"
        if files_ok "$scratch/root" "$scratch/control" 2>/dev/null; then
            fail "the file check accepted $extra, which is copyleft"
        else
            ok "the file check refuses copyleft $extra"
        fi
    done
    # Accepted: prose naming the licences, a permissive SPDX line, and an SPDX
    # choice that can be taken under MIT.
    printf '//! No GPL, LGPL or AGPL code is linked; ntfs-3g (GPL) runs only as a test oracle.\n' >"$scratch/root/src/policy.rs"
    printf '// %s: MIT OR Apache-2.0\n' "$id" >"$scratch/root/src/spdx-mit.rs"
    printf '// %s: MIT OR GPL-2.0-only\n' "$id" >"$scratch/root/src/spdx-dual.rs"
    for extra in src/policy.rs src/spdx-mit.rs src/spdx-dual.rs; do
        echo "$extra" >"$scratch/control"
        files_ok "$scratch/root" "$scratch/control" 2>"$scratch/why" \
            && ok "the file check accepts $extra" \
            || fail "the file check refused $extra, which is not a copyleft grant: $(cat "$scratch/why")"
    done
else
    fail "cargo package --list failed: $(cat "$scratch/err")"
fi

# 2. What the shipped tools link.
if python3 "$ROOT/scripts/third-party-licenses.py" names >"$scratch/linked" 2>"$scratch/err"; then
    for test_only in ntfs logfile-record-oracle fs-ntfs-fuzz; do
        if grep -qx "$test_only" "$scratch/linked"; then
            fail "the shipped tools link $test_only, which is test-only"
        else
            ok "the shipped tools do not link $test_only"
        fi
    done
    # The control: the walk does see what is linked.
    grep -qx rust-fs-core "$scratch/linked" \
        && ok "the linkage walk sees rust-fs-core, which the tools link" \
        || fail "the linkage walk misses rust-fs-core: it cannot be trusted to miss ntfs"
else
    fail "listing the linked crates failed: $(cat "$scratch/err")"
fi

# 3. What the release tarball carries beside the binary.
python3 - "$ROOT/Cargo.toml" >"$scratch/shipped" 2>"$scratch/err" <<'EOF' || fail "reading [package.metadata.package-cli]: $(cat "$scratch/err")"
import sys, tomllib
print("\n".join(tomllib.load(open(sys.argv[1], "rb"))["package"]["metadata"]["package-cli"]["licenses"]))
EOF
for f in LICENSE-APACHE LICENSE-MIT NOTICE THIRD-PARTY-LICENSES.md; do
    if grep -qx "$f" "$scratch/shipped"; then
        ok "the release tarball ships $f"
    else
        fail "the release tarball does not ship $f ([package.metadata.package-cli] licenses)"
    fi
done

# 4. The third-party notices: current, and no copyleft.
if python3 "$ROOT/scripts/third-party-licenses.py" check >"$scratch/out" 2>&1; then
    ok "$(tail -n 1 "$scratch/out")"
else
    fail "$(cat "$scratch/out")"
fi

if [ "$fails" -ne 0 ]; then
    echo "FAIL package-preflight: $fails problem(s)" >&2
    exit 1
fi
echo "package-preflight: all checks passed"
