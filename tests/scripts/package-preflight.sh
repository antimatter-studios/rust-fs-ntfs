#!/usr/bin/env bash
# The licence and provenance preflight for what ships (#1469, #1402
# PLATFORM-10). cargo-deny (ci.yml) already holds every dependency's licence
# to the permissive allow-list; this holds the rest:
#
# 1. The published crate carries no binary file that NOTICE does not
#    account for, no disk image, and nothing from vendor/.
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
# ROOT/NOTICE names; none is a disk image or under vendor/.
files_ok() {
    python3 - "$1" "$2" <<'EOF'
import os, re, sys
root, listing = sys.argv[1], sys.argv[2]
notice = open(os.path.join(root, "NOTICE"), encoding="utf-8").read()
image = re.compile(r"\.(img|vhdx?|vmdk|qcow2|raw|iso|dmg|e01|aff4?)(\.(gz|xz|zst))?$", re.I)
bad = []
for rel in open(listing).read().split():
    path = os.path.join(root, rel)
    if rel.startswith("vendor/"):
        bad.append(f"{rel}: vendor/ is test-only and must not be published")
    elif image.search(rel):
        bad.append(f"{rel}: a disk image in the published crate")
    elif os.path.isfile(path) and os.path.getsize(path) > 0:
        with open(path, "rb") as f:
            binary = b"\0" in f.read(8192)
        if binary and rel not in notice:
            bad.append(f"{rel}: a binary file NOTICE does not account for")
for b in bad:
    print(b, file=sys.stderr)
sys.exit(1 if bad else 0)
EOF
}

# 1. The published crate's files.
if (cd "$ROOT" && cargo package --list --allow-dirty --quiet) >"$scratch/package" 2>"$scratch/err"; then
    if files_ok "$ROOT" "$scratch/package" 2>"$scratch/why"; then
        ok "the published crate holds no unaccounted binary, image or vendored file ($(wc -l <"$scratch/package") files)"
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
payload_check="$ROOT/scripts/check-release-payload.py"
python3 "$payload_check" "$ROOT/Cargo.toml" 2>"$scratch/err" \
    || fail "the release tarball: $(cat "$scratch/err")"

# package-cli copies each declared licence into the tarball and copies the
# caveats source under a fixed output name. Keep the four required files in
# every control so their presence cannot hide an extra payload.
cat >"$scratch/release.toml" <<'EOF'
[package.metadata.package-cli]
names = { "fs.ntfs" = 1 }
licenses = ["LICENSE-APACHE", "LICENSE-MIT", "NOTICE", "THIRD-PARTY-LICENSES.md"]
EOF
for extra in volume.img COPYING-GPL; do
    sed "s/\"\]$/\", \"$extra\"]/" "$scratch/release.toml" >"$scratch/release-control.toml"
    if python3 "$payload_check" "$scratch/release-control.toml" >"$scratch/out" 2>"$scratch/err"; then
        fail "the release preflight accepted $extra as a licence"
    elif grep -Fq "$extra" "$scratch/err"; then
        ok "the release preflight refuses $extra as a licence"
    else
        fail "the release preflight failed without naming $extra: $(cat "$scratch/err")"
    fi
done

# Keep the manifest and payload paths valid while replacing each static
# license text in turn. The control must fail on the contents of that file.
release_root="$scratch/reviewed-release"
if mkdir -p "$release_root/packaging" \
    && cp "$scratch/release.toml" "$release_root/Cargo.toml" \
    && cp "$ROOT"/{LICENSE-APACHE,LICENSE-MIT,NOTICE,THIRD-PARTY-LICENSES.md} "$release_root/" \
    && cp "$ROOT/packaging/CAVEATS" "$release_root/packaging/"; then
    if python3 "$payload_check" "$release_root/Cargo.toml" >"$scratch/out" 2>"$scratch/err"; then
        ok "the release preflight accepts the reviewed payloads"
    else
        fail "the release preflight refused the reviewed payloads: $(cat "$scratch/err")"
    fi
    for license in LICENSE-APACHE LICENSE-MIT; do
        if ! printf 'SPDX-License-Identifier: GPL-3.0-only\nGNU GENERAL PUBLIC LICENSE\n' >"$release_root/$license"; then
            fail "could not substitute text into $license"
        elif python3 "$payload_check" "$release_root/Cargo.toml" >"$scratch/out" 2>"$scratch/err"; then
            fail "the release preflight accepted copyleft text in $license"
        elif grep -Fq "$license" "$scratch/err"; then
            ok "the release preflight refuses copyleft text in $license"
        else
            fail "the release preflight failed without naming $license: $(cat "$scratch/err")"
        fi
        cp "$ROOT/$license" "$release_root/$license" || fail "could not restore $license"
    done
else
    fail "could not assemble the reviewed release payloads for the content controls"
fi

printf 'caveats = "volume.img"\n' >>"$scratch/release.toml"
if python3 "$payload_check" "$scratch/release.toml" >"$scratch/out" 2>"$scratch/err"; then
    fail "the release preflight accepted volume.img as caveats"
elif grep -Fq volume.img "$scratch/err"; then
    ok "the release preflight refuses volume.img as caveats"
else
    fail "the release preflight failed without naming volume.img: $(cat "$scratch/err")"
fi

# 4. The third-party notices: current, and no copyleft.
if python3 "$ROOT/scripts/third-party-licenses.py" check >"$scratch/out" 2>&1; then
    ok "$(tail -n 1 "$scratch/out")"
else
    fail "$(cat "$scratch/out")"
fi

# 5. The negative control for the licence check (#1469, PLATFORM-10): the same
# `problems` that check 4 runs, given a linked crate that must be refused.
# Without these, a licence check that accepted everything would still pass.
python3 -I - "$ROOT" >"$scratch/controls" 2>&1 <<'PY' || fail "the licence controls: $(cat "$scratch/controls")"
import importlib.util, os, sys
root = sys.argv[1]
spec = importlib.util.spec_from_file_location("tpl", os.path.join(root, "scripts", "third-party-licenses.py"))
tpl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tpl)
def pkg(lic):
    p = {"name": "control", "version": "1.0.0"}
    if lic is not None:
        p["license"] = lic
    return p
refused = ["GPL-3.0-only", "LGPL-2.1-or-later", "AGPL-3.0-only", "MIT AND GPL-2.0-only",
           None, "", "SEE LICENSE IN LICENSE.txt", "Proprietary", "MIT AND Proprietary"]
accepted = ["MIT", "Apache-2.0", "MIT OR Apache-2.0", "Apache-2.0 WITH LLVM-exception",
            "(MIT OR Apache-2.0) AND Unicode-3.0", "MIT OR GPL-3.0-only"]
bad = []
for lic in refused:
    if not tpl.problems([pkg(lic)]):
        bad.append(f"accepted {lic!r}, which must be refused")
for lic in accepted:
    if tpl.problems([pkg(lic)]):
        bad.append(f"refused {lic!r}, which is permissive: {tpl.problems([pkg(lic)])}")
for b in bad:
    print(b, file=sys.stderr)
sys.exit(1 if bad else 0)
PY
[ -s "$scratch/controls" ] \
    || ok "the licence check refuses copyleft, undeclared and uncertain licences and accepts permissive ones"

if [ "$fails" -ne 0 ]; then
    echo "FAIL package-preflight: $fails problem(s)" >&2
    exit 1
fi
echo "package-preflight: all checks passed"
