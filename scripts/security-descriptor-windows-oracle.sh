#!/usr/bin/env bash
# One executable contract for dedicated and required full Windows CI.
# The native test writes its evidence before asserting Windows' verdicts.
# Callers always upload the bounded tier log and descriptor captures.
set -euo pipefail

: "${NTFS_SD_HEAD:?set NTFS_SD_HEAD to the expected PR head or full-run SHA}"
export CARGO_BUILD_JOBS=2
export NTFS_SD_CAPTURE=security-descriptor-windows.tsv
export NTFS_SD_EVIDENCE=security-descriptor-zero-flag

bash ../rust-fs-core/scripts/tier.sh --refuse-skips --refuse-ignored unit -- cargo test --locked --test main -- security_descriptor_windows_oracle::
grep -Eq '^test result: ok\. 9 passed; 0 failed; 0 ignored;' tmp/logs/unit.log
for name in windows_authored_descriptors_match_security_apis_and_are_captured \
  windows_authored_object_aces_match_windows_guids_and_sids \
  windows_accepts_zero_flag_object_ace_through_add_ace \
  windows_built_acl_presence_states_match_both_roles \
  windows_authored_callback_and_audit_aces_match_windows_layout \
  windows_refuses_the_damaged_lengths_the_decoder_locates \
  windows_authored_descriptors_round_trip_through_owned_parts \
  windows_makes_the_same_descriptor_edits \
  windows_authored_descriptor_owner_and_group_map_back_to_unix_ids; do
  grep -Eq "^test security_descriptor_windows_oracle::$name \.\.\. ok$" tmp/logs/unit.log || { echo "not observed: $name"; exit 1; }
done

# Independently bind Windows' native hash, bytes, provenance and rights verdicts.
ev=security-descriptor-zero-flag.tsv
bin=security-descriptor-zero-flag.bin
field() { awk -F'\t' -v k="$1" '$1 == k { print $2 }' "$ev"; }
hash="$(field descriptor_sha256)"
[[ "$hash" =~ ^[0-9a-f]{64}$ ]] || { echo "no SHA-256 recorded"; exit 1; }
[ "$(sha256sum "$bin" | cut -d' ' -f1)" = "$hash" ] || { echo "Windows SHA-256 disagrees with coreutils"; exit 1; }
[ "$(od -An -v -tx1 "$bin" | tr -d ' \n')" = "$(field descriptor_hex)" ] || { echo "descriptor_hex is not the retained bytes"; exit 1; }
[ "$(stat -c %s "$bin")" = "$(field descriptor_len)" ] || { echo "descriptor_len disagrees"; exit 1; }
case "$(field descriptor_hex)" in *"$(field stored_ace_hex)"*) ;; *) echo "stored ACE absent from descriptor"; exit 1 ;; esac
[ "$(field head)" = "$NTFS_SD_HEAD" ] || { echo "head is not $NTFS_SD_HEAD"; exit 1; }
[ "$(field checkout)" = "$(git rev-parse HEAD)" ] || { echo "checkout is not the built tree"; exit 1; }
[ "$(field access_0x100)" = "granted=0x100 status=true" ] || { echo "allow verdict: $(field access_0x100)"; exit 1; }
[ "$(field access_0x1)" = "granted=0x0 status=false" ] || { echo "deny verdict: $(field access_0x1)"; exit 1; }
[ "$(field access_0x101)" = "granted=0x0 status=false" ] || { echo "deny verdict: $(field access_0x101)"; exit 1; }
# Negative controls use the same hash checker and must both be refused. Their
# expected refusals print "<file>: FAILED", which reads as a failed test in the
# job log, so their output is discarded and only the verdict is kept.
echo "$hash  $bin" | sha256sum --quiet -c -
if printf '%064d  %s\n' 0 "$bin" | sha256sum --quiet -c - >/dev/null 2>&1; then echo "wrong hash accepted"; exit 1; fi
cp "$bin" security-descriptor-zero-flag.tampered.bin
last=$(( $(stat -c %s security-descriptor-zero-flag.tampered.bin) - 1 ))
printf '\xff' | dd of=security-descriptor-zero-flag.tampered.bin bs=1 seek="$last" conv=notrunc status=none
cmp -s "$bin" security-descriptor-zero-flag.tampered.bin && { echo "tamper did not change bytes"; exit 1; }
if echo "$hash  security-descriptor-zero-flag.tampered.bin" | sha256sum --quiet -c - >/dev/null 2>&1; then echo "tampered bytes accepted"; exit 1; fi
echo "descriptor evidence verified: $hash"

# ACCESS-03 (#1586): Windows' AccessCheckByType grades fs_ntfs::access_check for
# an explicit token read from this process's token, over every case and mask.
# One test at a time: with --nocapture a test's printed evidence lands between
# libtest's `test ... ` header and its `ok`, so the named-test check reads past
# that output to the verdict, and the summary lines are grepped whole.
bash ../rust-fs-core/scripts/tier.sh --refuse-skips --refuse-ignored access-check access-check 400 60000 -- \
  cargo test --locked --test main -- access_check_windows_oracle:: --nocapture --test-threads=1
grep -Eq '^test result: ok\. 6 passed; 0 failed; 0 ignored;' tmp/logs/access-check.log
for name in an_edited_descriptors_volume_write_survives_close_reopen_and_windows_agrees \
  labelled_descriptors_match_windows_access_check \
  inherited_descriptors_match_windows_access_check; do
  awk -v name="$name" '
    $0 ~ "^test access_check_windows_oracle::" name " \\.\\.\\. " {
      if ($0 ~ / ok$/) { found = 1; exit }
      while ((getline line) > 0) {
        if (line == "ok") { found = 1; exit }
        if (line ~ /^(ok|FAILED)/) exit
      }
    }
    END { exit found ? 0 : 1 }
  ' tmp/logs/access-check.log || { echo "not observed: $name"; exit 1; }
done
grep -Eq '^access decisions compared with Windows: 130$' tmp/logs/access-check.log || { echo "not observed: 130 compared decisions"; exit 1; }
grep -Eq '^labelled access decisions compared with Windows: 60$' tmp/logs/access-check.log || { echo "not observed: 60 labelled decisions"; exit 1; }
grep -Eq '^inherited access decisions compared with Windows: 48$' tmp/logs/access-check.log || { echo "not observed: 48 inherited decisions"; exit 1; }
grep -Eq '^edit authorizations compared with Windows: 28$' tmp/logs/access-check.log || { echo "not observed: 28 compared edit authorizations"; exit 1; }
grep -Eq '^effective policy explanations compared with Windows: 112$' tmp/logs/access-check.log || { echo "not observed: 112 explained rights"; exit 1; }
echo "access decisions verified against Windows AccessCheckByType"
