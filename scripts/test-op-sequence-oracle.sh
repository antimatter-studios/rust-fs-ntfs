#!/usr/bin/env bash
set -euo pipefail
export PATH="/usr/sbin:/sbin:$PATH"
for tool in ntfsfix ntfsls ntfscat; do
    command -v "$tool" >/dev/null || { echo "$tool missing: install ntfs-3g" >&2; exit 1; }
done
export OPSEQ_REFERENCE_TOOLS=1
# Keep the named samples' images for Windows chkdsk (#1034).
OPSEQ_RETAIN_SAMPLES="$(bash scripts/check-op-sequence-samples.sh --list)"
export OPSEQ_RETAIN_SAMPLES
# Inherit the fixture-free tier's measured budget, retaining a separate log.
# The features of every other CI test step, so the build is shared.
read -r lines bytes < <(awk '$1 == "mkfs" { print $2, $3 }' scripts/tier-budgets.txt)
bash ../rust-fs-core/scripts/tier.sh --refuse-skips --refuse-ignored \
    op-sequence-oracle op-sequence-oracle "$lines" "$bytes" -- \
    cargo test --profile test-opt --locked --features cli,harness --test op_sequence_readback -- --test-threads=1
n=$(grep -aoE 'test result: ok\. [0-9]+ passed' tmp/logs/op-sequence-oracle.log | awk '{s+=$4} END{print s+0}')
# Every declared readback contract, including #684's shrink and capture,
# #731's named streams and #732's EAs.
test "$n" -ge 14 || { echo "op-sequence oracle: $n executed, floor 14" >&2; exit 1; }
