#!/usr/bin/env bash
# Fetch what scripts/logfile-record-oracle builds from, before anything builds it.
#
# Its independent decoder, sootmark-ntfslog, is a git dependency that cargo
# clones from GitHub, and cargo does not try again after an SSL error: one
# failed connection failed a required job that had tested nothing (#1682).
# Each failed attempt is printed with its time. When none succeeds this fails,
# and so does the job: the comparisons are never skipped.
#
# Every CI job that builds the oracle runs this first;
# tests/scripts/logfile-oracle-fetch.sh holds them to it.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

attempts=4
for ((attempt = 1; attempt <= attempts; attempt++)); do
    # A connection that hangs is a failed attempt too.
    timeout 60 cargo fetch --locked --manifest-path scripts/logfile-record-oracle/Cargo.toml && exit 0
    rc=$?
    echo "fetch-logfile-oracle: attempt $attempt of $attempts failed (exit $rc) at $(date -u +%Y-%m-%dT%H:%M:%SZ)" >&2
    [ "$attempt" -eq "$attempts" ] || sleep $((attempt * 5))
done
echo "fetch-logfile-oracle: the dependencies of logfile-record-oracle, sootmark-ntfslog among them, could not be fetched in $attempts attempts" >&2
exit 1
