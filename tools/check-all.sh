#!/usr/bin/env bash
# Combine the four official consensus release archives with supplemental suites.
set -euo pipefail
build=${1:?build directory}
tests=${2:?consensus tests directory}
extra=${3:?supplemental vector directory}
log=${4:?new result directory}
tools/check-release.sh "$build" "$tests" "$log" "${5:-$tests}"
# A zero exit from a wrapper is insufficient if any release phase did
# not finish. Require a separate summary for every phase.
grep -qx '79738 passed, 0 failed' "$log/consensus.txt"
grep -qx '12980 passed, 0 failed' "$log/branches.txt"
grep -qx '3629 passed, 0 failed' "$log/gossip.txt"
grep -qx '18 passed, 0 failed' "$log/collection.txt"
"$build/extra" "$extra" | tee "$log/extra.txt"
grep -qx '1587 passed, 0 failed' "$log/extra.txt"
echo '97952 passed, 0 failed'
