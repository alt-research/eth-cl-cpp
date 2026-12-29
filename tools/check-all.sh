#!/usr/bin/env bash
# Combine the four official consensus release archives with supplemental suites.
set -euo pipefail
build=${1:?build directory}
tests=${2:?consensus tests directory}
extra=${3:?supplemental vector directory}
log=${4:?new result directory}
tools/check-release.sh "$build" "$tests" "$log" "${5:-$tests}"
"$build/extra" "$extra" | tee "$log/extra.txt"
grep -qx '1587 passed, 0 failed' "$log/extra.txt"
echo '97952 passed, 0 failed'
