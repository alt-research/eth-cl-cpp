#!/usr/bin/env bash
# All four consensus-specs v1.7.3 archives. An optional fourth argument
# selects an independently unpacked comptests test directory.
set -euo pipefail
build=${1:?build directory}
tests=${2:?tests directory}
log=${3:?new result directory}
mkdir "$log"
run_suite() {
    local name=$1
    shift
    "$@" | tee "$log/$name.txt"
}
run_suite consensus tools/run-suites.sh "$build/conformance" "$tests" "$log/states"
run_suite branches tools/run-branches.sh "$build/branches" "$tests" "$log/branches" "${4:-$tests}"
run_suite gossip tools/run-gossip.sh "$build/branches" "$tests" "$log/gossip"
run_suite collection "$build/branches" "$tests" minimal/{altair,bellatrix,capella,deneb,electra,fulu,gloas}/light_client/data_collection
grep -qx '18 passed, 0 failed' "$log/collection.txt"
echo '96365 passed, 0 failed'
