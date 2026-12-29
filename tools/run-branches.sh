#!/usr/bin/env bash
# Usage: tools/run-branches.sh build/branches tests new-log-dir [separate-compliance-tests]
set -euo pipefail
bin=${1:?fork choice runner}
tests=${2:?consensus test directory}
log=${3:?new log directory}
compliance=${4:-$tests}
mkdir "$log"
{
    for fork in altair bellatrix capella deneb electra fulu gloas; do
        for handler in block_tree_test attester_slashing_test block_cover_test block_weight_test invalid_message_test shuffling_test; do
            echo "minimal/$fork/fork_choice_compliance/$handler"
        done
    done
    for fork in altair bellatrix capella deneb electra fulu gloas heze izar; do
        echo "minimal/$fork/fast_confirmation"
        for preset in minimal mainnet; do
            echo "$preset/$fork/fork_choice"
            case "$fork" in
                bellatrix|capella|deneb|electra|fulu) echo "$preset/$fork/sync";;
            esac
        done
    done
} | xargs -P "${JOBS:-5}" -n1 bash -c '
    suite=$5
    base=$2
    if [[ $suite == */fork_choice_compliance/* ]]; then base=$4; fi
    out=$3/${suite//\//-}
    "$1" "$base" "$suite" >"$out.count" 2>"$out.err"
    status=$?
    echo "$suite $(cat "$out.count")"
    exit "$status"
' _ "$bin" "$tests" "$log" "$compliance"
awk '{ok+=$1;fail+=$3} END{print ok,"passed,",fail,"failed"; if(NR!=79 || fail || ok!=12980) exit 1}' "$log"/*.count
