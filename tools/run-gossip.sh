#!/usr/bin/env bash
# Usage: tools/run-gossip.sh build/branches tests new-log-dir
set -euo pipefail
bin=${1:?runner}
tests=${2:?tests}
log=${3:?log directory}
mkdir "$log"
{
    for fork in phase0 altair bellatrix capella deneb electra fulu gloas heze izar; do
        for preset in minimal mainnet; do
            echo "$preset/$fork/networking"
        done
    done
} | xargs -P "${JOBS:-5}" -n1 bash -c '
    out=$3/${4//\//-}
    "$1" "$2" "$4" >"$out.count" 2>"$out.err"
    status=$?
    echo "$4 $(cat "$out.count")"
    exit "$status"
' _ "$bin" "$tests" "$log"
awk '{ok+=$1;fail+=$3} END{print ok,"passed,",fail,"failed"; if(NR!=20 || fail || ok!=3629) exit 1}' "$log"/*.count
