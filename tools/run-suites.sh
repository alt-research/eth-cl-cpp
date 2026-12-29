#!/usr/bin/env bash
set -euo pipefail
bin=${1:?conformance executable}
tests=${2:?consensus tests directory}
log=${3:?new log directory}
mkdir "$log"
{
echo general/altair
for preset in minimal mainnet; do
 for fork in phase0 altair bellatrix capella deneb electra fulu gloas heze izar; do
  echo "$preset/$fork"
 done
done
} | xargs -P "${JOBS:-6}" -n1 bash -c '
  suite=$4
  out=$3/${suite//\//-}
  "$1" "$2" "$suite" >"$out.count" 2>"$out.err"
  status=$?
  echo "$suite $(cat "$out.count")"
  exit "$status"
' _ "$bin" "$tests" "$log"
# Pin the total so missing directories cannot silently reduce coverage.
awk '{ok+=$1;fail+=$3} END{print ok,"passed,",fail,"failed"; if(NR!=21 || fail || ok!=79738) exit 1}' "$log"/*.count
