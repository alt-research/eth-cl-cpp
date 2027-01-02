# SPDX-License-Identifier: GPL-3.0-only
# Place under ncli/ in a Nimbus source checkout with its vendor dependencies.
# The CLI accepts an SSZ pre-state, output path, then ordered signed Fulu blocks.
import std/[options, os]
import chronicles
from stew/io2 import readAllBytes
from ../beacon_chain/networking/network_metadata import getRuntimeConfig
import ../beacon_chain/spec/[eth2_ssz_serialization, forks, state_transition]

proc replay() =
  let args = commandLineParams()
  if args.len < 3:
    quit("usage: nimbus_replay PRE.ssz OUT.ssz BLOCK.ssz ...", 2)
  let cfg = getRuntimeConfig(some("mainnet"))
  let state = newClone(readSszForkedHashedBeaconState(
    cfg, readAllBytes(args[0]).tryGet()))
  if state[].kind != ConsensusFork.Fulu:
    quit("expected a mainnet Fulu pre-state", 2)
  var
    cache = StateCache()
    info = ForkedEpochInfo()
  for i in 2 ..< args.len:
    let signed = readSszForkedSignedBeaconBlock(
      cfg, readAllBytes(args[i]).tryGet())
    if signed.kind != ConsensusFork.Fulu:
      quit("expected a signed Fulu block", 2)
    # Empty update flags keep Nimbus's BLS and state-root checks enabled.
    # Exit on the first error and never serialize partially mutated state.
    let checked = state_transition(cfg, state[], signed.fuluData, cache,
                                   info, {}, noRollback)
    if checked.isErr():
      quit(args[i] & ": " & $checked.error(), 1)
  SSZ.saveFile(args[1], state[].fuluData.data)

replay()
