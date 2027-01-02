#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-only
// Lodestar 2.1.1 native state transition, mainnet Fulu, uncompressed SSZ.
// Node 24.12.0, npm install --ignore-scripts --save-exact @lodestar/{config,native,state-transition,types,params}@2.1.1
import {readFileSync, writeFileSync} from "node:fs";
import {createBeaconConfig, defaultChainConfig} from "@lodestar/config";
import {pubkeyCache} from "@lodestar/native/pubkeys";
import {
  createBeaconStateView, getValidatorCountFromStateBytes,
  ExecutionPayloadStatus, DataAvailabilityStatus,
} from "@lodestar/state-transition";
import {ssz} from "@lodestar/types";

const [pre, out, ...blocks] = process.argv.slice(2);
if (!blocks.length) throw Error("usage: lodestar.mjs PRE.ssz OUT.ssz SIGNED_BLOCK.ssz ...");
const genesis = Buffer.from("4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95", "hex");
const config = createBeaconConfig(defaultChainConfig, genesis);
const options = {
  executionPayloadStatus: ExecutionPayloadStatus.valid,
  dataAvailabilityStatus: DataAvailabilityStatus.Available,
  verifyStateRoot: true,
  verifyProposer: true,
  verifySignatures: true,
};

function load() {
  const stateBytes = readFileSync(pre);
  if (!stateBytes.subarray(8, 40).equals(genesis)) throw Error("wrong mainnet genesis root");
  const n = getValidatorCountFromStateBytes(config, stateBytes);
  if (!n) throw Error("invalid validator registry");
  pubkeyCache.ensureCapacity(n);
  return createBeaconStateView({nativeStateTransition: true, config, stateBytes});
}

let state = load();
try {
  for (const path of blocks) {
    const bytes = readFileSync(path);
    const block = ssz.fulu.SignedBeaconBlock.deserialize(bytes);
    if (config.getForkName(block.message.slot) !== "fulu") throw Error("wrong block fork");
    const next = state.stateTransition({block, ssz: bytes}, options, {});
    state.release();
    state = next;
  }
  writeFileSync(out, state.serialize(), {flag: "wx"});
} finally {
  state.release();
}
