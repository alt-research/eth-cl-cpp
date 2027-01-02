// SPDX-License-Identifier: GPL-3.0-only
// Add as a binary target to Lighthouse's state_processing package.
use rayon::prelude::*;
use ssz::Encode;
use state_processing::{
    block_signature_verifier::BlockSignatureVerifier,
    state_advance::complete_state_advance, AllCaches, BlockSignatureStrategy, ConsensusContext,
    VerifyBlockRoot, per_block_processing,
};
use std::{borrow::Cow, env, fs, io::Write};
use types::{BeaconState, ChainSpec, MainnetEthSpec, SignedBeaconBlock};

fn main() -> Result<(), String> {
    let mut args = env::args_os().skip(1);
    let start = args.next().ok_or("missing pre-state")?;
    let out = args.next().ok_or("missing output")?;
    let spec = ChainSpec::mainnet();
    let mut state = BeaconState::<MainnetEthSpec>::from_ssz_bytes(
        &fs::read(start).map_err(|e| e.to_string())?, &spec,
    ).map_err(|e| format!("{e:?}"))?;
    state.build_all_caches(&spec).map_err(|e| format!("{e:?}"))?;
    // Like the node, decompress the initial registry once in parallel.
    // This cache is private to the process and timed along with replay.
    let keys = if env::var_os("LH_CACHE_KEYS").is_some() {
        let bytes: Vec<_> = state.validators().iter().map(|v| v.pubkey).collect();
        Some(bytes.par_iter().map(|pk| pk.decompress())
            .collect::<Result<Vec<_>, _>>().map_err(|e| format!("{e:?}"))?)
    } else {
        None
    };
    let mut root = state.update_tree_hash_cache().map_err(|e| format!("{e:?}"))?;
    let mut count = 0;
    for path in args {
        let block = SignedBeaconBlock::<MainnetEthSpec>::from_ssz_bytes(
            &fs::read(path).map_err(|e| e.to_string())?, &spec,
        ).map_err(|e| format!("{e:?}"))?;
        if block.slot() <= state.slot() {
            return Err("expected ascending slots".into());
        }
        complete_state_advance(&mut state, Some(root), block.slot(), None, &spec)
            .map_err(|e| format!("{e:?}"))?;
        let mut ctxt = ConsensusContext::new(block.slot());
        let strategy = if let Some(keys) = &keys {
            BlockSignatureVerifier::verify_entire_block(
                &state,
                |i| keys.get(i).map(Cow::Borrowed).or_else(|| {
                    state.validators().get(i)?.pubkey.decompress().ok().map(Cow::Owned)
                }),
                |pk| pk.decompress().ok().map(Cow::Owned),
                &block, &mut ctxt, &spec,
            ).map_err(|e| format!("slot {}: invalid block signature: {e:?}", block.slot()))?;
            // As in lcli, avoid checking the same signatures twice.
            BlockSignatureStrategy::NoVerification
        } else {
            BlockSignatureStrategy::VerifyBulk
        };
        per_block_processing(
            &mut state, &block, strategy,
            VerifyBlockRoot::True, &mut ctxt, &spec,
        ).map_err(|e| format!("slot {}: {e:?}", block.slot()))?;
        root = state.update_tree_hash_cache().map_err(|e| format!("{e:?}"))?;
        if root != block.state_root() {
            return Err(format!("post-state root mismatch at {}", block.slot()));
        }
        count += 1;
    }
    if count == 0 {
        return Err("missing signed blocks".into());
    }
    fs::File::create_new(out).and_then(|mut file| file.write_all(&state.as_ssz_bytes()))
        .map_err(|e| e.to_string())
}
