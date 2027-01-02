// SPDX-License-Identifier: GPL-3.0-only
// EthLambda v2.0.1 (675e530d907332656439e066d0be5d4fefc1a408).
// Place under crates/blockchain/state_transition/src/bin/ethlambda.rs.
// cargo build --locked --release -p ethlambda-state-transition --bin ethlambda
use ethlambda_state_transition::beacon::stf::{self, ExecutionEngine, OwnedBlockCaches};
use ethlambda_types::beacon::{
    config::Config,
    containers::{BeaconState, SignedBeaconBlock},
    fork::ForkName,
    preset::{self, Preset},
};
use std::{env, fs, io::Write};

fn main() -> Result<(), String> {
    let mut args = env::args_os().skip(1);
    let usage = "usage: ethlambda PRE.ssz OUT.ssz SIGNED_BLOCK.ssz ...";
    let pre = args.next().ok_or(usage)?;
    let out = args.next().ok_or(usage)?;
    if args.len() == 0 {
        return Err(usage.into());
    }
    Preset::select(Preset::Mainnet).map_err(|err| format!("{err:?}"))?;
    let config = Config::mainnet();
    let engine = ExecutionEngine::valid();
    let caches = OwnedBlockCaches::default();
    let mut state = BeaconState::from_ssz(
        ForkName::Fulu,
        &fs::read(pre).map_err(|err| err.to_string())?,
    )
    .map_err(|err| format!("pre-state: {err:?}"))?;
    if config.fork_at_epoch(state.slot() / preset::slots_per_epoch()) != ForkName::Fulu {
        return Err("expected mainnet Fulu pre-state".into());
    }
    for path in args {
        let bytes = fs::read(path).map_err(|err| err.to_string())?;
        let block = SignedBeaconBlock::from_ssz(ForkName::Fulu, &bytes)
            .map_err(|err| format!("block: {err:?}"))?;
        stf::state_transition(&mut state, &block, true, &config, &engine, caches.caches())
            .map_err(|err| format!("slot {}: {err:?}", block.slot()))?;
    }
    fs::File::create_new(out)
        .and_then(|mut file| file.write_all(&state.to_ssz()))
        .map_err(|err| err.to_string())
}
