// SPDX-License-Identifier: GPL-3.0-only
use anyhow::{Context, Result, ensure};
use pubkey_cache::PubkeyCache;
use ssz::{SszRead, SszWrite};
use std::{env, fs};
use transition_functions::combined::untrusted_state_transition;
use types::{
    combined::{BeaconState, SignedBeaconBlock},
    config::Config,
    preset::Mainnet,
};

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let input = args.next().context("expected a pre-state")?;
    let output = args.next().context("expected a post-state path")?;
    ensure!(args.len() != 0, "expected signed blocks");

    let config = Config::mainnet();
    let cache = PubkeyCache::default();
    let mut state = BeaconState::<Mainnet>::from_ssz(&config, fs::read(input)?)?;
    for path in args {
        let block = SignedBeaconBlock::<Mainnet>::from_ssz(&config, fs::read(path)?)?;
        untrusted_state_transition(&config, &cache, &mut state, &block)?;
    }
    fs::write(output, state.to_ssz()?)?;
    Ok(())
}
