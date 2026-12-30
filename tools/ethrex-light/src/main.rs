// SPDX-License-Identifier: GPL-3.0-only
//! Offline JSON driver for the Ethrex sync committee light client.
use std::{collections::BTreeMap, env, error::Error, fs, process::ExitCode};

// The only ethrex_common imports are these two re-exports and its SSZ address.
extern crate self as ethrex_common;
pub use ethereum_types::{H256, U256};
pub mod types {
    pub mod stateless_ssz {
        use libssz::{SszDecode, SszEncode};
        use libssz_merkle::{HashTreeRoot, Sha256Hasher};
        include!(concat!(env!("OUT_DIR"), "/address.rs"));
    }
}
pub mod light_client {
    include!(concat!(env!("OUT_DIR"), "/modules.rs"));
}

use light_client::sync::{LightClientSpec, LightClientStore, SyncError};
use light_client::types::{LightClientBootstrap, LightClientHeader, LightClientUpdate, Versioned};

// The extracted configuration function only uses the Spec error variant.
#[derive(Debug, thiserror::Error)]
pub enum BeaconApiError {
    #[error("beacon API spec is missing {0}")]
    Spec(String),
}
include!(concat!(env!("OUT_DIR"), "/spec.rs"));

fn head(label: &str, header: &LightClientHeader) -> Result<String, Box<dyn Error>> {
    let execution = header.execution_block_hash().ok_or("missing execution hash")?;
    let beacon = &header.beacon;
    Ok(format!(
        "{label} slot {} block_root {:#x} state_root {:#x} execution_hash {execution:#x}",
        beacon.slot, beacon.root(), H256(beacon.state_root)
    ))
}

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    if args.len() < 6 || args[0] != "--beacon-json" {
        return Err("expected --beacon-json CONFIG GENESIS_ROOT TRUSTED_ROOT NOW BOOTSTRAP [UPDATE ...]".into());
    }
    let config: BTreeMap<String, String> = serde_json::from_slice(&fs::read(&args[1])?)?;
    let version = config.get("GENESIS_FORK_VERSION").ok_or("missing genesis version")?;
    let mut genesis_fork = [0; 4];
    hex::decode_to_slice(version.trim_start_matches("0x"), &mut genesis_fork)?;
    // The fixture supplies a current slot directly, so slot_at() is unused.
    let spec = light_client_spec_from(&config, 1_655_733_600, args[2].parse()?, genesis_fork)?;
    let now = args[4].parse()?;
    let boot: Versioned<LightClientBootstrap> = serde_json::from_slice(&fs::read(&args[5])?)?;
    let mut store = LightClientStore::initialize(&spec, args[3].parse()?, boot.data)?;
    for file in &args[6..] {
        let update: Versioned<LightClientUpdate> = serde_json::from_slice(&fs::read(file)?)?;
        store.process(&spec, &update.data, now)?;
    }
    let finalized = head("finalized", &store.finalized_header)?;
    let optimistic = head("optimistic", &store.optimistic_header)?;
    println!("{finalized}\n{optimistic}");
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if let Some(SyncError::Signature) = error.downcast_ref::<SyncError>() {
                eprintln!("light: bad sync committee signature");
            } else {
                eprintln!("light: {error}");
            }
            ExitCode::FAILURE
        }
    }
}
