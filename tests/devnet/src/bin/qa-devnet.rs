//! A local dev chain that stays up for manual and browser testing of the SDK and GUI.
//!
//!   cargo run --release -p qa-devnet-tests --bin qa-devnet -- <out-dir>
//!
//! Writes <out-dir>/manifest.json (deployment manifest) and <out-dir>/funder.key (this
//! run's throwaway dev-chain funding key), then mines a block every 500 ms until
//! <out-dir>/stop exists. Set QA_DEVNET_RPC_PORT for a fixed RPC port.
use qa_devnet_tests::Chain;
use std::{fs, path::PathBuf, thread, time::Duration};

fn main() {
    let out = PathBuf::from(std::env::args().nth(1).expect("usage: qa-devnet <out-dir>"));
    fs::create_dir_all(&out).unwrap();
    let _ = fs::remove_file(out.join("stop"));
    let mut chain = Chain::start(&[
        "account-kernel",
        "verifier-mldsa44",
        "verifier-mldsa65",
        "verifier-mldsa87",
        "verifier-slhdsa-sha2-128s",
        "verifier-slhdsa-sha2-192s",
        "verifier-slhdsa-sha2-256s",
    ]);
    chain.mine(30);
    fs::write(out.join("manifest.json"), serde_json::to_string_pretty(&chain.manifest()).unwrap()).unwrap();
    fs::write(out.join("funder.key"), chain.funder_key_hex()).unwrap();
    println!("rpc      {}", chain.url());
    println!("manifest {}", out.join("manifest.json").display());
    println!("funder   {} (dev chain only)", out.join("funder.key").display());
    println!("mining every 500 ms; create {} to stop", out.join("stop").display());
    while !out.join("stop").exists() {
        chain.mine(1);
        thread::sleep(Duration::from_millis(500));
    }
}
