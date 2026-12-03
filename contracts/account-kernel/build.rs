//! The kernel is compiled for exactly one network. QA_NETWORK_DOMAIN must be the
//! 32-byte genesis block hash (hex, optional 0x). There is no default: a build without
//! an explicit network fails rather than silently producing a cross-network binary.
use std::{env, fs, path::Path};

fn main() {
    println!("cargo:rerun-if-env-changed=QA_NETWORK_DOMAIN");
    let raw = env::var("QA_NETWORK_DOMAIN")
        .expect("QA_NETWORK_DOMAIN (32-byte genesis hash, hex) must be set to build the kernel");
    let hex = raw.trim().trim_start_matches("0x");
    assert!(
        hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()),
        "QA_NETWORK_DOMAIN must be exactly 64 hex characters"
    );
    let bytes: Vec<String> = (0..32)
        .map(|i| format!("0x{}", &hex[2 * i..2 * i + 2]))
        .collect();
    assert!(
        bytes.iter().any(|b| b != "0x00"),
        "QA_NETWORK_DOMAIN must not be all zero"
    );
    let out = Path::new(&env::var("OUT_DIR").unwrap()).join("network.rs");
    fs::write(
        out,
        format!("pub const NETWORK_DOMAIN: [u8; 32] = [{}];\n", bytes.join(", ")),
    )
    .unwrap();
}
