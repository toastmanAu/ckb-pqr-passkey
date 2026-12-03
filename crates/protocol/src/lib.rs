//! CKB Quantum Account v0.8.1 candidate — shared consensus protocol logic.
//!
//! `no_std`, no allocation, no unsafe. The same code is linked into the on-chain kernel,
//! the verifier adapters, the host test harness and the browser WASM module, so a wire
//! rule exists in exactly one place.
#![no_std]
#![forbid(unsafe_code)]

pub mod consts;
pub mod error;
pub mod proofs;
mod rd;
pub mod request;
pub mod script;
pub mod state;
pub mod transcript;
pub mod transition;
pub mod witness;

pub use error::{Error, Result};
