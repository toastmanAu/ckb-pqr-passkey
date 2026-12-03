//! One string-in / string-out entry point so the JavaScript boundary stays tiny and
//! every operation is also testable natively (`api::call`).
//!
//! Runs single-threaded in a Web Worker; nothing here needs SharedArrayBuffer.
//! This crate never generates randomness: seeds come from the caller
//! (`crypto.getRandomValues`) and signing is the deterministic FIPS variant.
//! The forgeable fixture verifier's key type is deliberately not reachable from here.

pub mod api;

#[cfg(target_arch = "wasm32")]
mod bindings {
    use wasm_bindgen::prelude::*;

    /// `method` is one of `api::METHODS`; `request` and the result are JSON. Byte
    /// strings are lowercase hex without a prefix.
    #[wasm_bindgen]
    pub fn qa_call(method: &str, request: &str) -> Result<String, JsError> {
        crate::api::call(method, request).map_err(|e| JsError::new(&e))
    }
}
