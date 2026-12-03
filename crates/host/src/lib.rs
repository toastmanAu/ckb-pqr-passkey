//! Host-side counterpart of `qa-protocol`: byte builders, signers and in-memory
//! transcripts. Builders deliberately do NOT validate, so tests can produce invalid
//! encodings; validation is always `qa_protocol::state::State::parse`.

pub mod account;
pub mod keys;
pub mod spec;
pub mod transcript;

pub use qa_protocol as protocol;
