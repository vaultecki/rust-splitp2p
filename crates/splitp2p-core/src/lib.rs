//! Formats, cryptography, validation and balances of SplitP2P.
//!
//! `docs/SPEC.md` is authoritative; section numbers in comments refer to it.
//! This crate knows neither libp2p nor tokio.

pub mod balance;
pub mod crypto;
pub mod digest;
pub mod ids;
pub mod invite;
pub mod message;
pub mod record;
pub mod split;
pub mod text;
pub mod validate;
mod wire;
