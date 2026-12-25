//! Encrypted synchronisation of groups between devices.
//!
//! [`sync`] holds the protocol without any input or output. [`node`] connects
//! it to libp2p and to the thread that owns the database.

mod codec;
mod gate;
pub mod node;
pub mod sync;
