//! Sans-io per-peer state machines and decision logic:
//!
//! - [`path`]: underlay path selection, probing, and liveness
//! - [`tunnel`]: WireGuard-style session slots and handshake retries
//! - [`peer`]: combined tunnel and path state machine with hand-offs
//! - [`isolation`]: per-peer traffic isolation policy
//! - [`node`]: pure decision functions shared with `clawbula-core` and `crates/spec`
//!
//! This crate is `no_std` so the state machines cannot access clocks, locks,
//! sockets, or logging directly. Time enters via [`Instant`] or [`types::Clock`],
//! randomness via [`path::Random`], and external state via each machine's `View`.
#![no_std]
#![deny(unsafe_code)]

extern crate alloc;
#[cfg(any(feature = "std", test))]
extern crate std;

pub mod isolation;
pub mod node;
pub mod path;
pub mod peer;
mod time;
pub mod tunnel;
pub mod types;

#[cfg(all(kani, feature = "proofs"))]
mod proofs;

pub use time::Instant;
