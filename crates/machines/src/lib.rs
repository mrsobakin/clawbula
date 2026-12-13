//! Sans-io per-peer state machines and decision logic:
//!
//! - [`path`]: underlay path selection, probing, and liveness
//! - [`tunnel`]: WireGuard-style session slots and handshake retries
//! - [`peer`]: combined tunnel and path state machine with hand-offs
//! - [`isolation`]: per-peer traffic isolation policy
//! - [`node`]: pure decision functions shared with `clawbula-core`
//! - [`ordinal`]: session ordinals that never repeat (the data-path seam)
//! - [`relay`]: stateless lighthouse relay forwarding and acceptance
//! - [`prefix`]: CIDR prefix matching for the firewall and overlay
//! - [`ratelimit`]: the integer token bucket
//! - [`replay`]: anti-replay window math and a sequential window model
//! - [`schedule`]: timer-hold budget and sliding-window relay-connect slots
//! - [`book`]: the address book kernel (entry order, merging, admission)
//!
//! This crate is `no_std` so the state machines cannot access clocks, locks,
//! sockets, or logging directly. Time enters as an [`Instant`], randomness via
//! [`path::Random`], and external state via each machine's per-step
//! `Snapshot`. Sessions and handshake rounds are `u32` IDs; their payloads stay
//! with the caller.
#![no_std]
#![deny(unsafe_code)]

extern crate alloc;
#[cfg(any(feature = "std", test))]
extern crate std;

pub mod book;
pub mod isolation;
pub mod node;
pub mod ordinal;
pub mod path;
pub mod peer;
pub mod prefix;
pub mod ratelimit;
pub mod relay;
pub mod replay;
pub mod schedule;
mod time;
// Ghost code only: concurrency-seam model and top-level theorems, erased from ordinary builds.
#[cfg(verus_keep_ghost)]
mod seam;
#[cfg(verus_keep_ghost)]
mod theorems;
pub mod tunnel;

pub use time::{Instant, jitter_range};
