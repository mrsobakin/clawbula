//! Sans-io implementation of the clawbula overlay network protocol.
//!
//! The crate performs no I/O of its own: it never opens sockets or devices,
//! never reads files and never looks at the clock. A driver feeds it packets
//! read from the underlay (UDP) and the overlay (TUN), the current time and
//! parsed configuration, and the core answers by writing packets into a
//! caller-supplied sink.
#![deny(unsafe_code)]

pub mod config;
pub mod logging;
pub mod time;

pub mod codec;
pub mod crypto;
pub mod handshake;
pub mod obfs;
pub mod random;
pub mod wire;

pub mod cert;
pub mod check;
pub mod pki;

pub mod dns;
pub mod firewall;
pub mod lighthouse;
pub mod node;
pub mod overlay;
pub mod packet;
pub mod ratelimit;

#[cfg(kani)]
mod proofs;

#[cfg(test)]
pub(crate) mod wiretap;
