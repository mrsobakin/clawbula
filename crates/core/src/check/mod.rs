//! Protocol invariant checkers for the randomized exploration tests
//! (`node/explore_tests.rs`). Each checker records observed events and
//! validates invariants independently of the state-machine rules.

pub mod path;
pub mod relay;
pub mod session;
