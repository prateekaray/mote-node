//! `mote-node` v0.1 — minimal post-quantum, hash-based, stateless settlement node.
//!
//! Design constraints:
//! - Strictly hash-based cryptography (`blake3` + Winternitz one-time signatures).
//! - Zero elliptic curves, zero presale, zero admin keys.
//! - Fail-closed validation and panic-free decoding on untrusted input.

pub mod crypto;
pub mod genesis;
pub mod invariants;
pub mod node;
pub mod state;
