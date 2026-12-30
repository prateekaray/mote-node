//! Verifiable fair-launch genesis block for Mote v0.1.
//!
//! Zero presale. Zero admin keys. Embedded UTF-8 launch headline string.

use std::fmt;

use crate::crypto::{ct_eq_32, domain, hash_tagged, CodecError, Decoder, Encoder, Hash32};
use crate::state::{ProtocolState, StateRoot};

/// Genesis format version.
pub const GENESIS_VERSION: u16 = 1;
/// Chain identifier for experimental Mote v0.1.
pub const GENESIS_CHAIN_ID: &str = "mote-v0.1-experimental";
/// Unix timestamp (seconds) for the Mote v0.1 genesis block (2026-12-30T05:24:35Z).
pub const GENESIS_TIMESTAMP_UNIX: u64 = 1_798_608_275;
/// Bitcoin-style fair-launch UTF-8 headline embedded in genesis.
pub const GENESIS_HEADLINE: &str =
    "Mote v0.1 Genesis (2026-12-30): Post-quantum hash-only settlement. Zero presale. Zero admin keys.";
/// Strict upper bound on string fields when decoding an untrusted genesis block.
const MAX_GENESIS_TEXT_LEN: usize = 512;

/// Errors produced when verifying or decoding a genesis block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenesisError {
    UnsupportedVersion(u16),
    EmptyHeadline,
    EmptyChainId,
    PresaleForbidden,
    AdminKeysForbidden,
    HashMismatch,
    Codec(CodecError),
}

impl fmt::Display for GenesisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GenesisError::UnsupportedVersion(v) => write!(f, "unsupported genesis version {v}"),
            GenesisError::EmptyHeadline => write!(f, "genesis headline must not be empty"),
            GenesisError::EmptyChainId => write!(f, "genesis chain_id must not be empty"),
            GenesisError::PresaleForbidden => {
                write!(f, "genesis violation: presale allocations are forbidden")
            }
            GenesisError::AdminKeysForbidden => {
                write!(f, "genesis violation: admin keys are forbidden")
            }
            GenesisError::HashMismatch => write!(f, "genesis block_hash verification failed"),
            GenesisError::Codec(e) => write!(f, "codec error: {e}"),
        }
    }
}

impl std::error::Error for GenesisError {}

impl From<CodecError> for GenesisError {
    fn from(value: CodecError) -> Self {
        GenesisError::Codec(value)
    }
}

/// Verifiable Genesis block anchoring a Mote network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisBlock {
    pub version: u16,
    pub chain_id: String,
    pub timestamp: u64,
    pub headline: String,
    pub has_presale: bool,
    pub has_admin_keys: bool,
    pub initial_state_root: StateRoot,
    pub block_hash: Hash32,
}

impl GenesisBlock {
    /// Constructs the canonical fair-launch genesis block and its empty initial state.
    pub fn default_fair_launch() -> (Self, ProtocolState) {
        let initial_state = ProtocolState::new();
        let initial_state_root = initial_state.state_root();
        let mut block = Self {
            version: GENESIS_VERSION,
            chain_id: GENESIS_CHAIN_ID.to_string(),
            timestamp: GENESIS_TIMESTAMP_UNIX,
            headline: GENESIS_HEADLINE.to_string(),
            has_presale: false,
            has_admin_keys: false,
            initial_state_root,
            block_hash: [0u8; 32],
        };
        block.block_hash = block.compute_hash();
        (block, initial_state)
    }

    /// Computes the canonical BLAKE3 digest of all genesis fields excluding `block_hash`.
    pub fn compute_hash(&self) -> Hash32 {
        let mut enc = Encoder::new();
        enc.write_u16_le(self.version);
        let _ = enc.write_len_prefixed_str(&self.chain_id);
        enc.write_u64_le(self.timestamp);
        let _ = enc.write_len_prefixed_str(&self.headline);
        enc.write_bool(self.has_presale);
        enc.write_bool(self.has_admin_keys);
        enc.write_bytes32(&self.initial_state_root);
        hash_tagged(domain::GENESIS, enc.as_bytes())
    }

    /// Fail-closed verification of all fair-launch genesis rules and block hash.
    pub fn verify(&self) -> Result<(), GenesisError> {
        if self.version != GENESIS_VERSION {
            return Err(GenesisError::UnsupportedVersion(self.version));
        }
        if self.chain_id.trim().is_empty() {
            return Err(GenesisError::EmptyChainId);
        }
        if self.headline.trim().is_empty() {
            return Err(GenesisError::EmptyHeadline);
        }
        if self.has_presale {
            return Err(GenesisError::PresaleForbidden);
        }
        if self.has_admin_keys {
            return Err(GenesisError::AdminKeysForbidden);
        }
        let expected = self.compute_hash();
        if !ct_eq_32(&expected, &self.block_hash) {
            return Err(GenesisError::HashMismatch);
        }
        Ok(())
    }

    /// Canonical binary serialization.
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        let mut enc = Encoder::new();
        enc.write_u16_le(self.version);
        enc.write_len_prefixed_str(&self.chain_id)?;
        enc.write_u64_le(self.timestamp);
        enc.write_len_prefixed_str(&self.headline)?;
        enc.write_bool(self.has_presale);
        enc.write_bool(self.has_admin_keys);
        enc.write_bytes32(&self.initial_state_root);
        enc.write_bytes32(&self.block_hash);
        Ok(enc.into_bytes())
    }

    /// Panic-free canonical decoder that also runs `verify()`.
    pub fn decode_and_verify(bytes: &[u8]) -> Result<Self, GenesisError> {
        let mut dec = Decoder::new(bytes);
        let version = dec.read_u16_le()?;
        let chain_id = dec.read_len_prefixed_str(MAX_GENESIS_TEXT_LEN)?;
        let timestamp = dec.read_u64_le()?;
        let headline = dec.read_len_prefixed_str(MAX_GENESIS_TEXT_LEN)?;
        let has_presale = dec.read_bool()?;
        let has_admin_keys = dec.read_bool()?;
        let initial_state_root = dec.read_bytes32()?;
        let block_hash = dec.read_bytes32()?;
        dec.finish()?;

        let block = Self {
            version,
            chain_id,
            timestamp,
            headline,
            has_presale,
            has_admin_keys,
            initial_state_root,
            block_hash,
        };
        block.verify()?;
        Ok(block)
    }
}
