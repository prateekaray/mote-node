//! Hash-based cryptography and canonical binary encoding for Mote v0.1.
//!
//! - All hashing uses `blake3` with explicit length-prefixed domain separation.
//! - Signatures use Winternitz One-Time Signatures (WOTS+, `w = 16`, `L = 67`).
//! - Zero elliptic curves, zero non-deterministic map serialization.

use std::fmt;

/// Canonical 32-byte digest used for hashes, keys, nullifiers, and state roots.
pub type Hash32 = [u8; 32];

/// Winternitz base parameter (`w = 16`, 4 bits per digit).
pub const WOTS_W: usize = 16;
/// Maximum step index inside each hash chain (`w - 1 = 15`).
pub const WOTS_MAX_STEP: u8 = (WOTS_W - 1) as u8;
/// Number of message hash digits (`32 bytes * 2 nibbles = 64`).
pub const WOTS_L1: usize = 64;
/// Number of checksum digits (`max sum = 64 * 15 = 960 < 16^3 = 4096`).
pub const WOTS_L2: usize = 3;
/// Total number of hash chains in a WOTS signature.
pub const WOTS_LEN: usize = WOTS_L1 + WOTS_L2;
/// Serialized byte length of a `WotsPublicKey` (`pub_seed` + `pk_hash`).
pub const WOTS_PK_LEN: usize = 64;
/// Serialized byte length of a `WotsSignature` (`67 * 32` bytes).
pub const WOTS_SIG_LEN: usize = WOTS_LEN * 32;

/// Domain-separation tags for BLAKE3 hashing.
pub mod domain {
    pub const WOTS_SK: &[u8] = b"mote:v0.1:wots:sk";
    pub const WOTS_CHAIN: &[u8] = b"mote:v0.1:wots:chain";
    pub const WOTS_PK: &[u8] = b"mote:v0.1:wots:pk";
    pub const WOTS_MSG: &[u8] = b"mote:v0.1:wots:msg";
    pub const NULLIFIER: &[u8] = b"mote:v0.1:nullifier";
    pub const TX: &[u8] = b"mote:v0.1:tx";
    pub const TX_SIGN: &[u8] = b"mote:v0.1:tx:sign";
    pub const ACCOUNT: &[u8] = b"mote:v0.1:account";
    pub const POOL: &[u8] = b"mote:v0.1:pool";
    pub const ESCROW: &[u8] = b"mote:v0.1:escrow";
    pub const KEY_ACCOUNT: &[u8] = b"mote:v0.1:key:acct";
    pub const KEY_POOL: &[u8] = b"mote:v0.1:key:pool";
    pub const SMT_EMPTY: &[u8] = b"mote:v0.1:smt:empty";
    pub const SMT_LEAF: &[u8] = b"mote:v0.1:smt:leaf";
    pub const SMT_NODE: &[u8] = b"mote:v0.1:smt:node";
    pub const STATE_ROOT: &[u8] = b"mote:v0.1:stateroot";
    pub const GENESIS: &[u8] = b"mote:v0.1:genesis";
    pub const MSG: &[u8] = b"mote:v0.1:msg";
}

/// Errors produced by canonical binary decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodecError {
    UnexpectedEof,
    TrailingBytes(usize),
    LengthOverflow,
    ExceedsMaxSize { len: usize, max: usize },
    InvalidUtf8,
    InvalidVariant(u8),
    InvalidHex,
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CodecError::UnexpectedEof => write!(f, "unexpected end of input"),
            CodecError::TrailingBytes(n) => write!(f, "unexpected {n} trailing byte(s)"),
            CodecError::LengthOverflow => write!(f, "length calculation overflow"),
            CodecError::ExceedsMaxSize { len, max } => {
                write!(f, "length {len} exceeds maximum allowed {max}")
            }
            CodecError::InvalidUtf8 => write!(f, "invalid UTF-8 string"),
            CodecError::InvalidVariant(v) => write!(f, "invalid enum variant tag {v}"),
            CodecError::InvalidHex => write!(f, "invalid hex encoding"),
        }
    }
}

impl std::error::Error for CodecError {}

/// Errors produced by cryptographic operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    EntropyFailed(String),
    KeyAlreadyUsed,
    InvalidSignature,
    Codec(CodecError),
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CryptoError::EntropyFailed(e) => write!(f, "OS entropy failure: {e}"),
            CryptoError::KeyAlreadyUsed => {
                write!(f, "WOTS one-time secret key was already used to sign")
            }
            CryptoError::InvalidSignature => write!(f, "invalid WOTS signature"),
            CryptoError::Codec(e) => write!(f, "codec error: {e}"),
        }
    }
}

impl std::error::Error for CryptoError {}

impl From<CodecError> for CryptoError {
    fn from(value: CodecError) -> Self {
        CryptoError::Codec(value)
    }
}

/// Deterministic little-endian binary encoder.
#[derive(Debug, Clone, Default)]
pub struct Encoder {
    buf: Vec<u8>,
}

impl Encoder {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn write_bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    pub fn write_u16_le(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_u32_le(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_u64_le(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_u128_le(&mut self, v: u128) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_bytes32(&mut self, bytes: &Hash32) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_len_prefixed_bytes(&mut self, bytes: &[u8]) -> Result<(), CodecError> {
        let len = u32::try_from(bytes.len()).map_err(|_| CodecError::LengthOverflow)?;
        self.write_u32_le(len);
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    pub fn write_len_prefixed_str(&mut self, s: &str) -> Result<(), CodecError> {
        self.write_len_prefixed_bytes(s.as_bytes())
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }
}

/// Panic-free, bounds-checked little-endian binary decoder.
pub struct Decoder<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    pub fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.input.len().saturating_sub(self.pos)
    }

    pub fn read_exact(&mut self, len: usize) -> Result<&'a [u8], CodecError> {
        let end = self.pos.checked_add(len).ok_or(CodecError::LengthOverflow)?;
        let slice = self
            .input
            .get(self.pos..end)
            .ok_or(CodecError::UnexpectedEof)?;
        self.pos = end;
        Ok(slice)
    }

    pub fn read_u8(&mut self) -> Result<u8, CodecError> {
        let slice = self.read_exact(1)?;
        Ok(slice[0])
    }

    pub fn read_bool(&mut self) -> Result<bool, CodecError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(CodecError::InvalidVariant(other)),
        }
    }

    pub fn read_u16_le(&mut self) -> Result<u16, CodecError> {
        let slice = self.read_exact(2)?;
        let arr: [u8; 2] = slice.try_into().map_err(|_| CodecError::UnexpectedEof)?;
        Ok(u16::from_le_bytes(arr))
    }

    pub fn read_u32_le(&mut self) -> Result<u32, CodecError> {
        let slice = self.read_exact(4)?;
        let arr: [u8; 4] = slice.try_into().map_err(|_| CodecError::UnexpectedEof)?;
        Ok(u32::from_le_bytes(arr))
    }

    pub fn read_u64_le(&mut self) -> Result<u64, CodecError> {
        let slice = self.read_exact(8)?;
        let arr: [u8; 8] = slice.try_into().map_err(|_| CodecError::UnexpectedEof)?;
        Ok(u64::from_le_bytes(arr))
    }

    pub fn read_u128_le(&mut self) -> Result<u128, CodecError> {
        let slice = self.read_exact(16)?;
        let arr: [u8; 16] = slice.try_into().map_err(|_| CodecError::UnexpectedEof)?;
        Ok(u128::from_le_bytes(arr))
    }

    pub fn read_bytes32(&mut self) -> Result<Hash32, CodecError> {
        let slice = self.read_exact(32)?;
        let arr: Hash32 = slice.try_into().map_err(|_| CodecError::UnexpectedEof)?;
        Ok(arr)
    }

    pub fn read_len_prefixed_bytes(&mut self, max_len: usize) -> Result<Vec<u8>, CodecError> {
        let raw_len = self.read_u32_le()? as usize;
        if raw_len > max_len {
            return Err(CodecError::ExceedsMaxSize {
                len: raw_len,
                max: max_len,
            });
        }
        let slice = self.read_exact(raw_len)?;
        Ok(slice.to_vec())
    }

    pub fn read_len_prefixed_str(&mut self, max_len: usize) -> Result<String, CodecError> {
        let bytes = self.read_len_prefixed_bytes(max_len)?;
        String::from_utf8(bytes).map_err(|_| CodecError::InvalidUtf8)
    }

    /// Ensures all bytes in the input slice were consumed.
    pub fn finish(self) -> Result<(), CodecError> {
        let rem = self.remaining();
        if rem != 0 {
            return Err(CodecError::TrailingBytes(rem));
        }
        Ok(())
    }
}

/// Computes a domain-separated BLAKE3 digest with unambiguous length prefixing.
pub fn hash_tagged(tag: &[u8], payload: &[u8]) -> Hash32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&(tag.len() as u64).to_le_bytes());
    hasher.update(tag);
    hasher.update(&(payload.len() as u64).to_le_bytes());
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

/// Computes a domain-separated BLAKE3 hash over two 32-byte nodes.
pub fn hash_pair(left: &Hash32, right: &Hash32) -> Hash32 {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(left);
    buf[32..].copy_from_slice(right);
    hash_tagged(domain::SMT_NODE, &buf)
}

/// Derives a deterministic nullifier for spending an owned object once.
pub fn derive_nullifier(owner_pk_hash: &Hash32, nonce: u64, object_id: &Hash32) -> Hash32 {
    let mut buf = [0u8; 72];
    buf[..32].copy_from_slice(owner_pk_hash);
    buf[32..40].copy_from_slice(&nonce.to_le_bytes());
    buf[40..72].copy_from_slice(object_id);
    hash_tagged(domain::NULLIFIER, &buf)
}

/// Constant-time equality comparison for 32-byte digests.
pub fn ct_eq_32(a: &Hash32, b: &Hash32) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Encodes a byte slice as lowercase hexadecimal.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_nibble(b: u8) -> Result<u8, CodecError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CodecError::InvalidHex),
    }
}

/// Decodes a 64-character hex string into a 32-byte array.
pub fn decode_hex_32(s: &str) -> Result<Hash32, CodecError> {
    let bytes = s.as_bytes();
    if bytes.len() != 64 {
        return Err(CodecError::InvalidHex);
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

/// Evaluates a single domain-separated WOTS+ hash chain starting at `start_step`
/// and advancing exactly `steps` iterations.
fn wots_chain(
    value: &Hash32,
    start_step: u8,
    steps: u8,
    pub_seed: &Hash32,
    chain_idx: u8,
) -> Hash32 {
    let mut current = *value;
    let mut buf = [0u8; 66];
    buf[..32].copy_from_slice(pub_seed);
    buf[32] = chain_idx;

    for offset in 0..steps {
        let step = start_step.saturating_add(offset);
        buf[33] = step;
        buf[34..66].copy_from_slice(&current);
        current = hash_tagged(domain::WOTS_CHAIN, &buf);
    }
    current
}

/// Derives secret chain start element `sk[chain_idx]` from `(secret_seed, pub_seed)`.
fn wots_derive_sk_element(secret_seed: &Hash32, pub_seed: &Hash32, chain_idx: u8) -> Hash32 {
    let mut buf = [0u8; 65];
    buf[..32].copy_from_slice(secret_seed);
    buf[32..64].copy_from_slice(pub_seed);
    buf[64] = chain_idx;
    hash_tagged(domain::WOTS_SK, &buf)
}

/// Expands a 32-byte digest into `L1 = 64` base-16 digits plus `L2 = 3` checksum digits.
fn wots_base16_digits(digest: &Hash32) -> [u8; WOTS_LEN] {
    let mut digits = [0u8; WOTS_LEN];
    let mut checksum: u32 = 0;

    for i in 0..32 {
        let hi = (digest[i] >> 4) & 0x0f;
        let lo = digest[i] & 0x0f;
        digits[i * 2] = hi;
        digits[i * 2 + 1] = lo;
        checksum = checksum
            .saturating_add(u32::from(WOTS_MAX_STEP - hi))
            .saturating_add(u32::from(WOTS_MAX_STEP - lo));
    }

    // Encode checksum in big-endian base 16 across L2 = 3 digits (max 960 < 4096).
    digits[WOTS_L1] = ((checksum >> 8) & 0x0f) as u8;
    digits[WOTS_L1 + 1] = ((checksum >> 4) & 0x0f) as u8;
    digits[WOTS_L1 + 2] = (checksum & 0x0f) as u8;

    digits
}

fn wots_compress_tips(pub_seed: &Hash32, tips: &[Hash32; WOTS_LEN]) -> Hash32 {
    let mut buf = Vec::with_capacity(32 + WOTS_LEN * 32);
    buf.extend_from_slice(pub_seed);
    for tip in tips {
        buf.extend_from_slice(tip);
    }
    hash_tagged(domain::WOTS_PK, &buf)
}

/// Compressed Winternitz One-Time Signature public key (64 bytes canonical).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WotsPublicKey {
    pub pub_seed: Hash32,
    pub pk_hash: Hash32,
}

impl WotsPublicKey {
    pub fn encode(&self) -> [u8; WOTS_PK_LEN] {
        let mut out = [0u8; WOTS_PK_LEN];
        out[..32].copy_from_slice(&self.pub_seed);
        out[32..64].copy_from_slice(&self.pk_hash);
        out
    }

    pub fn write_to(&self, enc: &mut Encoder) {
        enc.write_bytes32(&self.pub_seed);
        enc.write_bytes32(&self.pk_hash);
    }

    pub fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        let pub_seed = dec.read_bytes32()?;
        let pk_hash = dec.read_bytes32()?;
        Ok(Self { pub_seed, pk_hash })
    }

    /// Returns the 32-byte canonical public key hash (address).
    pub fn address(&self) -> Hash32 {
        self.pk_hash
    }
}

impl fmt::Debug for WotsPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WotsPublicKey")
            .field("pub_seed", &encode_hex(&self.pub_seed))
            .field("pk_hash", &encode_hex(&self.pk_hash))
            .finish()
    }
}

/// Winternitz One-Time Signature (`67 * 32 = 2,144` bytes canonical).
#[derive(Clone, PartialEq, Eq)]
pub struct WotsSignature {
    pub elements: [Hash32; WOTS_LEN],
}

impl WotsSignature {
    pub fn encode(&self) -> Vec<u8> {
        let mut enc = Encoder::with_capacity(WOTS_SIG_LEN);
        self.write_to(&mut enc);
        enc.into_bytes()
    }

    pub fn write_to(&self, enc: &mut Encoder) {
        for elem in &self.elements {
            enc.write_bytes32(elem);
        }
    }

    pub fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        let mut elements = [[0u8; 32]; WOTS_LEN];
        for elem in &mut elements {
            *elem = dec.read_bytes32()?;
        }
        Ok(Self { elements })
    }
}

impl fmt::Debug for WotsSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WotsSignature")
            .field("chains", &WOTS_LEN)
            .field("first", &encode_hex(&self.elements[0]))
            .finish()
    }
}

/// Winternitz One-Time Secret Key.
///
/// Tracks `used` in memory to refuse accidental one-time key reuse, and zeroes
/// `secret_seed` on drop.
pub struct WotsSecretKey {
    secret_seed: Hash32,
    pub_seed: Hash32,
    used: bool,
}

impl WotsSecretKey {
    /// Generates a fresh WOTS keypair from OS CSPRNG entropy.
    pub fn generate() -> Result<(Self, WotsPublicKey), CryptoError> {
        let mut secret_seed = [0u8; 32];
        let mut pub_seed = [0u8; 32];
        getrandom::getrandom(&mut secret_seed)
            .map_err(|e| CryptoError::EntropyFailed(e.to_string()))?;
        getrandom::getrandom(&mut pub_seed)
            .map_err(|e| CryptoError::EntropyFailed(e.to_string()))?;
        Ok(Self::from_seeds(secret_seed, pub_seed))
    }

    /// Deterministically derives a WOTS keypair from explicit 32-byte seeds.
    ///
    /// Use `WotsSecretKey::generate()` for production keys; `from_seeds` is
    /// intended for deterministic tests and recovery from a high-entropy seed.
    pub fn from_seeds(secret_seed: Hash32, pub_seed: Hash32) -> (Self, WotsPublicKey) {
        let mut tips = [[0u8; 32]; WOTS_LEN];
        for (i, tip) in tips.iter_mut().enumerate() {
            let idx = i as u8;
            let sk_i = wots_derive_sk_element(&secret_seed, &pub_seed, idx);
            *tip = wots_chain(&sk_i, 0, WOTS_MAX_STEP, &pub_seed, idx);
        }
        let pk_hash = wots_compress_tips(&pub_seed, &tips);
        (
            Self {
                secret_seed,
                pub_seed,
                used: false,
            },
            WotsPublicKey { pub_seed, pk_hash },
        )
    }

    /// Returns the public key corresponding to this secret key.
    pub fn public_key(&self) -> WotsPublicKey {
        let mut tips = [[0u8; 32]; WOTS_LEN];
        for (i, tip) in tips.iter_mut().enumerate() {
            let idx = i as u8;
            let sk_i = wots_derive_sk_element(&self.secret_seed, &self.pub_seed, idx);
            *tip = wots_chain(&sk_i, 0, WOTS_MAX_STEP, &self.pub_seed, idx);
        }
        let pk_hash = wots_compress_tips(&self.pub_seed, &tips);
        WotsPublicKey {
            pub_seed: self.pub_seed,
            pk_hash,
        }
    }

    /// Returns the secret seed bytes (for encrypted or permission-restricted storage).
    pub fn secret_seed(&self) -> &Hash32 {
        &self.secret_seed
    }

    /// Returns the public domain seed.
    pub fn pub_seed(&self) -> &Hash32 {
        &self.pub_seed
    }

    /// Signs `message` exactly once using Winternitz hash chains.
    pub fn sign(&mut self, message: &[u8]) -> Result<WotsSignature, CryptoError> {
        if self.used {
            return Err(CryptoError::KeyAlreadyUsed);
        }
        let digest = hash_tagged(domain::WOTS_MSG, message);
        let digits = wots_base16_digits(&digest);

        let mut elements = [[0u8; 32]; WOTS_LEN];
        for (i, elem) in elements.iter_mut().enumerate() {
            let idx = i as u8;
            let sk_i = wots_derive_sk_element(&self.secret_seed, &self.pub_seed, idx);
            *elem = wots_chain(&sk_i, 0, digits[i], &self.pub_seed, idx);
        }
        self.used = true;
        Ok(WotsSignature { elements })
    }
}

impl fmt::Debug for WotsSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WotsSecretKey")
            .field("pub_seed", &encode_hex(&self.pub_seed))
            .field("secret_seed", &"[REDACTED]")
            .field("used", &self.used)
            .finish()
    }
}

impl Drop for WotsSecretKey {
    fn drop(&mut self) {
        for byte in &mut self.secret_seed {
            // Volatile write prevents dead-store elimination of key zeroization.
            unsafe {
                std::ptr::write_volatile(byte, 0);
            }
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

/// Verifies a Winternitz One-Time Signature against `message` and `public_key`.
///
/// Reconstructs the chain endpoints from the signature and compares the
/// compressed public-key hash in constant time.
pub fn wots_verify(message: &[u8], signature: &WotsSignature, public_key: &WotsPublicKey) -> bool {
    let digest = hash_tagged(domain::WOTS_MSG, message);
    let digits = wots_base16_digits(&digest);

    let mut tips = [[0u8; 32]; WOTS_LEN];
    for (i, tip) in tips.iter_mut().enumerate() {
        let idx = i as u8;
        let digit = digits[i];
        let remaining = WOTS_MAX_STEP.saturating_sub(digit);
        *tip = wots_chain(
            &signature.elements[i],
            digit,
            remaining,
            &public_key.pub_seed,
            idx,
        );
    }

    let recomputed = wots_compress_tips(&public_key.pub_seed, &tips);
    ct_eq_32(&recomputed, &public_key.pk_hash)
}
