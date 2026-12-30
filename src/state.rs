//! Canonical protocol state, Sparse Merkle Tree accumulator, and nullifier set.
//!
//! All state structures use ordered collections (`BTreeMap`/`BTreeSet`) and
//! fixed-endian binary encoding so every honest node computes the identical
//! 32-byte `StateRoot`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::OnceLock;

use crate::crypto::{
    ct_eq_32, domain, hash_pair, hash_tagged, CodecError, Decoder, Encoder, Hash32,
};
use crate::invariants::{
    requires_exit_escrow, verify_constant_product, verify_outflow_circuit_breaker,
    verify_token_conservation, InvariantError, DEFAULT_MAX_DRAIN_BPS, EXIT_ESCROW_LOCK_SLOTS,
};

/// Canonical 32-byte commitment over the full protocol state.
pub type StateRoot = Hash32;

/// Maximum serialized counts permitted when decoding untrusted state snapshots.
const MAX_STATE_ACCOUNTS: usize = 100_000;
const MAX_STATE_POOLS: usize = 10_000;
const MAX_STATE_NULLIFIERS: usize = 500_000;
const MAX_STATE_ESCROWS: usize = 100_000;

/// Errors returned by state transition and decoding operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateError {
    DuplicateNullifier(Hash32),
    AccountNotFound(Hash32),
    PoolNotFound(Hash32),
    InsufficientBalance,
    ZeroAmount,
    Invariant(InvariantError),
    Codec(CodecError),
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StateError::DuplicateNullifier(_) => {
                write!(f, "duplicate/replayed nullifier rejected")
            }
            StateError::AccountNotFound(_) => write!(f, "account not found"),
            StateError::PoolNotFound(_) => write!(f, "pool not found"),
            StateError::InsufficientBalance => write!(f, "insufficient balance"),
            StateError::ZeroAmount => write!(f, "amount must be greater than zero"),
            StateError::Invariant(e) => write!(f, "invariant error: {e}"),
            StateError::Codec(e) => write!(f, "codec error: {e}"),
        }
    }
}

impl std::error::Error for StateError {}

impl From<InvariantError> for StateError {
    fn from(value: InvariantError) -> Self {
        StateError::Invariant(value)
    }
}

impl From<CodecError> for StateError {
    fn from(value: CodecError) -> Self {
        StateError::Codec(value)
    }
}

/// Asset selector for minimal two-asset pools.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asset {
    X,
    Y,
}

impl Asset {
    pub fn to_u8(self) -> u8 {
        match self {
            Asset::X => 0,
            Asset::Y => 1,
        }
    }

    pub fn from_u8(v: u8) -> Result<Self, CodecError> {
        match v {
            0 => Ok(Asset::X),
            1 => Ok(Asset::Y),
            other => Err(CodecError::InvalidVariant(other)),
        }
    }
}

/// Precomputed empty subtree hashes for levels `0..=256` of the 256-bit SMT.
fn empty_hashes() -> &'static [Hash32; 257] {
    static CACHE: OnceLock<[Hash32; 257]> = OnceLock::new();
    CACHE.get_or_init(|| {
        let mut table = [[0u8; 32]; 257];
        table[0] = hash_tagged(domain::SMT_EMPTY, &[]);
        for level in 1..=256 {
            let prev = table[level - 1];
            table[level] = hash_pair(&prev, &prev);
        }
        table
    })
}

fn key_bit(key: &Hash32, bit_pos: usize) -> bool {
    let byte_idx = (255 - bit_pos) / 8;
    let shift = bit_pos % 8;
    ((key[byte_idx] >> shift) & 1) == 1
}

fn leaf_hash(key: &Hash32, value_hash: &Hash32) -> Hash32 {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(key);
    buf[32..].copy_from_slice(value_hash);
    hash_tagged(domain::SMT_LEAF, &buf)
}

fn fold_single_leaf(key: &Hash32, value_hash: &Hash32, target_level: usize) -> Hash32 {
    let empties = empty_hashes();
    let mut h = leaf_hash(key, value_hash);
    for lvl in 0..target_level {
        h = if key_bit(key, lvl) {
            hash_pair(&empties[lvl], &h)
        } else {
            hash_pair(&h, &empties[lvl])
        };
    }
    h
}

fn smt_subtree_root(entries: &[(&Hash32, &Hash32)], level: usize) -> Hash32 {
    let empties = empty_hashes();
    if entries.is_empty() {
        return empties[level];
    }
    if level == 0 {
        return leaf_hash(entries[0].0, entries[0].1);
    }
    if entries.len() == 1 {
        return fold_single_leaf(entries[0].0, entries[0].1, level);
    }

    let bit_pos = level - 1;
    let mid = entries.partition_point(|(k, _)| !key_bit(k, bit_pos));
    let left_hash = smt_subtree_root(&entries[..mid], bit_pos);
    let right_hash = smt_subtree_root(&entries[mid..], bit_pos);
    hash_pair(&left_hash, &right_hash)
}

/// 256-level Merkle inclusion/non-inclusion proof for a `SparseMerkleTree`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleProof {
    pub siblings: Vec<Hash32>,
}

/// Canonical 256-bit Sparse Merkle Tree backed by `blake3`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SparseMerkleTree {
    leaves: BTreeMap<Hash32, Hash32>,
}

impl SparseMerkleTree {
    pub fn new() -> Self {
        Self {
            leaves: BTreeMap::new(),
        }
    }

    pub fn insert(&mut self, key: Hash32, value_hash: Hash32) {
        self.leaves.insert(key, value_hash);
    }

    pub fn get(&self, key: &Hash32) -> Option<&Hash32> {
        self.leaves.get(key)
    }

    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// Computes the canonical 32-byte Merkle root over all stored leaves.
    pub fn root(&self) -> StateRoot {
        let entries: Vec<(&Hash32, &Hash32)> = self.leaves.iter().collect();
        smt_subtree_root(&entries, 256)
    }

    /// Generates a 256-sibling inclusion or non-inclusion proof for `key`.
    pub fn prove(&self, key: &Hash32) -> MerkleProof {
        let entries: Vec<(&Hash32, &Hash32)> = self.leaves.iter().collect();
        let mut siblings = vec![[0u8; 32]; 256];
        let mut slice = entries.as_slice();

        for level in (1..=256).rev() {
            if slice.is_empty() {
                let empties = empty_hashes();
                siblings[level - 1] = empties[level - 1];
                continue;
            }
            let bit_pos = level - 1;
            let mid = slice.partition_point(|(k, _)| !key_bit(k, bit_pos));
            if key_bit(key, bit_pos) {
                siblings[bit_pos] = smt_subtree_root(&slice[..mid], bit_pos);
                slice = &slice[mid..];
            } else {
                siblings[bit_pos] = smt_subtree_root(&slice[mid..], bit_pos);
                slice = &slice[..mid];
            }
        }

        MerkleProof { siblings }
    }

    /// Verifies a membership (`Some(value_hash)`) or non-membership (`None`) proof.
    pub fn verify_proof(
        root: &StateRoot,
        key: &Hash32,
        value_hash: Option<&Hash32>,
        proof: &MerkleProof,
    ) -> bool {
        if proof.siblings.len() != 256 {
            return false;
        }
        let mut current = match value_hash {
            Some(v) => leaf_hash(key, v),
            None => empty_hashes()[0],
        };
        for (bit_pos, sibling) in proof.siblings.iter().enumerate() {
            current = if key_bit(key, bit_pos) {
                hash_pair(sibling, &current)
            } else {
                hash_pair(&current, sibling)
            };
        }
        ct_eq_32(&current, root)
    }
}

/// Deterministic nullifier set rejecting any duplicate or replayed nullifier.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NullifierSet {
    spent: BTreeSet<Hash32>,
}

impl NullifierSet {
    pub fn new() -> Self {
        Self {
            spent: BTreeSet::new(),
        }
    }

    pub fn contains(&self, nullifier: &Hash32) -> bool {
        self.spent.contains(nullifier)
    }

    pub fn len(&self) -> usize {
        self.spent.len()
    }

    pub fn is_empty(&self) -> bool {
        self.spent.is_empty()
    }

    /// Inserts a nullifier, failing closed if it has already been spent.
    pub fn insert(&mut self, nullifier: Hash32) -> Result<(), StateError> {
        if !self.spent.insert(nullifier) {
            return Err(StateError::DuplicateNullifier(nullifier));
        }
        Ok(())
    }

    pub fn iter(&self) -> impl Iterator<Item = &Hash32> {
        self.spent.iter()
    }

    /// Computes the Sparse Merkle Tree root committing to all spent nullifiers.
    pub fn root(&self) -> StateRoot {
        let mut smt = SparseMerkleTree::new();
        let sentinel = [1u8; 32];
        for n in &self.spent {
            smt.insert(*n, sentinel);
        }
        smt.root()
    }
}

/// Owned-object account state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub owner: Hash32,
    pub balance_x: u128,
    pub balance_y: u128,
    pub lp_balance: u128,
    pub nonce: u64,
}

impl Account {
    pub fn write_to(&self, enc: &mut Encoder) {
        enc.write_bytes32(&self.owner);
        enc.write_u128_le(self.balance_x);
        enc.write_u128_le(self.balance_y);
        enc.write_u128_le(self.lp_balance);
        enc.write_u64_le(self.nonce);
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut enc = Encoder::with_capacity(88);
        self.write_to(&mut enc);
        enc.into_bytes()
    }

    pub fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            owner: dec.read_bytes32()?,
            balance_x: dec.read_u128_le()?,
            balance_y: dec.read_u128_le()?,
            lp_balance: dec.read_u128_le()?,
            nonce: dec.read_u64_le()?,
        })
    }

    pub fn hash(&self) -> Hash32 {
        hash_tagged(domain::ACCOUNT, &self.encode())
    }
}

/// Constant-product liquidity pool state with epoch outflow tracking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolState {
    pub pool_id: Hash32,
    pub reserve_x: u128,
    pub reserve_y: u128,
    pub total_lp: u128,
    pub epoch_start_x: u128,
    pub epoch_start_y: u128,
}

impl PoolState {
    pub fn new(pool_id: Hash32, reserve_x: u128, reserve_y: u128, total_lp: u128) -> Self {
        Self {
            pool_id,
            reserve_x,
            reserve_y,
            total_lp,
            epoch_start_x: reserve_x,
            epoch_start_y: reserve_y,
        }
    }

    pub fn write_to(&self, enc: &mut Encoder) {
        enc.write_bytes32(&self.pool_id);
        enc.write_u128_le(self.reserve_x);
        enc.write_u128_le(self.reserve_y);
        enc.write_u128_le(self.total_lp);
        enc.write_u128_le(self.epoch_start_x);
        enc.write_u128_le(self.epoch_start_y);
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut enc = Encoder::with_capacity(112);
        self.write_to(&mut enc);
        enc.into_bytes()
    }

    pub fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            pool_id: dec.read_bytes32()?,
            reserve_x: dec.read_u128_le()?,
            reserve_y: dec.read_u128_le()?,
            total_lp: dec.read_u128_le()?,
            epoch_start_x: dec.read_u128_le()?,
            epoch_start_y: dec.read_u128_le()?,
        })
    }

    pub fn hash(&self) -> Hash32 {
        hash_tagged(domain::POOL, &self.encode())
    }
}

/// Time-locked exit escrow queue entry for large single-slot withdrawals (>2%).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscrowEntry {
    pub id: Hash32,
    pub recipient: Hash32,
    pub pool_id: Hash32,
    pub amount_x: u128,
    pub amount_y: u128,
    pub unlock_slot: u64,
}

impl EscrowEntry {
    pub fn write_to(&self, enc: &mut Encoder) {
        enc.write_bytes32(&self.id);
        enc.write_bytes32(&self.recipient);
        enc.write_bytes32(&self.pool_id);
        enc.write_u128_le(self.amount_x);
        enc.write_u128_le(self.amount_y);
        enc.write_u64_le(self.unlock_slot);
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut enc = Encoder::with_capacity(136);
        self.write_to(&mut enc);
        enc.into_bytes()
    }

    pub fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            id: dec.read_bytes32()?,
            recipient: dec.read_bytes32()?,
            pool_id: dec.read_bytes32()?,
            amount_x: dec.read_u128_le()?,
            amount_y: dec.read_u128_le()?,
            unlock_slot: dec.read_u64_le()?,
        })
    }

    pub fn hash(&self) -> Hash32 {
        hash_tagged(domain::ESCROW, &self.encode())
    }
}

/// Outcome of applying a withdrawal against a liquidity pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WithdrawalOutcome {
    pub escrowed: bool,
    pub escrow_id: Option<Hash32>,
}

/// Full verifiable protocol state committed into a single 32-byte `StateRoot`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProtocolState {
    pub slot: u64,
    pub epoch: u64,
    pub accounts: BTreeMap<Hash32, Account>,
    pub pools: BTreeMap<Hash32, PoolState>,
    pub nullifiers: NullifierSet,
    pub escrows: BTreeMap<Hash32, EscrowEntry>,
}

impl ProtocolState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Computes the canonical 32-byte `StateRoot` across accounts, pools,
    /// nullifiers, and the exit escrow queue.
    pub fn state_root(&self) -> StateRoot {
        let mut accounts_smt = SparseMerkleTree::new();
        for (owner, acct) in &self.accounts {
            let key = hash_tagged(domain::KEY_ACCOUNT, owner);
            accounts_smt.insert(key, acct.hash());
        }

        let mut pools_smt = SparseMerkleTree::new();
        for (pool_id, pool) in &self.pools {
            let key = hash_tagged(domain::KEY_POOL, pool_id);
            pools_smt.insert(key, pool.hash());
        }

        let mut escrow_smt = SparseMerkleTree::new();
        for (id, entry) in &self.escrows {
            escrow_smt.insert(*id, entry.hash());
        }

        let mut buf = [0u8; 128];
        buf[0..32].copy_from_slice(&accounts_smt.root());
        buf[32..64].copy_from_slice(&pools_smt.root());
        buf[64..96].copy_from_slice(&self.nullifiers.root());
        buf[96..128].copy_from_slice(&escrow_smt.root());
        hash_tagged(domain::STATE_ROOT, &buf)
    }

    /// Applies a nullifier-guarded transfer between two owned-object accounts.
    pub fn apply_transfer(
        &mut self,
        from: &Hash32,
        to: &Hash32,
        asset: Asset,
        amount: u128,
        nullifier: Hash32,
    ) -> Result<(), StateError> {
        if amount == 0 {
            return Err(StateError::ZeroAmount);
        }
        if self.nullifiers.contains(&nullifier) {
            return Err(StateError::DuplicateNullifier(nullifier));
        }
        if from == to {
            // Self-transfer still checks account exists, balance covers amount, and consumes nullifier.
            let acct = self
                .accounts
                .get_mut(from)
                .ok_or(StateError::AccountNotFound(*from))?;
            let bal = match asset {
                Asset::X => acct.balance_x,
                Asset::Y => acct.balance_y,
            };
            if bal < amount {
                return Err(StateError::InsufficientBalance);
            }
            verify_token_conservation(&[bal], &[bal])?;
            acct.nonce = acct
                .nonce
                .checked_add(1)
                .ok_or(InvariantError::Overflow("account_nonce"))?;
            self.nullifiers.insert(nullifier)?;
            return Ok(());
        }

        let sender = self
            .accounts
            .get(from)
            .ok_or(StateError::AccountNotFound(*from))?
            .clone();
        let recipient = self.accounts.get(to).cloned().unwrap_or(Account {
            owner: *to,
            balance_x: 0,
            balance_y: 0,
            lp_balance: 0,
            nonce: 0,
        });

        let (sender_before, recip_before) = match asset {
            Asset::X => (sender.balance_x, recipient.balance_x),
            Asset::Y => (sender.balance_y, recipient.balance_y),
        };
        let sender_after = sender_before
            .checked_sub(amount)
            .ok_or(StateError::InsufficientBalance)?;
        let recip_after = recip_before
            .checked_add(amount)
            .ok_or(InvariantError::Overflow("recipient_balance"))?;

        verify_token_conservation(&[sender_before, recip_before], &[sender_after, recip_after])?;

        let mut next_sender = sender;
        let mut next_recip = recipient;
        match asset {
            Asset::X => {
                next_sender.balance_x = sender_after;
                next_recip.balance_x = recip_after;
            }
            Asset::Y => {
                next_sender.balance_y = sender_after;
                next_recip.balance_y = recip_after;
            }
        }
        next_sender.nonce = next_sender
            .nonce
            .checked_add(1)
            .ok_or(InvariantError::Overflow("account_nonce"))?;

        self.nullifiers.insert(nullifier)?;
        self.accounts.insert(*from, next_sender);
        self.accounts.insert(*to, next_recip);
        Ok(())
    }

    /// Applies an AMM swap guarded by nullifier uniqueness, token conservation,
    /// constant-product (`k`), and the 5% epoch outflow circuit breaker.
    pub fn apply_swap(
        &mut self,
        trader: &Hash32,
        pool_id: &Hash32,
        x_to_y: bool,
        amount_in: u128,
        amount_out: u128,
        nullifier: Hash32,
    ) -> Result<(), StateError> {
        if amount_in == 0 || amount_out == 0 {
            return Err(StateError::ZeroAmount);
        }
        if self.nullifiers.contains(&nullifier) {
            return Err(StateError::DuplicateNullifier(nullifier));
        }

        let mut acct = self
            .accounts
            .get(trader)
            .ok_or(StateError::AccountNotFound(*trader))?
            .clone();
        let mut pool = self
            .pools
            .get(pool_id)
            .ok_or(StateError::PoolNotFound(*pool_id))?
            .clone();

        let prev_x = pool.reserve_x;
        let prev_y = pool.reserve_y;

        if x_to_y {
            let next_acct_x = acct
                .balance_x
                .checked_sub(amount_in)
                .ok_or(StateError::InsufficientBalance)?;
            let next_acct_y = acct
                .balance_y
                .checked_add(amount_out)
                .ok_or(InvariantError::Overflow("trader_balance_y"))?;
            let next_pool_x = pool
                .reserve_x
                .checked_add(amount_in)
                .ok_or(InvariantError::Overflow("pool_reserve_x"))?;
            let next_pool_y = pool
                .reserve_y
                .checked_sub(amount_out)
                .ok_or(StateError::InsufficientBalance)?;

            verify_token_conservation(&[acct.balance_x, pool.reserve_x], &[next_acct_x, next_pool_x])?;
            verify_token_conservation(&[acct.balance_y, pool.reserve_y], &[next_acct_y, next_pool_y])?;
            verify_constant_product(prev_x, prev_y, next_pool_x, next_pool_y)?;
            verify_outflow_circuit_breaker("X", pool.epoch_start_x, next_pool_x, DEFAULT_MAX_DRAIN_BPS)?;
            verify_outflow_circuit_breaker("Y", pool.epoch_start_y, next_pool_y, DEFAULT_MAX_DRAIN_BPS)?;

            acct.balance_x = next_acct_x;
            acct.balance_y = next_acct_y;
            pool.reserve_x = next_pool_x;
            pool.reserve_y = next_pool_y;
        } else {
            let next_acct_y = acct
                .balance_y
                .checked_sub(amount_in)
                .ok_or(StateError::InsufficientBalance)?;
            let next_acct_x = acct
                .balance_x
                .checked_add(amount_out)
                .ok_or(InvariantError::Overflow("trader_balance_x"))?;
            let next_pool_y = pool
                .reserve_y
                .checked_add(amount_in)
                .ok_or(InvariantError::Overflow("pool_reserve_y"))?;
            let next_pool_x = pool
                .reserve_x
                .checked_sub(amount_out)
                .ok_or(StateError::InsufficientBalance)?;

            verify_token_conservation(&[acct.balance_x, pool.reserve_x], &[next_acct_x, next_pool_x])?;
            verify_token_conservation(&[acct.balance_y, pool.reserve_y], &[next_acct_y, next_pool_y])?;
            verify_constant_product(prev_x, prev_y, next_pool_x, next_pool_y)?;
            verify_outflow_circuit_breaker("X", pool.epoch_start_x, next_pool_x, DEFAULT_MAX_DRAIN_BPS)?;
            verify_outflow_circuit_breaker("Y", pool.epoch_start_y, next_pool_y, DEFAULT_MAX_DRAIN_BPS)?;

            acct.balance_x = next_acct_x;
            acct.balance_y = next_acct_y;
            pool.reserve_x = next_pool_x;
            pool.reserve_y = next_pool_y;
        }

        acct.nonce = acct
            .nonce
            .checked_add(1)
            .ok_or(InvariantError::Overflow("account_nonce"))?;

        self.nullifiers.insert(nullifier)?;
        self.accounts.insert(*trader, acct);
        self.pools.insert(*pool_id, pool);
        Ok(())
    }

    /// Applies a liquidity withdrawal, enforcing the epoch outflow circuit breaker
    /// and routing withdrawals >2% of pool reserves into the time-locked exit escrow queue.
    pub fn apply_withdrawal(
        &mut self,
        recipient: &Hash32,
        pool_id: &Hash32,
        amount_x: u128,
        amount_y: u128,
        lp_burn: u128,
        nullifier: Hash32,
    ) -> Result<WithdrawalOutcome, StateError> {
        if (amount_x == 0 && amount_y == 0) || lp_burn == 0 {
            return Err(StateError::ZeroAmount);
        }
        if self.nullifiers.contains(&nullifier) {
            return Err(StateError::DuplicateNullifier(nullifier));
        }

        let mut acct = self
            .accounts
            .get(recipient)
            .ok_or(StateError::AccountNotFound(*recipient))?
            .clone();
        let mut pool = self
            .pools
            .get(pool_id)
            .ok_or(StateError::PoolNotFound(*pool_id))?
            .clone();

        let next_lp = acct
            .lp_balance
            .checked_sub(lp_burn)
            .ok_or(StateError::InsufficientBalance)?;
        let next_total_lp = pool
            .total_lp
            .checked_sub(lp_burn)
            .ok_or(StateError::InsufficientBalance)?;
        let next_x = pool
            .reserve_x
            .checked_sub(amount_x)
            .ok_or(StateError::InsufficientBalance)?;
        let next_y = pool
            .reserve_y
            .checked_sub(amount_y)
            .ok_or(StateError::InsufficientBalance)?;

        verify_outflow_circuit_breaker("X", pool.epoch_start_x, next_x, DEFAULT_MAX_DRAIN_BPS)?;
        verify_outflow_circuit_breaker("Y", pool.epoch_start_y, next_y, DEFAULT_MAX_DRAIN_BPS)?;

        let escrow_x = if amount_x > 0 {
            requires_exit_escrow(pool.reserve_x, amount_x)?
        } else {
            false
        };
        let escrow_y = if amount_y > 0 {
            requires_exit_escrow(pool.reserve_y, amount_y)?
        } else {
            false
        };

        pool.reserve_x = next_x;
        pool.reserve_y = next_y;
        pool.total_lp = next_total_lp;
        acct.lp_balance = next_lp;
        acct.nonce = acct
            .nonce
            .checked_add(1)
            .ok_or(InvariantError::Overflow("account_nonce"))?;

        let outcome = if escrow_x || escrow_y {
            let entry = EscrowEntry {
                id: nullifier,
                recipient: *recipient,
                pool_id: *pool_id,
                amount_x,
                amount_y,
                unlock_slot: self.slot.saturating_add(EXIT_ESCROW_LOCK_SLOTS),
            };
            self.escrows.insert(entry.id, entry);
            WithdrawalOutcome {
                escrowed: true,
                escrow_id: Some(nullifier),
            }
        } else {
            acct.balance_x = acct
                .balance_x
                .checked_add(amount_x)
                .ok_or(InvariantError::Overflow("recipient_balance_x"))?;
            acct.balance_y = acct
                .balance_y
                .checked_add(amount_y)
                .ok_or(InvariantError::Overflow("recipient_balance_y"))?;
            WithdrawalOutcome {
                escrowed: false,
                escrow_id: None,
            }
        };

        self.nullifiers.insert(nullifier)?;
        self.accounts.insert(*recipient, acct);
        self.pools.insert(*pool_id, pool);
        Ok(outcome)
    }

    /// Advances the protocol slot height by 1.
    pub fn advance_slot(&mut self) {
        self.slot = self.slot.saturating_add(1);
    }

    /// Advances the epoch and snapshots current pool reserves as the new outflow baseline.
    pub fn advance_epoch(&mut self) {
        self.epoch = self.epoch.saturating_add(1);
        for pool in self.pools.values_mut() {
            pool.epoch_start_x = pool.reserve_x;
            pool.epoch_start_y = pool.reserve_y;
        }
    }

    /// Canonical fixed-endian binary serialization of the full protocol state.
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        let mut enc = Encoder::new();
        enc.write_u64_le(self.slot);
        enc.write_u64_le(self.epoch);

        let acct_len = u32::try_from(self.accounts.len()).map_err(|_| CodecError::LengthOverflow)?;
        enc.write_u32_le(acct_len);
        for acct in self.accounts.values() {
            acct.write_to(&mut enc);
        }

        let pool_len = u32::try_from(self.pools.len()).map_err(|_| CodecError::LengthOverflow)?;
        enc.write_u32_le(pool_len);
        for pool in self.pools.values() {
            pool.write_to(&mut enc);
        }

        let null_len =
            u32::try_from(self.nullifiers.len()).map_err(|_| CodecError::LengthOverflow)?;
        enc.write_u32_le(null_len);
        for n in self.nullifiers.iter() {
            enc.write_bytes32(n);
        }

        let escrow_len =
            u32::try_from(self.escrows.len()).map_err(|_| CodecError::LengthOverflow)?;
        enc.write_u32_le(escrow_len);
        for entry in self.escrows.values() {
            entry.write_to(&mut enc);
        }

        Ok(enc.into_bytes())
    }

    /// Panic-free canonical decoder with strict collection count caps.
    pub fn decode(bytes: &[u8]) -> Result<Self, StateError> {
        let mut dec = Decoder::new(bytes);
        let slot = dec.read_u64_le()?;
        let epoch = dec.read_u64_le()?;

        let acct_count = dec.read_u32_le()? as usize;
        if acct_count > MAX_STATE_ACCOUNTS {
            return Err(CodecError::ExceedsMaxSize {
                len: acct_count,
                max: MAX_STATE_ACCOUNTS,
            }
            .into());
        }
        let mut accounts = BTreeMap::new();
        for _ in 0..acct_count {
            let acct = Account::decode(&mut dec)?;
            accounts.insert(acct.owner, acct);
        }

        let pool_count = dec.read_u32_le()? as usize;
        if pool_count > MAX_STATE_POOLS {
            return Err(CodecError::ExceedsMaxSize {
                len: pool_count,
                max: MAX_STATE_POOLS,
            }
            .into());
        }
        let mut pools = BTreeMap::new();
        for _ in 0..pool_count {
            let pool = PoolState::decode(&mut dec)?;
            pools.insert(pool.pool_id, pool);
        }

        let null_count = dec.read_u32_le()? as usize;
        if null_count > MAX_STATE_NULLIFIERS {
            return Err(CodecError::ExceedsMaxSize {
                len: null_count,
                max: MAX_STATE_NULLIFIERS,
            }
            .into());
        }
        let mut nullifiers = NullifierSet::new();
        for _ in 0..null_count {
            let n = dec.read_bytes32()?;
            nullifiers.insert(n)?;
        }

        let escrow_count = dec.read_u32_le()? as usize;
        if escrow_count > MAX_STATE_ESCROWS {
            return Err(CodecError::ExceedsMaxSize {
                len: escrow_count,
                max: MAX_STATE_ESCROWS,
            }
            .into());
        }
        let mut escrows = BTreeMap::new();
        for _ in 0..escrow_count {
            let entry = EscrowEntry::decode(&mut dec)?;
            escrows.insert(entry.id, entry);
        }

        dec.finish()?;
        Ok(Self {
            slot,
            epoch,
            accounts,
            pools,
            nullifiers,
            escrows,
        })
    }
}
