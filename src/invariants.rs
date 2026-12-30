//! Deterministic verifier kernel mirroring Mote's Lean 4 invariants.
//!
//! All checks are fail-closed, panic-free, and use checked `u128` arithmetic.

use std::fmt;

/// Basis-point denominator (100% = 10,000 bps).
pub const BPS_DENOMINATOR: u128 = 10_000;
/// Default maximum net reserve drain per epoch (5% = 500 bps).
pub const DEFAULT_MAX_DRAIN_BPS: u128 = 500;
/// Single-slot withdrawal threshold triggering exit escrow (2% = 200 bps).
pub const EXIT_ESCROW_THRESHOLD_BPS: u128 = 200;
/// Default time lock in slots for escrowed withdrawals.
pub const EXIT_ESCROW_LOCK_SLOTS: u64 = 100;

/// Explicit failure reasons returned by invariant checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvariantError {
    ConservationViolation {
        total_in: u128,
        total_out: u128,
    },
    Overflow(&'static str),
    ZeroReserve,
    ConstantProductViolation {
        prev_k: u128,
        next_k: u128,
    },
    OutflowCircuitBreaker {
        asset: &'static str,
        epoch_start: u128,
        next_reserve: u128,
        max_drain_bps: u128,
    },
    InvalidBasisPoints(u128),
    WithdrawalExceedsReserve {
        reserve: u128,
        withdrawal: u128,
    },
}

impl fmt::Display for InvariantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InvariantError::ConservationViolation {
                total_in,
                total_out,
            } => write!(
                f,
                "token conservation violated: total_in={total_in} != total_out={total_out}"
            ),
            InvariantError::Overflow(ctx) => write!(f, "integer overflow in {ctx}"),
            InvariantError::ZeroReserve => write!(f, "pool reserve must be non-zero"),
            InvariantError::ConstantProductViolation { prev_k, next_k } => write!(
                f,
                "constant-product violated: next_k={next_k} < prev_k={prev_k}"
            ),
            InvariantError::OutflowCircuitBreaker {
                asset,
                epoch_start,
                next_reserve,
                max_drain_bps,
            } => write!(
                f,
                "outflow circuit breaker tripped on {asset}: epoch_start={epoch_start}, next={next_reserve}, max_drain_bps={max_drain_bps}"
            ),
            InvariantError::InvalidBasisPoints(bps) => {
                write!(f, "invalid basis points {bps} (must be <= {BPS_DENOMINATOR})")
            }
            InvariantError::WithdrawalExceedsReserve {
                reserve,
                withdrawal,
            } => write!(
                f,
                "withdrawal {withdrawal} exceeds available reserve {reserve}"
            ),
        }
    }
}

impl std::error::Error for InvariantError {}

/// Verifies strict token conservation (`sum(inputs) == sum(outputs)`),
/// preventing unbacked minting or silent value destruction.
pub fn verify_token_conservation(inputs: &[u128], outputs: &[u128]) -> Result<(), InvariantError> {
    let mut total_in: u128 = 0;
    for &amt in inputs {
        total_in = total_in
            .checked_add(amt)
            .ok_or(InvariantError::Overflow("conservation_inputs"))?;
    }

    let mut total_out: u128 = 0;
    for &amt in outputs {
        total_out = total_out
            .checked_add(amt)
            .ok_or(InvariantError::Overflow("conservation_outputs"))?;
    }

    if total_in != total_out {
        return Err(InvariantError::ConservationViolation {
            total_in,
            total_out,
        });
    }
    Ok(())
}

/// Verifies the AMM constant-product invariant (`next_x * next_y >= prev_x * prev_y`)
/// with strictly non-zero reserves and overflow-safe checked `u128` multiplication.
pub fn verify_constant_product(
    prev_x: u128,
    prev_y: u128,
    next_x: u128,
    next_y: u128,
) -> Result<(), InvariantError> {
    if prev_x == 0 || prev_y == 0 || next_x == 0 || next_y == 0 {
        return Err(InvariantError::ZeroReserve);
    }

    let prev_k = prev_x
        .checked_mul(prev_y)
        .ok_or(InvariantError::Overflow("constant_product_prev"))?;
    let next_k = next_x
        .checked_mul(next_y)
        .ok_or(InvariantError::Overflow("constant_product_next"))?;

    if next_k < prev_k {
        return Err(InvariantError::ConstantProductViolation { prev_k, next_k });
    }
    Ok(())
}

/// Verifies the per-epoch Outflow Circuit Breaker using integer basis points:
/// `next * 10_000 >= epoch_start * (10_000 - max_drain_bps)`.
///
/// Any operation that leaves `next >= epoch_start` (such as deposits) is always allowed.
pub fn verify_outflow_circuit_breaker(
    asset: &'static str,
    epoch_start: u128,
    next: u128,
    max_drain_bps: u128,
) -> Result<(), InvariantError> {
    if max_drain_bps > BPS_DENOMINATOR {
        return Err(InvariantError::InvalidBasisPoints(max_drain_bps));
    }

    // Deposits and net-positive inflows never trigger the outflow circuit breaker.
    if next >= epoch_start {
        return Ok(());
    }

    let min_factor = BPS_DENOMINATOR
        .checked_sub(max_drain_bps)
        .ok_or(InvariantError::InvalidBasisPoints(max_drain_bps))?;

    let lhs = next
        .checked_mul(BPS_DENOMINATOR)
        .ok_or(InvariantError::Overflow("outflow_lhs"))?;
    let rhs = epoch_start
        .checked_mul(min_factor)
        .ok_or(InvariantError::Overflow("outflow_rhs"))?;

    if lhs < rhs {
        return Err(InvariantError::OutflowCircuitBreaker {
            asset,
            epoch_start,
            next_reserve: next,
            max_drain_bps,
        });
    }
    Ok(())
}

/// Returns `true` if a single-slot withdrawal exceeds 2% of `reserve_before`
/// and must therefore be routed into the time-locked exit escrow queue.
pub fn requires_exit_escrow(
    reserve_before: u128,
    withdrawal_amount: u128,
) -> Result<bool, InvariantError> {
    if reserve_before == 0 {
        return Err(InvariantError::ZeroReserve);
    }
    if withdrawal_amount > reserve_before {
        return Err(InvariantError::WithdrawalExceedsReserve {
            reserve: reserve_before,
            withdrawal: withdrawal_amount,
        });
    }

    let lhs = withdrawal_amount
        .checked_mul(BPS_DENOMINATOR)
        .ok_or(InvariantError::Overflow("exit_escrow_lhs"))?;
    let rhs = reserve_before
        .checked_mul(EXIT_ESCROW_THRESHOLD_BPS)
        .ok_or(InvariantError::Overflow("exit_escrow_rhs"))?;

    Ok(lhs > rhs)
}
