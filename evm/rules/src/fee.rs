//! Pluggable EIP-1559 fee settlement policies and gas price calculations.

use alloy_consensus::Header;
use alloy_primitives::Address;

/// Standard EIP-1559 base fee elasticity multiplier.
pub const BASE_FEE_ELASTICITY: u128 = 2;

/// Standard EIP-1559 max change denominator.
pub const BASE_FEE_MAX_CHANGE_DENOMINATOR: u128 = 8;

/// Pluggable transaction fee settlement policy.
///
/// Effective gas prices always follow standard EIP-1559 semantics (`min(max_fee, base_fee + tip)`)
/// so standard Ethereum wallets never overpay their max fee cap. Tip credits are accumulated per
/// transaction in [`crate::CwTxResultExt::priority_fee`] and credited **once at end-of-block**,
/// eliminating intra-block write-after-write contention on `header.beneficiary`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FeePolicy {
    /// Base fee is burned; accumulated priority fees are credited to `header.beneficiary` once at
    /// end-of-block.
    #[default]
    Eip1559CoinbaseEndOfBlock,
    /// Base fee is burned; accumulated priority fees are credited to a fixed treasury address once
    /// at end-of-block.
    Eip1559TreasuryEndOfBlock(Address),
    /// Both base fee and priority fee are burned (zero end-of-block fee recipient touch).
    BurnAll,
}

impl FeePolicy {
    /// Returns the recipient address for accumulated end-of-block priority tips, if any.
    pub const fn tip_recipient(&self, beneficiary: Address) -> Option<Address> {
        match *self {
            Self::Eip1559CoinbaseEndOfBlock => Some(beneficiary),
            Self::Eip1559TreasuryEndOfBlock(treasury) => Some(treasury),
            Self::BurnAll => None,
        }
    }
}

/// Computes the standard EIP-1559 effective gas price (`min(max_fee, base_fee + max_priority_fee)`).
pub const fn eip1559_effective_gas_price(
    max_fee_per_gas: u128,
    max_priority_fee_per_gas: u128,
    base_fee_per_gas: u64,
) -> u128 {
    let base = base_fee_per_gas as u128;
    let tip = max_priority_fee_per_gas;
    let with_tip = base.saturating_add(tip);
    if with_tip < max_fee_per_gas {
        with_tip
    } else {
        max_fee_per_gas
    }
}

/// Computes the next block's EIP-1559 base fee from `parent`, clamped at `min_base_fee`.
pub const fn eip1559_next_base_fee(parent: &Header, min_base_fee: u64) -> u64 {
    match parent.base_fee_per_gas {
        Some(fee) => next_base_fee(fee, parent.gas_limit, parent.gas_used, min_base_fee),
        None => min_base_fee,
    }
}

/// The gas total fixes the next base fee before the state and receipt roots are ready.
pub const fn next_base_fee(fee: u64, gas_limit: u64, gas_used: u64, min_base_fee: u64) -> u64 {
    let parent_base_fee = fee as u128;
    let gas_target = (gas_limit as u128) / BASE_FEE_ELASTICITY;
    if gas_target == 0 {
        return min_base_fee;
    }
    let parent_gas_used = gas_used as u128;
    let next = if parent_gas_used == gas_target {
        parent_base_fee
    } else if parent_gas_used > gas_target {
        let delta = parent_gas_used - gas_target;
        let increase =
            (parent_base_fee.saturating_mul(delta) / gas_target) / BASE_FEE_MAX_CHANGE_DENOMINATOR;
        parent_base_fee.saturating_add(if increase == 0 { 1 } else { increase })
    } else {
        let delta = gas_target - parent_gas_used;
        let decrease =
            (parent_base_fee.saturating_mul(delta) / gas_target) / BASE_FEE_MAX_CHANGE_DENOMINATOR;
        parent_base_fee.saturating_sub(decrease)
    };
    let clamped = if next > u64::MAX as u128 {
        u64::MAX
    } else {
        next as u64
    };
    if clamped < min_base_fee {
        min_base_fee
    } else {
        clamped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_gas_price_respects_cap() {
        assert_eq!(eip1559_effective_gas_price(100, 10, 80), 90);
        assert_eq!(eip1559_effective_gas_price(85, 10, 80), 85);
        assert_eq!(eip1559_effective_gas_price(80, 0, 80), 80);
    }

    #[test]
    fn next_base_fee_adjusts_up_and_down() {
        let mut parent = Header {
            gas_limit: 30_000_000,
            gas_used: 15_000_000,
            base_fee_per_gas: Some(1_000_000_000),
            ..Header::default()
        };
        assert_eq!(eip1559_next_base_fee(&parent, 1_000_000_000), 1_000_000_000);

        parent.gas_used = 30_000_000;
        assert_eq!(eip1559_next_base_fee(&parent, 1_000_000_000), 1_125_000_000);

        parent.gas_used = 0;
        assert_eq!(eip1559_next_base_fee(&parent, 500_000_000), 875_000_000);
        // Respects floor.
        assert_eq!(eip1559_next_base_fee(&parent, 1_000_000_000), 1_000_000_000);
    }
}
