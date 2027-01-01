//! Activation happens at an epoch boundary. The last block of an epoch
//! commits the rules for its child, including any change made in that block.
//!
//! ```text
//! installed code    A    B    C
//! host schedule     A---------C---->
//! registry               B
//! active epoch      0    1    2
//! ```

use crate::{
    BlockLimits, EvmError,
    types::{DEFAULT_BLOCKS_PER_EPOCH, DEFAULT_TERM_LENGTH},
};
use alloy_consensus::Header;
use alloy_primitives::{B256, keccak256};
use commonware_consensus::types::{Epoch, EpochInfo, Epocher, Height};
use commonware_evm_rules::{
    CwBlockEnv, DEFAULT_BASE_FEE, DEFAULT_BLOCK_GAS_LIMIT, FeePolicy, PolicyError, StakingPolicy,
    StateSnapshot, eip1559_next_base_fee,
};
use commonware_utils::Array;
use std::{collections::BTreeMap, sync::Arc};

/// Price per gas in wei, before any priority fee. The child's fork sets
/// the price even when its parent used a different rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BaseFee {
    /// Adjust the parent's price according to gas usage.
    Eip1559 {
        /// Initial price and lower bound on subsequent prices.
        minimum: u64,
    },
    /// Charge the same base fee at every height in this fork.
    Fixed(u64),
}

impl Default for BaseFee {
    fn default() -> Self {
        Self::Eip1559 {
            minimum: DEFAULT_BASE_FEE,
        }
    }
}

impl BaseFee {
    /// Price in the genesis header.
    pub fn initial(self) -> u64 {
        self.resolve(0)
    }

    /// Price in the child of `parent`.
    pub fn next(self, parent: &Header) -> u64 {
        self.resolve(eip1559_next_base_fee(parent, 0))
    }

    // Admission can cache the parent's adjustment before it knows the child fork.
    pub(crate) fn resolve(self, adjusted: u64) -> u64 {
        match self {
            Self::Eip1559 { minimum } => adjusted.max(minimum),
            Self::Fixed(price) => price,
        }
    }
}

/// Chain rules in effect for an entire epoch. Worker counts, cache sizes and
/// other local choices stay in [crate::EvmConfig].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fork {
    /// Number of blocks per epoch. Changes require a shared height schedule.
    pub blocks_per_epoch: u64,
    /// Host commitment to the consensus implementation and any preinstalled
    /// key assignments. Change this when deploying new voting rules.
    pub consensus_id: B256,
    /// Number of views in a leader's term.
    pub term_length: u32,
    /// Advance the initial leader by one position at each epoch.
    pub rotate_epoch_leader: bool,
    /// Maximum distance ahead of the local clock for candidate timestamps.
    pub max_timestamp_drift_secs: u64,
    /// Gas available to an entire block.
    pub block_gas_limit: u64,
    /// Base fee charged per unit of gas.
    pub base_fee: BaseFee,
    /// Destination of transaction tips.
    pub fee_policy: FeePolicy,
    /// Gas per byte of new state. Zero keeps Osaka pricing.
    pub state_gas_per_byte: u16,
    /// Require a signed list covering additional accounts and storage reads.
    pub require_access_lists: bool,
    /// Host-defined transaction handlers and precompiles, identified by revision.
    pub extension: Option<commonware_evm_rules::Extension>,
}

impl Default for Fork {
    fn default() -> Self {
        Self {
            blocks_per_epoch: DEFAULT_BLOCKS_PER_EPOCH,
            consensus_id: B256::ZERO,
            term_length: DEFAULT_TERM_LENGTH as u32,
            rotate_epoch_leader: true,
            max_timestamp_drift_secs: 2,
            block_gas_limit: DEFAULT_BLOCK_GAS_LIMIT,
            base_fee: BaseFee::default(),
            fee_policy: FeePolicy::default(),
            state_gas_per_byte: 0,
            require_access_lists: false,
            extension: Some(commonware_evm_rules::NATIVE_AA),
        }
    }
}

impl Fork {
    /// Digest selected by the admin and committed by the preceding block.
    /// Installing another revision does not change this digest.
    pub fn id(&self) -> B256 {
        let mut bytes = Vec::from(&b"_COMMONWARE_EVM_FORK_V2"[..]);
        bytes.extend_from_slice(&self.blocks_per_epoch.to_be_bytes());
        bytes.extend_from_slice(self.consensus_id.as_slice());
        bytes.extend_from_slice(&self.term_length.to_be_bytes());
        bytes.push(self.rotate_epoch_leader.into());
        bytes.extend_from_slice(&self.max_timestamp_drift_secs.to_be_bytes());
        bytes.extend_from_slice(&self.block_gas_limit.to_be_bytes());
        bytes.extend_from_slice(&self.base_fee.initial().to_be_bytes());
        bytes.extend_from_slice(&self.state_gas_per_byte.to_be_bytes());

        //   bit 1            bit 0
        //   fixed base fee   required access list
        let fixed = matches!(self.base_fee, BaseFee::Fixed(_));
        bytes.push(u8::from(self.require_access_lists) | (u8::from(fixed) << 1));
        match self.fee_policy {
            FeePolicy::Eip1559CoinbaseEndOfBlock => bytes.push(0),
            FeePolicy::Eip1559TreasuryEndOfBlock(address) => {
                bytes.push(1);
                bytes.extend_from_slice(address.as_slice());
            }
            FeePolicy::BurnAll => bytes.push(2),
        }
        if let Some(ext) = self.extension {
            bytes.extend_from_slice(ext.id.as_slice());
        }
        keccak256(bytes)
    }

    /// Execution context shared by block builders, validators and replay hosts.
    pub const fn environment(&self, epoch: u64) -> CwBlockEnv {
        CwBlockEnv {
            epoch,
            state_gas_per_byte: self.state_gas_per_byte,
            require_access_lists: self.require_access_lists,
            extension: self.extension,
            fee_policy: self.fee_policy,
        }
    }

    fn validate(&self) -> Result<(), EvmError> {
        if self.blocks_per_epoch < 2 || self.term_length == 0 {
            return Err(EvmError::Config(
                "epochs need at least two blocks and terms at least one view".into(),
            ));
        }
        if self.block_gas_limit < commonware_evm_rules::evm::BASE_GAS {
            return Err(EvmError::Config(
                "block gas below the transaction minimum".into(),
            ));
        }
        BlockLimits::new(self.block_gas_limit)?;
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct Start {
    epoch: u64,
    height: u64,
    id: B256,
    length: u64,
}

/// Installed revisions and coordinated activation epochs. Store the same
/// history on validators and replay hosts. The registry may also select an
/// installed revision without changing the height-to-epoch mapping.
#[derive(Clone, Debug)]
pub struct Forks {
    scheduled: Arc<Vec<Start>>,
    installed: Arc<BTreeMap<B256, Fork>>,
}

impl Default for Forks {
    fn default() -> Self {
        Self::new(Fork::default()).expect("valid default fork")
    }
}

impl Forks {
    /// Start a schedule with the rules for epoch zero.
    pub fn new(genesis: Fork) -> Result<Self, EvmError> {
        genesis.validate()?;
        let id = genesis.id();
        Ok(Self {
            scheduled: Arc::new(vec![Start {
                epoch: 0,
                height: 0,
                id,
                length: genesis.blocks_per_epoch,
            }]),
            installed: Arc::new(BTreeMap::from([(id, genesis)])),
        })
    }

    /// Install code without activating it. Return its on-chain identifier.
    pub fn install(&mut self, rules: Fork) -> Result<B256, EvmError> {
        rules.validate()?;
        let id = rules.id();
        Arc::make_mut(&mut self.installed)
            .entry(id)
            .or_insert(rules);
        Ok(id)
    }

    /// Append an activation known to every node before the boundary.
    pub fn schedule(&mut self, epoch: u64, rules: Fork) -> Result<B256, EvmError> {
        let last = self.scheduled.last().expect("genesis");
        if epoch <= last.epoch {
            return Err(EvmError::Config("activation epochs must increase".into()));
        }
        let height = self
            .first(Epoch::new(epoch))
            .filter(|h| {
                h.get()
                    .checked_add(rules.blocks_per_epoch.saturating_sub(1))
                    .is_some()
            })
            .ok_or_else(|| EvmError::Config("activation exceeds the height range".into()))?;
        let id = self.install(rules)?;
        Arc::make_mut(&mut self.scheduled).push(Start {
            epoch,
            height: height.get(),
            id,
            length: rules.blocks_per_epoch,
        });
        Ok(id)
    }

    /// Transport capacity covers the largest installed budget. Each block
    /// must still fit the exact budget selected by its parent.
    pub fn limits(&self) -> BlockLimits {
        let gas = self
            .installed
            .values()
            .map(|rules| rules.block_gas_limit)
            .max()
            .expect("genesis");
        BlockLimits::new(gas).expect("budgets checked at installation")
    }

    /// The rules committed by genesis, independent of future installations.
    pub fn genesis(&self) -> Fork {
        self.installed[&self.scheduled[0].id]
    }

    /// Look up the rules committed by the parent. Never substitute a local
    /// default for an unknown revision or a different epoch clock.
    pub fn resolve(&self, epoch: u64, id: B256) -> Result<Fork, EvmError> {
        let fork = self
            .installed
            .get(&id)
            .ok_or_else(|| EvmError::Config(format!("missing rules {id} for epoch {epoch}")))?;
        if self.start(epoch).length != fork.blocks_per_epoch {
            return Err(EvmError::Config(format!(
                "epoch clock disagrees with rules {id}"
            )));
        }
        Ok(*fork)
    }

    fn start(&self, epoch: u64) -> &Start {
        &self.scheduled[self.scheduled.partition_point(|s| s.epoch <= epoch) - 1]
    }

    /// Read governance from the same snapshot as the committee. The most
    /// recent activation wins. The on-chain decision wins a tie.
    pub async fn active<P: Array>(
        &self,
        epoch: u64,
        policy: &impl StakingPolicy<P>,
        state: &impl StateSnapshot,
    ) -> Result<B256, PolicyError> {
        let local = self.start(epoch);
        if let Some((at, id)) = policy.activation(epoch, state).await? {
            if at == 0 || at > epoch || id.is_zero() {
                return Err(PolicyError::Custom("invalid governance activation".into()));
            }
            if at >= local.epoch {
                return Ok(id);
            }
        }
        Ok(local.id)
    }
}

// Marshal needs the clock before it has synced the registry. A change to
// epoch length is therefore part of the host schedule.
impl Epocher for Forks {
    fn containing(&self, height: Height) -> Option<EpochInfo> {
        let start =
            &self.scheduled[self.scheduled.partition_point(|s| s.height <= height.get()) - 1];
        let epoch = Epoch::new(start.epoch + (height.get() - start.height) / start.length);
        Some(EpochInfo::new(
            epoch,
            height,
            self.first(epoch)?,
            self.last(epoch)?,
        ))
    }

    fn first(&self, epoch: Epoch) -> Option<Height> {
        let s = self.start(epoch.get());
        let delta = (epoch.get() - s.epoch).checked_mul(s.length)?;
        s.height.checked_add(delta).map(Height::new)
    }

    fn last(&self, epoch: Epoch) -> Option<Height> {
        let length = self.start(epoch.get()).length;
        self.first(epoch)?
            .get()
            .checked_add(length - 1)
            .map(Height::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::Address;
    use commonware_evm_rules::Extension;
    use std::collections::BTreeSet;

    #[test]
    fn the_child_selects_the_base_fee_after_a_full_block() {
        let mut parent = Header {
            base_fee_per_gas: Some(DEFAULT_BASE_FEE),
            gas_limit: DEFAULT_BLOCK_GAS_LIMIT,
            gas_used: DEFAULT_BLOCK_GAS_LIMIT,
            ..Default::default()
        };
        let dynamic = Fork::default().base_fee;
        let fixed = BaseFee::Fixed(DEFAULT_BASE_FEE);
        assert_eq!(dynamic.initial(), DEFAULT_BASE_FEE);
        assert_eq!(dynamic.next(&parent), 1_125_000_000);
        assert_eq!(fixed.next(&parent), DEFAULT_BASE_FEE);

        // Enter the fixed fork below the previous price, then return to EIP-1559.
        parent.base_fee_per_gas = Some(2 * DEFAULT_BASE_FEE);
        assert_eq!(fixed.next(&parent), DEFAULT_BASE_FEE);
        parent.base_fee_per_gas = Some(fixed.next(&parent));
        assert_eq!(dynamic.next(&parent), 1_125_000_000);
        parent.gas_used = 0;
        assert_eq!(dynamic.next(&parent), DEFAULT_BASE_FEE);
    }

    #[test]
    fn fork_id_binds_each_rule_and_the_host_revision() {
        let base = Fork::default();
        let extension = Extension {
            id: B256::ZERO,
            decode: |_, _| Err("no custom types".into()),
            configure: |_, _| {},
        };
        let revisions = [
            base,
            Fork {
                term_length: 1,
                ..base
            },
            Fork {
                blocks_per_epoch: 3,
                ..base
            },
            Fork {
                consensus_id: B256::repeat_byte(2),
                ..base
            },
            Fork {
                rotate_epoch_leader: false,
                ..base
            },
            Fork {
                max_timestamp_drift_secs: 0,
                ..base
            },
            Fork {
                block_gas_limit: 42_000,
                ..base
            },
            Fork {
                base_fee: BaseFee::Eip1559 {
                    minimum: DEFAULT_BASE_FEE + 1,
                },
                ..base
            },
            Fork {
                base_fee: BaseFee::Fixed(DEFAULT_BASE_FEE),
                ..base
            },
            Fork {
                base_fee: BaseFee::Fixed(DEFAULT_BASE_FEE + 1),
                ..base
            },
            Fork {
                base_fee: BaseFee::Fixed(DEFAULT_BASE_FEE),
                require_access_lists: true,
                ..base
            },
            Fork {
                state_gas_per_byte: 1530,
                ..base
            },
            Fork {
                require_access_lists: true,
                ..base
            },
            Fork {
                fee_policy: FeePolicy::BurnAll,
                ..base
            },
            Fork {
                fee_policy: FeePolicy::Eip1559TreasuryEndOfBlock(Address::ZERO),
                ..base
            },
            Fork {
                fee_policy: FeePolicy::Eip1559TreasuryEndOfBlock(Address::repeat_byte(7)),
                ..base
            },
            Fork {
                extension: Some(extension),
                ..base
            },
            Fork {
                extension: Some(Extension {
                    id: B256::repeat_byte(1),
                    ..extension
                }),
                ..base
            },
        ];
        assert_eq!(
            revisions
                .iter()
                .map(Fork::id)
                .collect::<BTreeSet<_>>()
                .len(),
            revisions.len()
        );
    }

    #[test]
    fn scheduled_lengths_preserve_prior_epoch_boundaries() {
        // Installing a larger budget reserves space without changing the clock.
        let first = Fork {
            blocks_per_epoch: 4,
            block_gas_limit: 100_000,
            ..Fork::default()
        };
        let second = Fork {
            blocks_per_epoch: 7,
            block_gas_limit: 200_000,
            ..first
        };
        let mut forks = Forks::new(first).unwrap();
        let original = forks.clone();
        let second_id = forks.install(second).unwrap();
        assert_eq!(forks.limits().gas(), second.block_gas_limit);
        assert!(original.resolve(2, second_id).is_err());
        assert!(forks.resolve(2, second_id).is_err());
        assert_eq!(forks.first(Epoch::new(3)), Some(Height::new(12)));

        //    epoch    0     1      2       3      4
        //    height  0..3  4..7  8..14  15..21  22..25
        assert_eq!(forks.schedule(2, second).unwrap(), second_id);
        assert_eq!(forks.schedule(4, first).unwrap(), first.id());
        assert_eq!(forks.genesis(), first);
        for (e, lo, hi) in [(0, 0, 3), (1, 4, 7), (2, 8, 14), (3, 15, 21), (4, 22, 25)] {
            let epoch = Epoch::new(e);
            assert_eq!(forks.first(epoch), Some(Height::new(lo)));
            assert_eq!(forks.last(epoch), Some(Height::new(hi)));
            for h in lo..=hi {
                let info = forks.containing(Height::new(h)).unwrap();
                assert_eq!(info.epoch(), epoch);
                assert_eq!(info.first(), Height::new(lo));
                assert_eq!(info.last(), Height::new(hi));
            }
        }

        // No rejected edit moves a boundary or replaces its installed rules.
        assert!(forks.schedule(4, second).is_err());
        assert!(forks.schedule(3, second).is_err());
        assert!(forks.schedule(u64::MAX, second).is_err());
        assert!(
            forks
                .schedule(
                    5,
                    Fork {
                        blocks_per_epoch: 1,
                        ..first
                    }
                )
                .is_err()
        );
        assert_eq!(forks.resolve(3, second_id).unwrap(), second);
        assert_eq!(forks.first(Epoch::new(5)), Some(Height::new(26)));
        assert!(forks.first(Epoch::new(u64::MAX)).is_none());
    }
}
