//! Follow the Simplex leader from indexed finalized state and live certificates.
//!
//! ```text
//! finalized index --> RpcServer::reader --> pinned header and storage --+
//!                                                                      v
//! EvmNodeBuilder::with_certificates --> bounded ring -------------> RouteFollower
//!                                                                      |
//!                                                                      v
//! wallet --> eth_sendRawTransaction --> Submission -------------> leader relay
//! ```
//!
//! Give the validator a sender from [`ring::channel`] via
//! `EvmNodeBuilder::with_certificates`. The relay host can use a verifier-only
//! preset such as `WotsCPreset::observer` with the chain's public configuration.
//! Choose `Whole` or `Coded` to match the validators' proposal format.
//! Use a trusted finalized index and a feed attached to the live tip.
//! The host supplies the chain's execution rules for RPC calls and replay.

use alloy_consensus::Header;
use alloy_primitives::{Address, U256};
use bytes::Bytes;
use commonware_codec::Read;
use commonware_consensus::{simplex::scheme::Scheme, types::Epoch};
use commonware_cryptography::certificate::{ScopeCfg, Verifier};
use commonware_evm::{
    Forks, SchemeBuilder,
    consensus::RouteVerifier,
    rules::{PolicyError, StakingPolicy, StateSnapshot},
    types::block::{BlockFormat, Whole},
};
use commonware_parallel::Sequential;
use commonware_utils::channel::ring;
use exoware_evm::{
    ChainIdentity, HeaderRecord, HistoricalDatabase, Reader, RelayElection, RouteFollower,
};

#[cfg(test)]
mod tests;

/// Resolve committees and relays from the same published state that the RPC server serves.
pub struct IndexedElection<B: SchemeBuilder, P, F = Whole> {
    forks: Forks,
    policy: P,
    preset: B,
    verifier: Option<RouteVerifier<B, F>>,
}

impl<B, P, F> IndexedElection<B, P, F>
where
    B: SchemeBuilder,
    P: StakingPolicy<B::Name>,
    F: BlockFormat<B::Name>,
    B::Scheme: Scheme<F::Commitment>,
    <B::Scheme as Verifier>::Certificate: Read<Cfg: ScopeCfg<Epoch>>,
{
    /// Use the same fork schedule, staking policy and signing domain as the validators.
    pub const fn new(forks: Forks, policy: P, preset: B) -> Self {
        Self {
            forks,
            policy,
            preset,
            verifier: None,
        }
    }

    async fn install_snapshot(
        &mut self,
        chain: ChainIdentity,
        header: &Header,
        state: &impl StateSnapshot,
    ) -> anyhow::Result<()> {
        if let Some(verifier) = &mut self.verifier {
            let routes = verifier.routes();
            anyhow::ensure!(
                routes.chain_id == chain.chain_id && routes.genesis == chain.genesis,
                "indexed routing chain changed"
            );
            verifier
                .refresh(header, &self.forks, &self.policy, &self.preset, state)
                .await?;
        } else {
            self.verifier = Some(
                RouteVerifier::new(
                    chain.chain_id,
                    chain.genesis,
                    header,
                    &self.forks,
                    &self.policy,
                    &self.preset,
                    state,
                )
                .await?,
            );
        }
        Ok(())
    }
}

impl<B, P, F> RelayElection for IndexedElection<B, P, F>
where
    B: SchemeBuilder,
    P: StakingPolicy<B::Name>,
    F: BlockFormat<B::Name>,
    B::Scheme: Scheme<F::Commitment>,
    <B::Scheme as Verifier>::Certificate: Read<Cfg: ScopeCfg<Epoch>>,
{
    type Error = anyhow::Error;

    async fn install(
        &mut self,
        chain: ChainIdentity,
        header: HeaderRecord,
        state: HistoricalDatabase,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            state.block() == header.number(),
            "routing snapshot is at height {} but the header is at height {}",
            state.block(),
            header.number(),
        );
        self.install_snapshot(chain, &header.header, &IndexedSnapshot(state))
            .await
    }

    fn advance(&mut self, certificate: &[u8]) -> bool {
        self.verifier
            .as_mut()
            .is_some_and(|verifier| verifier.observe(certificate, &mut rand::rng(), &Sequential))
    }

    fn current(&self) -> (u64, Option<(&str, u16)>) {
        let Some(verifier) = &self.verifier else {
            return (0, None);
        };
        let routes = verifier.routes();
        let relay = routes
            .validators
            .get(routes.leader as usize)
            .and_then(Option::as_ref)
            .map(|(host, port)| (host.as_str(), *port));
        (routes.epoch, relay)
    }
}

struct IndexedSnapshot(HistoricalDatabase);

impl StateSnapshot for IndexedSnapshot {
    async fn storage(&self, address: Address, slot: U256) -> Result<U256, PolicyError> {
        self.0
            .storage(address, slot)
            .await
            .map_err(|err| PolicyError::State(Box::new(err)))
    }
}

/// Drive a server's route from a live certificate ring and publication notifications.
/// Start after publishing the initial head. Notify after publishing epoch boundaries or
/// registry edits, including edits that only change a relay address. If the writer uses
/// `RpcServer::notify_block`, send the notification after that call. Multiple notifications
/// may coalesce because each refresh reads the latest published head.
///
/// Exoware expires a silent route. Replay and registry refresh do not renew its lifetime.
/// The route is withdrawn when either stream reaches its end, the task is cancelled or a refresh fails.
/// To restart, pair a new `Submission` and follower with a new server and a live feed.
///
/// ```no_run
/// # use anyhow::Result;
/// # use bytes::Bytes;
/// # use commonware_evm::{Forks, WotsCPreset, consensus::wots::{Identity, VoteTree},
/// #     rules::AdminValidatorPolicy, types::block::Whole};
/// # use commonware_evm_example::routing::{IndexedElection, follow};
/// # use commonware_utils::channel::ring;
/// # use exoware_evm::{ExecutionRules, Reader, RpcConfig, RpcServer, Submission};
/// # async fn host(
/// #     reader: Reader,
/// #     rules: impl ExecutionRules,
/// #     forks: Forks,
/// #     policy: AdminValidatorPolicy<Identity>,
/// #     public_name: Identity,
/// #     certificates: ring::Receiver<Bytes>,
/// #     published: ring::Receiver<()>,
/// # ) -> Result<()> {
/// let preset = WotsCPreset::<VoteTree>::observer(public_name);
/// let election = IndexedElection::<_, _, Whole>::new(forks, policy, preset);
/// let (submission, follower) = Submission::streamed(reader.chain(), election)?;
/// let rpc = RpcServer::with_extensions(reader, rules, submission, RpcConfig::default());
/// // Serve clones of `rpc` while driving the follower with the server's reader.
/// follow(follower, rpc.reader(), certificates, published).await?;
/// # Ok(())
/// # }
/// ```
pub async fn follow<R: RelayElection>(
    mut follower: RouteFollower<R>,
    reader: &Reader,
    mut certificates: ring::Receiver<Bytes>,
    mut published: ring::Receiver<()>,
) -> Result<(), R::Error> {
    follower = follower.refresh(reader).await?;
    loop {
        commonware_macros::select! {
            update = published.recv() => {
                let Some(()) = update else { return Ok(()) };
                follower = follower.refresh(reader).await?;
            },
            certificate = certificates.recv() => {
                let Some(certificate) = certificate else { return Ok(()) };
                follower.certificate(&certificate);
            },
        }
    }
}
