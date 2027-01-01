use super::{Routes, next_view};
use crate::{
    EvmError, Forks,
    consensus::{
        Committee, OrchestratorConfig, SchemeBuilder,
        orchestrator::{Schedule, proposers},
    },
    types::block::{BlockFormat, Whole},
};
use alloy_consensus::Header;
use alloy_primitives::B256;
use commonware_codec::{Copying, Decode as _, Read};
use commonware_consensus::{
    Epochable as _, Viewable as _,
    simplex::{
        elector::{Config, Elector as _, RoundRobinElector},
        scheme::Scheme,
        types::Certificate,
    },
    types::{Epoch, Epocher as _, Height, View},
};
use commonware_cryptography::certificate::{Roster as _, ScopeCfg, Verifier};
use commonware_evm_rules::{ExtraData, StakingPolicy, StateSnapshot};
use commonware_parallel::Strategy;
use rand_core::CryptoRng;
use std::marker::PhantomData;

/// Predicts the proposal leader from finalized state and signed Simplex certificates.
/// The host authenticates the parent and its state, selects the chain's block format
/// and supplies the same voting domain as the validators. No signing key is needed.
pub struct RouteVerifier<B: SchemeBuilder, F = Whole> {
    routes: Routes,
    verifier: B::Scheme,
    elector: Schedule<RoundRobinElector<B::Scheme>>,
    format: PhantomData<F>,
}

impl<B: SchemeBuilder, F: BlockFormat<B::Name>> RouteVerifier<B, F>
where
    B::Scheme: Scheme<F::Commitment>,
    <B::Scheme as Verifier>::Certificate: Read<Cfg: ScopeCfg<Epoch>>,
{
    /// Resolve the committee and election rules for the child of a finalized header.
    /// The snapshot must contain the post-state of that exact header.
    pub async fn new<P: StakingPolicy<B::Name>>(
        chain_id: u64,
        genesis: B256,
        parent: &Header,
        forks: &Forks,
        policy: &P,
        preset: &B,
        state: &impl StateSnapshot,
    ) -> Result<Self, EvmError> {
        // A boundary belongs to the outgoing committee. Its child starts at view one.
        let (epoch, view) = child(parent, forks)?;
        if parent.number == 0 && parent.hash_slow() != genesis {
            return Err(EvmError::Config("wrong genesis header".into()));
        }
        let id = forks.active(epoch.get(), policy, state).await?;
        let fork = forks.resolve(epoch.get(), id)?;
        let peers = policy.validators(epoch.get(), state).await?;
        if !F::supports(peers.len()) {
            return Err(EvmError::Config("unsupported committee size".into()));
        }

        // The verifier and elector must index the same seats as the relay list.
        let committee = Committee::from_peers::<P>(chain_id, epoch, &peers);
        let verifier = preset.verifier(&committee)?;
        let schedule = OrchestratorConfig::default().schedule::<_, P>(&fork, &peers, &verifier)?;
        let elector = Config::<B::Scheme>::build(schedule, peers.keys());
        let mut routes = Routes {
            chain_id,
            genesis,
            height: parent.number,
            epoch: epoch.get(),
            view: 1,
            leader: 0,
            validators: Vec::new(),
        };
        routes.install::<_, P>(Height::new(parent.number), &peers);
        routes.advance(epoch, view, &elector);
        Ok(Self {
            routes,
            verifier,
            elector,
            format: PhantomData,
        })
    }

    /// Install a newer finalized parent. Within an epoch only addresses and
    /// the view floor can change. An error leaves the previous snapshot intact.
    pub async fn refresh<P: StakingPolicy<B::Name>>(
        &mut self,
        parent: &Header,
        forks: &Forks,
        policy: &P,
        preset: &B,
        state: &impl StateSnapshot,
    ) -> Result<bool, EvmError> {
        // Late state reads cannot retreat the routing cursor.
        if parent.number <= self.routes.height {
            return Ok(false);
        }
        let (epoch, view) = child(parent, forks)?;
        if epoch.get() < self.routes.epoch {
            return Err(EvmError::Config("routing epoch regressed".into()));
        }

        // A new epoch replaces the verifier, roster and election together.
        if epoch.get() != self.routes.epoch {
            *self = Self::new(
                self.routes.chain_id,
                self.routes.genesis,
                parent,
                forks,
                policy,
                preset,
                state,
            )
            .await?;
        } else {
            let peers = policy.validators(epoch.get(), state).await?;
            if peers.keys() != self.verifier.participants()
                || proposers::<_, P>(&peers) != self.elector.proposers
            {
                return Err(EvmError::Config("committee changed within epoch".into()));
            }
            self.routes
                .install::<_, P>(Height::new(parent.number), &peers);
            self.routes.advance(epoch, view, &self.elector);
        }
        Ok(true)
    }

    /// Returns the prediction and the ordered endpoints of its active committee.
    pub const fn routes(&self) -> &Routes {
        &self.routes
    }

    /// Returns true only when a verified certificate advances the prediction.
    /// A notarization predicts the next view before local certification is known.
    pub fn observe(
        &mut self,
        raw: &[u8],
        rng: &mut impl CryptoRng,
        strategy: &impl Strategy,
    ) -> bool {
        // Bound the entire frame and decode under the installed committee.
        let count = self.verifier.participants().len() as u32;
        if raw.len() > Certificate::<B::Scheme, F::Commitment>::max_encode_size(count) {
            return false;
        }
        let cfg = self.verifier.certificate_codec_config();
        let Ok(certificate) =
            Certificate::<B::Scheme, F::Commitment>::decode_cfg(Copying(raw), &cfg)
        else {
            return false;
        };

        // Compare successors, since a lower nullification can skip an entire term.
        let epoch = certificate.epoch();
        let Some(next) = next_view(
            certificate.view(),
            matches!(certificate, Certificate::Nullification(_)),
            self.elector.terms().length(),
        ) else {
            return false;
        };
        if epoch.get() != self.routes.epoch
            || next.get() <= self.routes.view
            || !certificate.verify(rng, &self.verifier, strategy)
        {
            return false;
        }
        self.routes.advance(epoch, next, &self.elector);
        true
    }
}

fn child(parent: &Header, forks: &Forks) -> Result<(Epoch, View), EvmError> {
    // Check the parent's round against the host's epoch clock.
    let invalid = || EvmError::Config("invalid finalized parent round".into());
    let extra = ExtraData::decode(&parent.extra_data).map_err(|_| invalid())?;
    let height = Height::new(parent.number);
    let info = forks.containing(height).ok_or_else(invalid)?;
    if extra.epoch != info.epoch().get() || (extra.view == 0) != (parent.number == 0) {
        return Err(invalid());
    }

    // Only a child in the same epoch inherits its parent's view floor.
    let child = Height::new(parent.number.checked_add(1).ok_or_else(invalid)?);
    let epoch = forks.containing(child).ok_or_else(invalid)?.epoch();
    let view = if epoch == info.epoch() {
        extra.view.checked_add(1).ok_or_else(invalid)?
    } else {
        1
    };
    Ok((epoch, View::new(view)))
}
