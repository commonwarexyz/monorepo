//! Build and execute proposals on the deterministic runtime with real QMDB batches.

use commonware_consensus::{
    simplex::{marshal::ancestry, types::Context},
    types::{Epoch, Round, View},
};
use commonware_cryptography::{Digested, Digestible as _, Signer as _, ed25519};
use commonware_evm::{
    BuiltEvmNode, Ed25519Preset, EvmBlock, EvmConfig, EvmNode, SchemeBuilder,
    consensus::EvmApplication,
    rules::StaticCommitteePolicy,
    state::{EvmDatabases, EvmUnmerkleized},
    types::block::Whole,
};
use commonware_glue::stateful::{Application as _, Input, Proposed};
use commonware_parallel::Sequential;
use commonware_runtime::{Supervisor as _, buffer::paged::CacheRef, deterministic};
use commonware_utils::{NZU16, NZUsize, ordered::Set};

pub(super) type Databases = EvmDatabases<deterministic::Context, Sequential>;
pub(super) type Policy = StaticCommitteePolicy<ed25519::PublicKey>;
pub(super) type App = EvmApplication<
    deterministic::Context,
    <Ed25519Preset as SchemeBuilder>::Scheme,
    Policy,
    Sequential,
>;

pub(super) async fn configured_proposer(
    context: &deterministic::Context,
    config: EvmConfig,
) -> BuiltEvmNode<deterministic::Context, Ed25519Preset, Policy, Sequential> {
    let preset = Ed25519Preset::new(ed25519::PrivateKey::from_seed(1));
    let members = Set::try_from(vec![preset.name()]).unwrap();
    EvmNode::builder(
        config,
        preset,
        StaticCommitteePolicy::new(members),
        Sequential,
    )
    .build_components(context, CacheRef::new(NZU16!(4096), NZUsize!(64)))
    .await
    .unwrap()
}

pub(super) type Block = EvmBlock<ed25519::PublicKey, Whole>;

pub(super) async fn build_next(
    context: &deterministic::Context,
    app: &App,
    parent: &Digested<Block>,
    batches: EvmUnmerkleized<deterministic::Context, Sequential>,
) -> Proposed<App, deterministic::Context> {
    build_at_view(
        context,
        app,
        parent,
        batches,
        parent.inner().context.round.view().next(),
    )
    .await
}

pub(super) async fn build_at_view(
    context: &deterministic::Context,
    app: &App,
    parent: &Digested<Block>,
    batches: EvmUnmerkleized<deterministic::Context, Sequential>,
    view: View,
) -> Proposed<App, deterministic::Context> {
    let round = Context {
        round: Round::new(Epoch::zero(), view),
        leader: parent.inner().context.leader.clone(),
        parent: (parent.inner().context.round.view(), parent.digest()),
    };
    Box::pin(app.clone().propose(
        (context.child("build"), round),
        ancestry::from_iter([parent.clone()]),
        batches,
        Input {
            upstream: (),
            provider: (),
        },
    ))
    .await
    .unwrap()
    .unwrap()
}
