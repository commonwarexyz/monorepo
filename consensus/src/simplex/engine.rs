use super::{
    actors::{batcher, resolver, voter},
    config::{Config, SkipPolicy},
    elector::{self, Elector as _},
    types::{Activity, Context},
};
use crate::{
    CertifiableAutomaton, Relay, Reporter,
    simplex::{Lookahead, Plan, scheme::Scheme},
};
use commonware_cryptography::Digest;
use commonware_macros::select;
use commonware_p2p::{Blocker, Receiver, Sender};
use commonware_parallel::Strategy;
use commonware_runtime::{Clock, ContextCell, Handle, Metrics, Spawner, Storage, spawn_cell};
use rand_core::CryptoRng;
use tracing::debug;

/// Instance of `simplex` consensus engine.
///
/// The engine votes, so its scheme must sign. The scheme of one committee does:
///
/// ```
/// # use commonware_consensus::{
/// #     CertifiableAutomaton, Relay, Reporter,
/// #     simplex::{Engine, Plan, elector, scheme::ed25519, types::{Activity, Context}},
/// # };
/// # use commonware_cryptography::{ed25519::PublicKey, sha256::Digest};
/// # use commonware_p2p::Blocker;
/// # use commonware_parallel::Strategy;
/// # use commonware_runtime::{Clock, Metrics, Spawner, Storage};
/// # use rand_core::CryptoRng;
/// type S = ed25519::Scheme<PublicKey>;
///
/// fn engine<E, L, B, A, R, F, T>(_: Engine<E, S, L, B, Digest, A, R, F, T>)
/// where
///     E: Clock + CryptoRng + Spawner + Storage + Metrics,
///     L: elector::Config<S>,
///     B: Blocker<Name = PublicKey>,
///     A: CertifiableAutomaton<Context = Context<Digest, PublicKey>, Digest = Digest>,
///     R: Relay<Digest = Digest, Name = PublicKey, Plan = Plan<PublicKey>>,
///     F: Reporter<Activity = Activity<S, Digest>>,
///     T: Strategy,
/// {
/// }
/// ```
///
/// A scheme that only verifies is refused when the engine is named. The index over several
/// schemes is one:
///
/// ```compile_fail,E0277
/// # use commonware_consensus::{
/// #     CertifiableAutomaton, Relay, Reporter,
/// #     simplex::{Engine, Plan, elector, scheme::ed25519, types::{Activity, Context}},
/// # };
/// # use commonware_cryptography::{ed25519::PublicKey, sha256::Digest};
/// # use commonware_p2p::Blocker;
/// # use commonware_parallel::Strategy;
/// # use commonware_runtime::{Clock, Metrics, Spawner, Storage};
/// # use rand_core::CryptoRng;
/// mod index {
///     use commonware_consensus::{simplex::scheme::ed25519, types::Epoch};
///     use commonware_cryptography::ed25519::PublicKey;
///
///     commonware_cryptography::impl_certificate_indexed!(
///         Epoch;
///         Ed25519 => ed25519::Scheme<PublicKey>,
///     );
/// }
/// type S = index::Verifier;
///
/// fn engine<E, L, B, A, R, F, T>(_: Engine<E, S, L, B, Digest, A, R, F, T>)
/// where
///     E: Clock + CryptoRng + Spawner + Storage + Metrics,
///     L: elector::Config<S>,
///     B: Blocker<Name = PublicKey>,
///     A: CertifiableAutomaton<Context = Context<Digest, PublicKey>, Digest = Digest>,
///     R: Relay<Digest = Digest, Name = PublicKey, Plan = Plan<PublicKey>>,
///     F: Reporter<Activity = Activity<S, Digest>>,
///     T: Strategy,
/// {
/// }
/// ```
pub struct Engine<
    E: Clock + CryptoRng + Spawner + Storage + Metrics,
    S: Scheme<D>,
    L: elector::Config<S>,
    B: Blocker<Name = S::Name>,
    D: Digest,
    A: CertifiableAutomaton<Context = Context<D, S::Name>, Digest = D>,
    R: Relay<Digest = D, Name = S::Name, Plan = Plan<S::Name>>,
    F: Reporter<Activity = Activity<S, D>>,
    T: Strategy,
> {
    context: ContextCell<E>,

    voter: voter::Actor<E, S, L::Elector, B, D, A, R, F>,
    voter_mailbox: voter::Mailbox<S, D>,

    batcher: batcher::Actor<E, S, B, D, F, R, T>,
    batcher_mailbox: batcher::Mailbox<S, D>,

    resolver: resolver::Actor<E, S, B, D, T>,
    resolver_mailbox: resolver::Inbox<E, S, D>,
}

impl<
    E: Clock + CryptoRng + Spawner + Storage + Metrics,
    S: Scheme<D>,
    L: elector::Config<S>,
    B: Blocker<Name = S::Name>,
    D: Digest,
    A: CertifiableAutomaton<Context = Context<D, S::Name>, Digest = D>,
    R: Relay<Digest = D, Name = S::Name, Plan = Plan<S::Name>>,
    F: Reporter<Activity = Activity<S, D>>,
    T: Strategy,
> Engine<E, S, L, B, D, A, R, F, T>
{
    /// Create a new `simplex` consensus engine.
    ///
    /// # Panics
    ///
    /// Panics on invalid configuration or a scheme requiring external evidence.
    /// Construct refreshable WOTS+C engines with `new_with_refresh`.
    pub fn new(context: E, cfg: Config<S, L, B, D, A, R, F, T>) -> Self {
        #[cfg(not(any(
            commonware_stability_BETA,
            commonware_stability_GAMMA,
            commonware_stability_DELTA,
            commonware_stability_EPSILON,
            commonware_stability_RESERVED
        )))]
        assert!(
            !S::requires_external_evidence(),
            "refreshable schemes require Engine::new_with_refresh"
        );
        Self::build(context, cfg)
    }

    fn build(mut context: E, mut cfg: Config<S, L, B, D, A, R, F, T>) -> Self {
        // Schemes differ in cost, so learn apart from the other users of this strategy. What the
        // fork learns is freed with the engine.
        cfg.strategy = cfg.strategy.fork();
        // Ensure configuration is valid
        cfg.assert(&mut context);
        let skip_budget = match cfg.skip {
            SkipPolicy::Disabled => 0,
            SkipPolicy::Enabled { budget, .. } => budget.resolve(cfg.scheme.participants().len()),
        };
        let elector = cfg.elector.build(cfg.scheme.participants());
        let terms = elector.terms();
        let term_length = terms.length();
        if let Some(stall_timeout) = terms.stall_timeout() {
            assert!(
                stall_timeout > cfg.certification_timeout,
                "stall timeout must be greater than certification timeout"
            );
        }

        // Create batcher
        let (batcher, batcher_mailbox) = batcher::Actor::new(
            context.child("batcher"),
            batcher::Config {
                scheme: cfg.scheme.clone(),
                blocker: cfg.blocker.clone(),
                reporter: cfg.reporter.clone(),
                track_historical_votes: cfg.track_historical_votes,
                relay: cfg.relay.clone(),
                strategy: cfg.strategy.clone(),
                epoch: cfg.epoch,
                mailbox_size: cfg.mailbox_size,
                view_retention: cfg.view_retention,
                skip: cfg.skip,
                lookahead: Lookahead::new(&terms),
                forward: cfg.forward,
                floor: cfg.floor.view(),
            },
        );

        // Create voter
        let (voter, voter_mailbox) = voter::Actor::new(
            context.child("voter"),
            voter::Config {
                scheme: cfg.scheme.clone(),
                elector,
                blocker: cfg.blocker.clone(),
                automaton: cfg.automaton,
                relay: cfg.relay,
                reporter: cfg.reporter,
                partition: cfg.partition,
                mailbox_size: cfg.mailbox_size,
                epoch: cfg.epoch,
                floor: cfg.floor,
                leader_timeout: cfg.leader_timeout.get(),
                certification_timeout: cfg.certification_timeout,
                timeout_retry: cfg.timeout_retry.get(),
                skip_budget,
                view_retention: cfg.view_retention,
                views_per_section: cfg.views_per_section,
                replay_buffer: cfg.replay_buffer,
                write_buffer: cfg.write_buffer,
                page_cache: cfg.page_cache,
            },
        );

        // Create resolver
        let (resolver, resolver_mailbox) = resolver::Actor::new(
            context.child("resolver"),
            resolver::Config {
                blocker: cfg.blocker,
                scheme: cfg.scheme,
                strategy: cfg.strategy,
                mailbox_size: cfg.mailbox_size,
                epoch: cfg.epoch,
                fetch_timeout: cfg.fetch_timeout,
                fetch_retry_delay: cfg.fetch_retry_delay,
                term_length,
            },
        );

        // Return the engine
        Self {
            context: ContextCell::new(context),

            voter,
            voter_mailbox,

            batcher,
            batcher_mailbox,

            resolver,
            resolver_mailbox,
        }
    }

    /// Start the `simplex` consensus engine.
    ///
    /// This will also rebuild the state of the engine from provided `Journal`.
    ///
    /// # Network Channels
    ///
    /// The engine requires three separate network channels, each carrying votes or
    /// certificates to help drive the consensus engine.
    ///
    /// ## `vote_network`
    ///
    /// Carries **individual votes**:
    /// - [`Notarize`](super::types::Notarize): Vote to notarize a proposal
    /// - [`Nullify`](super::types::Nullify): Vote to skip a view
    /// - [`Finalize`](super::types::Finalize): Vote to finalize a notarized proposal
    ///
    /// These messages are sent to the batcher, which performs batch signature
    /// verification, assembles certificates from valid votes, and forwards
    /// proposals, certificates, and timeout hints to the voter.
    ///
    /// ## `certificate_network`
    ///
    /// Carries **certificates**:
    /// - [`Notarization`](super::types::Notarization): Proof that a proposal was notarized
    /// - [`Nullification`](super::types::Nullification): Proof that a view was skipped
    /// - [`Finalization`](super::types::Finalization): Proof that a proposal was finalized
    ///
    /// Certificates are broadcast on this channel as soon as they are constructed
    /// from collected votes. We separate this from the `vote_network` to optimistically
    /// allow for certificate processing to short-circuit vote processing (if we receive
    /// a certificate before processing pending votes, we can skip them).
    ///
    /// ## `resolver_network`
    ///
    /// Used for request-response certificate fetching. When a node needs to
    /// catch up on a view it missed (e.g., to verify a proposal's parent), it
    /// uses this channel to request certificates from peers. The resolver handles
    /// retries and peer selection for these requests.
    ///
    /// All three channels must be scoped to this engine's epoch. A message from another
    /// epoch blocks the sender on the vote and certificate channels, and the resolver
    /// rejects it as invalid, which also blocks the peer.
    pub fn start(
        mut self,
        vote_network: (impl Sender<Name = S::Name>, impl Receiver<Name = S::Name>),
        certificate_network: (impl Sender<Name = S::Name>, impl Receiver<Name = S::Name>),
        resolver_network: (impl Sender<Name = S::Name>, impl Receiver<Name = S::Name>),
    ) -> Handle<()> {
        spawn_cell!(
            self.context,
            self.run(vote_network, certificate_network, resolver_network)
        )
    }

    async fn run(
        self,
        vote_network: (impl Sender<Name = S::Name>, impl Receiver<Name = S::Name>),
        certificate_network: (impl Sender<Name = S::Name>, impl Receiver<Name = S::Name>),
        resolver_network: (impl Sender<Name = S::Name>, impl Receiver<Name = S::Name>),
    ) {
        // Start the batcher (receives votes via vote_network, certificates via certificate_network)
        // Batcher sends proposals/certificates to voter via voter_mailbox
        let (vote_sender, vote_receiver) = vote_network;
        let (certificate_sender, certificate_receiver) = certificate_network;
        let mut batcher_task = self.batcher.start(
            self.voter_mailbox.clone(),
            vote_receiver,
            certificate_receiver,
        );

        // Start the resolver (sends certificates to voter via voter_mailbox)
        let (resolver_sender, resolver_receiver) = resolver_network;
        let mut resolver_task =
            self.resolver
                .start(self.voter_mailbox, resolver_sender, resolver_receiver);

        // Start the voter
        let mut voter_task = self.voter.start(
            self.batcher_mailbox,
            self.resolver_mailbox,
            vote_sender,
            certificate_sender,
        );

        // If any task completes, the engine should stop
        let mut shutdown = self.context.stopped();
        select! {
            _ = &mut shutdown => {
                debug!("context shutdown, stopping engine");
            },
            voter = &mut voter_task => {
                debug!(?voter, "voter stopped, shutting down engine");
            },
            batcher = &mut batcher_task => {
                debug!(?batcher, "batcher stopped, shutting down engine");
            },
            resolver = &mut resolver_task => {
                debug!(?resolver, "resolver stopped, shutting down engine");
            },
        }
    }
}

commonware_macros::stability_scope!(ALPHA {
    use crate::{simplex::scheme::wots_c::refresh, wots_c};
    use commonware_cryptography::PublicKey;
    use commonware_cryptography_wots_c::{Variant, consensus::EpochConfig};
    use futures::FutureExt as _;
    use std::sync::Arc;

    type RefreshConfig<P, G, V, L, B, D, A, R, F, T> =
        Config<refresh::Scheme<P, G, V>, L, B, D, A, R, F, T>;

    impl<E, P, G, V, L, B, D, A, R, F, T>
        Engine<E, refresh::Scheme<P, G, V>, L, B, D, A, R, F, T>
    where
        E: Clock + CryptoRng + Spawner + Storage + Metrics,
        P: PublicKey,
        G: EpochConfig,
        V: Variant,
        L: elector::Config<refresh::Scheme<P, G, V>>,
        B: Blocker<Name = P>,
        D: Digest,
        A: CertifiableAutomaton<Context = Context<D, P>, Digest = D>,
        R: Relay<Digest = D, Name = P, Plan = Plan<P>>,
        F: Reporter<Activity = Activity<refresh::Scheme<P, G, V>, D>>,
        T: Strategy,
    {
        /// Bind this engine to the refresh actor for its epoch before starting it.
        /// Returns [wots_c::Error::Config] for a different epoch or catalog.
        /// Start the actor first and supervise it alongside the engine.
        pub fn new_with_refresh(
            context: E,
            cfg: RefreshConfig<P, G, V, L, B, D, A, R, F, T>,
            mailbox: wots_c::Mailbox<P, G, V>,
        ) -> Result<wots_c::WithRefresh<Self, wots_c::Mailbox<P, G, V>>, wots_c::Error> {
            if cfg.epoch != mailbox.catalog().epoch
                || !Arc::ptr_eq(cfg.scheme.catalog(), mailbox.catalog())
            {
                return Err(wots_c::Error::Config);
            }
            let scheme = cfg.scheme.clone();
            let mut engine = Self::build(context, cfg);
            engine.voter.refill = Some(Box::new(move || scheme.signing_ready().boxed()));
            let resolver = &mut engine.resolver;
            resolver.preflight = Some(refresh::Scheme::resolver::<D>(
                &mailbox,
                resolver.term_length(),
            ));
            Ok(wots_c::WithRefresh { engine, mailbox })
        }
    }

    impl<E, P, G, V, L, B, D, A, R, F, T>
        wots_c::WithRefresh<
            Engine<E, refresh::Scheme<P, G, V>, L, B, D, A, R, F, T>,
            wots_c::Mailbox<P, G, V>,
        >
    where
        E: Clock + CryptoRng + Spawner + Storage + Metrics,
        P: PublicKey,
        G: EpochConfig,
        V: Variant,
        L: elector::Config<refresh::Scheme<P, G, V>>,
        B: Blocker<Name = P>,
        D: Digest,
        A: CertifiableAutomaton<Context = Context<D, P>, Digest = D>,
        R: Relay<Digest = D, Name = P, Plan = Plan<P>>,
        F: Reporter<Activity = Activity<refresh::Scheme<P, G, V>, D>>,
        T: Strategy,
    {
        /// Start Simplex with manifest repair on both broadcasts and matched replies.
        pub fn start(
            self,
            votes: (impl Sender<Name = P>, impl Receiver<Name = P>),
            certificates: (impl Sender<Name = P>, impl Receiver<Name = P>),
            resolver: (impl Sender<Name = P>, impl Receiver<Name = P>),
        ) -> Handle<()> {
            self.engine.start(
                (votes.0, refresh::Scheme::votes::<D, _>(&self.mailbox, votes.1)),
                (
                    certificates.0,
                    refresh::Scheme::certificates::<D, _>(&self.mailbox, certificates.1),
                ),
                resolver,
            )
        }
    }
});
