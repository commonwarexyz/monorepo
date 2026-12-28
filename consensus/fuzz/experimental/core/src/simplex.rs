use crate::{BYZANTINE_IDX, Configuration};
#[cfg(any(feature = "mocks", test))]
use crate::{N4F1C3, N5F1C4, N6F1C5, N7F1C6, N7F2C5};
#[cfg(any(feature = "mocks", test))]
use crate::{attributable_mock, simplex_certificate_mock as cert_mock};
use commonware_codec::Read;
#[cfg(any(feature = "mocks", test))]
use commonware_consensus::simplex::{
    elector::{Random, RandomVersion},
    scheme::{bls12381_threshold::vrf as bls12381_threshold_vrf, ed25519, secp256r1},
};
use commonware_consensus::{
    simplex::{
        elector::{Config as ElectorConfig, Elector, Input, RoundRobin, Terms},
        scheme::{Scheme, wots_c},
    },
    types::{Participant, Round, TermLength, View, ViewDelta},
};
#[cfg(any(feature = "mocks", test))]
use commonware_cryptography::bls12381::primitives::variant::MinSig;
use commonware_cryptography::{
    Sha256, Signer as _,
    certificate::{self, Roster as _},
    ed25519::{PrivateKey as Ed25519PrivateKey, PublicKey as Ed25519PublicKey},
    sha256::Digest as Sha256Digest,
};
use commonware_cryptography_wots_c::{
    LABEL_LEN, SEED_LEN, TreeLayout, Variant, WotsCBlake3W16,
    consensus::{
        Certificate as WotsCCertificate, EpochConfig, EpochRoots, EpochTree, VoteSignature,
    },
};
use commonware_math::algebra::Random as _;
use commonware_runtime::deterministic;
use commonware_utils::{FuzzRng, NonZeroDuration, TestRng, ordered::BiMap, sync::Mutex};
use rand::RngExt as _;
use rand_core::Rng as _;
use std::{collections::BTreeMap, time::Duration};

/// The stall timeout of the round-robin electors' stable terms in a run that
/// arms none ([`arm_stall_timeout`]).
pub const DEFAULT_STALL_TIMEOUT: Duration = Duration::from_secs(12);

/// The milliseconds a drawn stall timeout takes, uniformly: above the 2 s
/// certification timeout of the Standard runner's default engines (an engine
/// refuses a stall timeout at or below its certification timeout) and up to
/// [`DEFAULT_STALL_TIMEOUT`]. Engines with a longer certification timeout draw
/// from above it ([`arm_stall_timeout`]).
pub const STALL_TIMEOUT_MS: std::ops::RangeInclusive<u64> = 2_001..=12_000;

/// Mixed into every byte of a run's tape for its stall timeout draw
/// ([`arm_stall_timeout`]).
pub const STALL_TAG: u8 = 0x8c;

thread_local! {
    // Thread-local as the other run-scoped plans: the deterministic runtime
    // runs every task of a run, and so builds every elector, on the thread
    // that started it.
    static STALL_TIMEOUT: std::cell::Cell<Option<Duration>> = const { std::cell::Cell::new(None) };
}

/// Restores the default stall timeout when dropped.
pub struct StallGuard(());

impl Drop for StallGuard {
    fn drop(&mut self) {
        STALL_TIMEOUT.set(None);
    }
}

/// Arms the stall timeout of one run over the runtime tape `tape`: while the
/// returned guard lives, every round-robin elector built on this thread gives
/// its stable terms a stall timeout drawn from [`STALL_TIMEOUT_MS`], above the
/// run's `certification_timeout`, through a stream of the tape (each byte XOR
/// [`STALL_TAG`]). An empty tape keeps [`DEFAULT_STALL_TIMEOUT`].
///
/// # Panics
///
/// Panics if `certification_timeout` is not below [`DEFAULT_STALL_TIMEOUT`].
pub fn arm_stall_timeout(tape: &[u8], certification_timeout: Duration) -> StallGuard {
    assert!(certification_timeout < DEFAULT_STALL_TIMEOUT);
    if !tape.is_empty() {
        let mut stream = FuzzRng::new(tape.iter().map(|byte| byte ^ STALL_TAG).collect());
        let above = u64::try_from(certification_timeout.as_millis()).expect("below 12 s") + 1;
        let millis =
            stream.random_range(above.max(*STALL_TIMEOUT_MS.start())..=*STALL_TIMEOUT_MS.end());
        STALL_TIMEOUT.set(Some(Duration::from_millis(millis)));
        if std::env::var_os(crate::FUZZ_LOG_ENV).is_some() {
            eprintln!("stall timeout: {millis} ms");
        }
    }
    StallGuard(())
}

/// Gives the round-robin electors built on this thread, until the returned guard
/// drops, the stall timeout `stall` for their stable terms, in place of a draw
/// ([`arm_stall_timeout`]): for a directed run that needs one value.
///
/// # Panics
///
/// Panics unless `stall` is in [`STALL_TIMEOUT_MS`] and above
/// `certification_timeout`.
pub fn force_stall_timeout(stall: Duration, certification_timeout: Duration) -> StallGuard {
    assert!(STALL_TIMEOUT_MS.contains(&u64::try_from(stall.as_millis()).expect("below 12 s")));
    assert!(stall > certification_timeout);
    STALL_TIMEOUT.set(Some(stall));
    StallGuard(())
}

/// The stall timeout the round-robin electors built on this thread give their
/// stable terms: the armed one ([`arm_stall_timeout`]), else
/// [`DEFAULT_STALL_TIMEOUT`].
pub fn stall_timeout() -> Duration {
    STALL_TIMEOUT.get().unwrap_or(DEFAULT_STALL_TIMEOUT)
}

/// Returns a round-robin elector config for the fuzzed term length and
/// optimistic lookahead (ignored for single-view terms, where it is a no-op),
/// with the stall timeout of [`stall_timeout`].
pub(crate) fn round_robin(term_length: TermLength, optimistic_views: ViewDelta) -> RoundRobin {
    if term_length.get() == 1 {
        RoundRobin::default()
    } else {
        RoundRobin::default().with_term(
            term_length,
            NonZeroDuration::new_panic(stall_timeout()),
            optimistic_views,
        )
    }
}

/// A view of the term with 1-based index `term` at `term_length`: the term's
/// only view for single-view terms, its second view otherwise, so a stable
/// leader's term is already under way there.
#[cfg(any(feature = "mocks", test))]
pub(crate) fn view_in_term(term: u64, term_length: TermLength) -> View {
    let length = term_length.get();
    View::new(if length == 1 {
        term
    } else {
        (term - 1) * length + 2
    })
}

/// The rejection view of the round-robin instantiations, for the
/// configurations with a Byzantine participant 0 ([`BYZANTINE_IDX`]) and an
/// honest quorum: a view of the first 1-based term that [`RoundRobin`] without
/// a shuffle seed gives participant 0 under [`crate::EPOCH`]. Term `t` elects
/// participant `(EPOCH + t) % n`, so that term is `n - EPOCH % n`: 3 for four,
/// six and seven participants, 2 for five.
#[cfg(any(feature = "mocks", test))]
fn round_robin_rejection_view(
    configuration: Configuration,
    term_length: TermLength,
) -> Option<View> {
    let n = u64::from(configuration.n);
    [N4F1C3, N5F1C4, N6F1C5, N7F2C5, N7F1C6]
        .contains(&configuration)
        .then(|| view_in_term(n - crate::EPOCH % n, term_length))
}

#[derive(Clone)]
pub struct ByzantineFirstLeaderRoundRobin {
    term_length: TermLength,
    optimistic_views: ViewDelta,
}

impl Default for ByzantineFirstLeaderRoundRobin {
    fn default() -> Self {
        Self {
            term_length: TermLength::ONE,
            optimistic_views: ViewDelta::zero(),
        }
    }
}

#[derive(Clone)]
pub struct ByzantineFirstLeaderElector<S: Scheme<Sha256Digest>> {
    fallback: <RoundRobin<Sha256> as ElectorConfig<S>>::Elector,
}

impl<S: Scheme<Sha256Digest>> ElectorConfig<S> for ByzantineFirstLeaderRoundRobin {
    type Elector = ByzantineFirstLeaderElector<S>;

    fn build(self, participants: &commonware_utils::ordered::Set<S::Name>) -> Self::Elector {
        Self::Elector {
            fallback: round_robin(self.term_length, self.optimistic_views).build(participants),
        }
    }
}

impl<S: Scheme<Sha256Digest>> Elector<S> for ByzantineFirstLeaderElector<S> {
    type Mode = <<RoundRobin<Sha256> as ElectorConfig<S>>::Elector as Elector<S>>::Mode;

    fn terms(&self) -> Terms {
        self.fallback.terms()
    }

    fn elect(&self, round: Round, input: Input<'_, S, Self>) -> Participant {
        if round.view().term_index(self.terms().length()) == 1 {
            return Participant::from_usize(BYZANTINE_IDX);
        }
        self.fallback.elect(round, input)
    }
}

#[derive(Clone)]
pub struct CustomRoundRobinShuffled {
    term_length: TermLength,
    optimistic_views: ViewDelta,
}

impl Default for CustomRoundRobinShuffled {
    fn default() -> Self {
        Self {
            term_length: TermLength::ONE,
            optimistic_views: ViewDelta::zero(),
        }
    }
}

impl<S: Scheme<Sha256Digest>> ElectorConfig<S> for CustomRoundRobinShuffled {
    type Elector = <RoundRobin<Sha256> as ElectorConfig<S>>::Elector;

    fn build(self, participants: &commonware_utils::ordered::Set<S::Name>) -> Self::Elector {
        let config = RoundRobin::<Sha256>::shuffled(b"fuzz_shuffled_seed_round_robin");
        let config = if self.term_length.get() == 1 {
            config
        } else {
            config.with_term(
                self.term_length,
                NonZeroDuration::new_panic(stall_timeout()),
                self.optimistic_views,
            )
        };
        config.build(participants)
    }
}

pub trait Simplex: 'static
where
    <<Self::Scheme as certificate::Verifier>::Certificate as Read>::Cfg: Default,
{
    type Scheme: Scheme<Sha256Digest> + certificate::UnboundedCodec;
    type Elector: ElectorConfig<Self::Scheme>;
    fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector;

    /// Term length actually enforced by [`Self::elector`].
    ///
    /// Implementations that cannot enforce the requested term length can
    /// override this value for term-window invariants.
    fn effective_term_length(term_length: TermLength) -> TermLength {
        term_length
    }

    /// Whether [`Self::elector`] leads its terms on one fixed cycle through
    /// every participant, so each participant leads exactly one term in every
    /// run of as many consecutive terms as there are participants. Checks that
    /// count the terms a Byzantine participant can lead in a row assume it.
    const CYCLIC_LEADERS: bool = false;

    fn setup(
        context: &mut deterministic::Context,
        namespace: &[u8],
        n: u32,
    ) -> (
        Vec<<Self::Scheme as certificate::Roster>::Name>,
        Vec<Self::Scheme>,
    );

    /// A view whose leader is the configured Byzantine participant in the
    /// dedicated audit harness at `term_length` (the length the engines run),
    /// if this instantiation has a statically known leader schedule. With terms
    /// longer than one view it is the second view of its term, so the
    /// rejection lands inside a stable term. Returning
    /// `None` disables rejected-certification sampling for that instantiation.
    fn audit_rejection_view(
        _configuration: Configuration,
        _term_length: TermLength,
    ) -> Option<View> {
        None
    }

    /// The scheme a validator signs with after a restart: by default the one it signed with
    /// before. A scheme with one-time slots returns a signer rebuilt from durable key
    /// material, which knows the slots it spent only from what the restarted engine replays.
    fn restart_scheme(scheme: &Self::Scheme, _namespace: &[u8]) -> Self::Scheme {
        scheme.clone()
    }

    /// The one-time slots `scheme` has left to sign with, for a scheme with one-time slots.
    fn slots_left(_scheme: &Self::Scheme) -> Option<u64> {
        None
    }

    /// The one-time slot a signature spent, for a scheme with one-time slots.
    fn signature_slot(
        _signature: &<Self::Scheme as certificate::Attester>::Signature,
    ) -> Option<u64> {
        None
    }

    /// Each signer of a certificate with the one-time slot its signature spent, for a scheme
    /// with one-time slots.
    fn certificate_slots(
        _certificate: &<Self::Scheme as certificate::Verifier>::Certificate,
    ) -> Vec<(Participant, u64)> {
        Vec::new()
    }
}

#[cfg(any(feature = "mocks", test))]
pub struct SimplexCertificateMock;

#[cfg(any(feature = "mocks", test))]
impl Simplex for SimplexCertificateMock {
    type Scheme = cert_mock::Scheme<Ed25519PublicKey, false>;

    type Elector = RoundRobin;
    const CYCLIC_LEADERS: bool = true;

    fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector {
        round_robin(term_length, optimistic_views)
    }

    fn setup(
        context: &mut deterministic::Context,
        namespace: &[u8],
        n: u32,
    ) -> (
        Vec<<Self::Scheme as certificate::Roster>::Name>,
        Vec<Self::Scheme>,
    ) {
        let fixture = cert_mock::fixture_with::<false, true, true, _>(context, namespace, n);
        (fixture.participants, fixture.schemes)
    }

    fn audit_rejection_view(configuration: Configuration, term_length: TermLength) -> Option<View> {
        round_robin_rejection_view(configuration, term_length)
    }
}

#[cfg(any(feature = "mocks", test))]
thread_local! {
    static RESTART_SCHEMES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// [`SimplexCertificateMock`] that counts, on this thread, the calls to its
/// [`Simplex::restart_scheme`] ([`restart_schemes`]), so a test can check that a
/// restart path rebuilds its validator's scheme through the hook.
#[cfg(any(feature = "mocks", test))]
pub struct SimplexCertificateMockCountingRestarts;

/// The calls to [`SimplexCertificateMockCountingRestarts::restart_scheme`] on
/// this thread so far.
#[cfg(any(feature = "mocks", test))]
pub fn restart_schemes() -> usize {
    RESTART_SCHEMES.get()
}

#[cfg(any(feature = "mocks", test))]
impl Simplex for SimplexCertificateMockCountingRestarts {
    type Scheme = <SimplexCertificateMock as Simplex>::Scheme;

    type Elector = <SimplexCertificateMock as Simplex>::Elector;
    const CYCLIC_LEADERS: bool = SimplexCertificateMock::CYCLIC_LEADERS;

    fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector {
        SimplexCertificateMock::elector(term_length, optimistic_views)
    }

    fn setup(
        context: &mut deterministic::Context,
        namespace: &[u8],
        n: u32,
    ) -> (
        Vec<<Self::Scheme as certificate::Roster>::Name>,
        Vec<Self::Scheme>,
    ) {
        SimplexCertificateMock::setup(context, namespace, n)
    }

    fn audit_rejection_view(configuration: Configuration, term_length: TermLength) -> Option<View> {
        SimplexCertificateMock::audit_rejection_view(configuration, term_length)
    }

    fn restart_scheme(scheme: &Self::Scheme, namespace: &[u8]) -> Self::Scheme {
        RESTART_SCHEMES.set(RESTART_SCHEMES.get() + 1);
        SimplexCertificateMock::restart_scheme(scheme, namespace)
    }
}

#[cfg(any(feature = "mocks", test))]
pub struct SimplexCertificateMockAttributable;

#[cfg(any(feature = "mocks", test))]
impl Simplex for SimplexCertificateMockAttributable {
    type Scheme = attributable_mock::Scheme;
    type Elector = RoundRobin;
    const CYCLIC_LEADERS: bool = true;

    fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector {
        round_robin(term_length, optimistic_views)
    }

    fn setup(
        context: &mut deterministic::Context,
        namespace: &[u8],
        n: u32,
    ) -> (
        Vec<<Self::Scheme as certificate::Roster>::Name>,
        Vec<Self::Scheme>,
    ) {
        attributable_mock::fixture(context, namespace, n)
    }

    fn audit_rejection_view(configuration: Configuration, term_length: TermLength) -> Option<View> {
        round_robin_rejection_view(configuration, term_length)
    }
}

/// The production ed25519 scheme: attributable, with real signatures.
#[cfg(any(feature = "mocks", test))]
pub struct SimplexEd25519;

#[cfg(any(feature = "mocks", test))]
impl Simplex for SimplexEd25519 {
    type Scheme = ed25519::Scheme<Ed25519PublicKey>;
    type Elector = RoundRobin;
    const CYCLIC_LEADERS: bool = true;

    fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector {
        round_robin(term_length, optimistic_views)
    }

    fn setup(
        context: &mut deterministic::Context,
        namespace: &[u8],
        n: u32,
    ) -> (
        Vec<<Self::Scheme as certificate::Roster>::Name>,
        Vec<Self::Scheme>,
    ) {
        let fixture = ed25519::fixture(context, namespace, n);
        (fixture.participants, fixture.schemes)
    }
}

/// The production secp256r1 scheme: attributable, with real signatures, and not
/// batchable, so the batcher verifies every vote as it arrives.
#[cfg(any(feature = "mocks", test))]
pub struct SimplexSecp256r1;

#[cfg(any(feature = "mocks", test))]
impl Simplex for SimplexSecp256r1 {
    type Scheme = secp256r1::Scheme<Ed25519PublicKey>;
    type Elector = RoundRobin;
    const CYCLIC_LEADERS: bool = true;

    fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector {
        round_robin(term_length, optimistic_views)
    }

    fn setup(
        context: &mut deterministic::Context,
        namespace: &[u8],
        n: u32,
    ) -> (
        Vec<<Self::Scheme as certificate::Roster>::Name>,
        Vec<Self::Scheme>,
    ) {
        let fixture = secp256r1::fixture(context, namespace, n);
        (fixture.participants, fixture.schemes)
    }
}

/// The production BLS12-381 threshold VRF scheme (`MinSig`) with [`Random`] leader election:
/// the leader of each view after the first comes from the seed of the certificate that
/// unlocks it. Not attributable, batchable.
///
/// [`Random`] always rotates the leader every view with no optimistic lookahead, whatever term
/// length the input draws, so [`Simplex::effective_term_length`] is one view. View 1 falls back
/// to round robin, which under the fuzzed epoch and validator count does not elect the
/// configured Byzantine participant, and no later view has a leader known before the run, so
/// [`Simplex::audit_rejection_view`] keeps its `None`.
#[cfg(any(feature = "mocks", test))]
pub struct SimplexBls12381ThresholdVrf;

#[cfg(any(feature = "mocks", test))]
impl Simplex for SimplexBls12381ThresholdVrf {
    type Scheme = bls12381_threshold_vrf::Scheme<Ed25519PublicKey, MinSig>;
    type Elector = Random<Sha256>;

    fn elector(_term_length: TermLength, _optimistic_views: ViewDelta) -> Self::Elector {
        Random::new(RandomVersion::V1)
    }

    fn effective_term_length(_term_length: TermLength) -> TermLength {
        TermLength::ONE
    }

    /// The dealing comes from a seed fixed by the validator count, not from the input, and is
    /// made once per process, namespace and validator count, so a replay of one input in a
    /// fresh process runs with the same shares.
    fn setup(
        _context: &mut deterministic::Context,
        namespace: &[u8],
        n: u32,
    ) -> (
        Vec<<Self::Scheme as certificate::Roster>::Name>,
        Vec<Self::Scheme>,
    ) {
        type Fixtures = BTreeMap<
            (Vec<u8>, u32),
            (
                Vec<Ed25519PublicKey>,
                Vec<<SimplexBls12381ThresholdVrf as Simplex>::Scheme>,
            ),
        >;
        static FIXTURES: Mutex<Fixtures> = Mutex::new(BTreeMap::new());
        FIXTURES
            .lock()
            .entry((namespace.to_vec(), n))
            .or_insert_with(|| {
                let fixture = bls12381_threshold_vrf::fixture::<MinSig, _>(
                    &mut TestRng::new(u64::from(n)),
                    namespace,
                    n,
                );
                (fixture.participants, fixture.schemes)
            })
            .clone()
    }
}

#[cfg(any(feature = "mocks", test))]
pub struct SimplexCertificateMockCustomRoundRobin;

#[cfg(any(feature = "mocks", test))]
impl Simplex for SimplexCertificateMockCustomRoundRobin {
    type Scheme = cert_mock::Scheme<Ed25519PublicKey, false>;
    type Elector = CustomRoundRobinShuffled;
    const CYCLIC_LEADERS: bool = true;

    fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector {
        CustomRoundRobinShuffled {
            term_length,
            optimistic_views,
        }
    }

    fn setup(
        context: &mut deterministic::Context,
        namespace: &[u8],
        n: u32,
    ) -> (
        Vec<<Self::Scheme as certificate::Roster>::Name>,
        Vec<Self::Scheme>,
    ) {
        let fixture = cert_mock::fixture_with::<false, true, true, _>(context, namespace, n);
        (fixture.participants, fixture.schemes)
    }
}

#[cfg(any(feature = "mocks", test))]
pub struct SimplexCertificateMockByzantineFirstLeader;

#[cfg(any(feature = "mocks", test))]
impl Simplex for SimplexCertificateMockByzantineFirstLeader {
    type Scheme = cert_mock::Scheme<Ed25519PublicKey, false>;

    type Elector = ByzantineFirstLeaderRoundRobin;

    fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector {
        ByzantineFirstLeaderRoundRobin {
            term_length,
            optimistic_views,
        }
    }

    fn setup(
        context: &mut deterministic::Context,
        namespace: &[u8],
        n: u32,
    ) -> (
        Vec<<Self::Scheme as certificate::Roster>::Name>,
        Vec<Self::Scheme>,
    ) {
        let fixture = cert_mock::fixture_with::<false, true, true, _>(context, namespace, n);
        (fixture.participants, fixture.schemes)
    }

    fn audit_rejection_view(configuration: Configuration, term_length: TermLength) -> Option<View> {
        // The first term is the Byzantine participant's.
        [N4F1C3, N5F1C4, N6F1C5]
            .contains(&configuration)
            .then(|| view_in_term(1, term_length))
    }
}

/// The WOTS+C epoch tree of [`SimplexWotsC`].
pub type WotsCEpoch = TreeLayout<4, 8>;

/// What a WOTS+C committee keeps across runs, in participant order: tree seeds and registered
/// roots. It holds no signer, so no slot is spent across runs.
#[derive(Clone)]
pub struct WotsCKeys<E: EpochConfig> {
    seeds: Vec<[u8; SEED_LEN]>,
    registrations: BiMap<Ed25519PublicKey, EpochRoots<WotsCBlake3W16, E>>,
}

impl<E: EpochConfig> WotsCKeys<E> {
    /// Builds every validator's whole epoch tree, from a seed fixed by the validator count.
    pub fn generate(n: u32) -> Self {
        let mut rng = TestRng::new(u64::from(n));
        let mut keys: Vec<_> = (0..n)
            .map(|_| {
                let identity = Ed25519PrivateKey::random(&mut rng).public_key();
                let mut seed = [0u8; SEED_LEN];
                let mut label = [0u8; LABEL_LEN];
                rng.fill_bytes(&mut seed);
                rng.fill_bytes(&mut label);
                let roots = EpochTree::<WotsCBlake3W16, E>::build(seed, label).roots();
                (identity, seed, roots)
            })
            .collect();
        keys.sort_by_key(|(identity, _, _)| identity.clone());
        Self {
            seeds: keys.iter().map(|(_, seed, _)| *seed).collect(),
            registrations: BiMap::try_from(
                keys.into_iter()
                    .map(|(identity, _, roots)| (identity, roots))
                    .collect::<Vec<_>>(),
            )
            .expect("identity keys and epoch roots must be distinct"),
        }
    }

    /// The registered identities, in participant order.
    pub fn participants(&self) -> Vec<Ed25519PublicKey> {
        self.registrations.keys().iter().cloned().collect()
    }

    /// A signer for `index` with every slot unspent.
    pub fn signer(
        &self,
        namespace: &[u8],
        index: usize,
    ) -> wots_c::Scheme<Ed25519PublicKey, WotsCBlake3W16, E> {
        let roots = self
            .registrations
            .value(index)
            .expect("participant index in range")
            .clone();
        let tree = EpochTree::from_roots(self.seeds[index], roots).expect("roots match their seed");
        wots_c::Scheme::signer(namespace, self.registrations.clone(), tree)
            .expect("tree roots must match participant")
    }

    /// Every participant's signer with every slot unspent, in participant order.
    pub fn signers(
        &self,
        namespace: &[u8],
    ) -> Vec<wots_c::Scheme<Ed25519PublicKey, WotsCBlake3W16, E>> {
        (0..self.seeds.len())
            .map(|index| self.signer(namespace, index))
            .collect()
    }

    /// The signer of `scheme`'s participant, rebuilt with every slot unspent.
    pub fn restart(
        &self,
        scheme: &wots_c::Scheme<Ed25519PublicKey, WotsCBlake3W16, E>,
        namespace: &[u8],
    ) -> wots_c::Scheme<Ed25519PublicKey, WotsCBlake3W16, E> {
        let index = usize::from(scheme.me().expect("a restarted validator signs").index());
        self.signer(namespace, index)
    }
}

/// [`SimplexWotsC`]'s keys, made once per process and validator count: the whole epoch trees
/// take longer to build than a short run.
fn wots_c_keys(n: u32) -> WotsCKeys<WotsCEpoch> {
    static KEYS: Mutex<BTreeMap<u32, WotsCKeys<WotsCEpoch>>> = Mutex::new(BTreeMap::new());
    KEYS.lock()
        .entry(n)
        .or_insert_with(|| WotsCKeys::generate(n))
        .clone()
}

/// WOTS+C with BLAKE3 and `W16` on an epoch tree of 1,024 one-time slots per validator.
///
/// [`Simplex::restart_scheme`] rebuilds a restarted validator's signer from its seed with every
/// slot unspent, so the slots it may not reuse are only those its engine replays.
pub struct SimplexWotsC;

impl Simplex for SimplexWotsC {
    type Scheme = wots_c::Scheme<Ed25519PublicKey, WotsCBlake3W16, WotsCEpoch>;
    type Elector = RoundRobin;
    const CYCLIC_LEADERS: bool = true;

    fn elector(term_length: TermLength, optimistic_views: ViewDelta) -> Self::Elector {
        round_robin(term_length, optimistic_views)
    }

    fn setup(
        _context: &mut deterministic::Context,
        namespace: &[u8],
        n: u32,
    ) -> (
        Vec<<Self::Scheme as certificate::Roster>::Name>,
        Vec<Self::Scheme>,
    ) {
        let keys = wots_c_keys(n);
        (keys.participants(), keys.signers(namespace))
    }

    fn restart_scheme(scheme: &Self::Scheme, namespace: &[u8]) -> Self::Scheme {
        let n = u32::try_from(scheme.participants().len()).expect("participants fit in u32");
        wots_c_keys(n).restart(scheme, namespace)
    }

    fn slots_left(scheme: &Self::Scheme) -> Option<u64> {
        wots_c_slots_left(scheme)
    }

    fn signature_slot(signature: &VoteSignature<WotsCBlake3W16, WotsCEpoch>) -> Option<u64> {
        Some(wots_c_signature_slot(signature))
    }

    fn certificate_slots(
        certificate: &WotsCCertificate<WotsCBlake3W16, WotsCEpoch>,
    ) -> Vec<(Participant, u64)> {
        wots_c_certificate_slots(certificate)
    }
}

/// The one-time slots a WOTS+C signer has left, or `None` for a verifier.
pub fn wots_c_slots_left<V: Variant, E: EpochConfig>(
    scheme: &wots_c::Scheme<Ed25519PublicKey, V, E>,
) -> Option<u64> {
    let slots = u64::try_from(E::SLOTS).expect("slot count fits in u64");
    scheme.next_slot().map(|next| slots.saturating_sub(next))
}

/// The one-time slot a WOTS+C vote signature spent.
pub fn wots_c_signature_slot<V: Variant, E: EpochConfig>(signature: &VoteSignature<V, E>) -> u64 {
    u64::from(signature.slot)
}

/// Each signer of a WOTS+C certificate with the one-time slot its signature spent.
pub fn wots_c_certificate_slots<V: Variant, E: EpochConfig>(
    certificate: &WotsCCertificate<V, E>,
) -> Vec<(Participant, u64)> {
    certificate
        .signers
        .iter()
        .zip(&certificate.signatures)
        .map(|(signer, signature)| (signer, wots_c_signature_slot(signature)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BYZANTINE_IDX, CertifyChoice};
    use commonware_consensus::{
        simplex::mocks::application::Certifier,
        types::{Epoch, Round, TermLength, ViewDelta},
    };
    use commonware_cryptography_wots_c::TreeLayout;
    use commonware_utils::{NZU32, TryCollect, ordered::Set};

    #[test]
    fn stall_timeouts_are_drawn_in_range_and_disarmed() {
        assert_eq!(stall_timeout(), DEFAULT_STALL_TIMEOUT);
        let default = Duration::from_secs(2);
        {
            let _guard = arm_stall_timeout(&[], default);
            assert_eq!(stall_timeout(), DEFAULT_STALL_TIMEOUT);
        }
        let mut drawn = std::collections::BTreeSet::new();
        for seed in 0..=u8::MAX {
            {
                let _guard = arm_stall_timeout(&[seed; 16], default);
                let stall = stall_timeout();
                assert!(STALL_TIMEOUT_MS.contains(&u64::try_from(stall.as_millis()).unwrap()));
                drawn.insert(stall);
            }
            // A longer certification timeout keeps every draw above it.
            let longest = Duration::from_secs(10);
            let _guard = arm_stall_timeout(&[seed; 16], longest);
            assert!(stall_timeout() > longest && stall_timeout() <= DEFAULT_STALL_TIMEOUT);
        }
        assert!(drawn.len() > 1);
        assert_eq!(stall_timeout(), DEFAULT_STALL_TIMEOUT);
        let shortest = Duration::from_millis(*STALL_TIMEOUT_MS.start());
        {
            let _guard = force_stall_timeout(shortest, default);
            assert_eq!(stall_timeout(), shortest);
        }
        assert_eq!(stall_timeout(), DEFAULT_STALL_TIMEOUT);
    }

    /// Keys depend only on the validator count, and a restart rebuilds the same participant's
    /// signer with every slot unspent.
    #[test]
    fn a_wots_c_restart_rebuilds_the_signer_with_every_slot_unspent() {
        let keys = WotsCKeys::<TreeLayout<2, 3>>::generate(4);
        assert_eq!(
            keys.participants(),
            WotsCKeys::<TreeLayout<2, 3>>::generate(4).participants()
        );
        let signers = keys.signers(b"wots-c-restart");
        signers[1].recover_slot(5);
        assert_eq!(wots_c_slots_left(&signers[1]), Some(10));
        let rebuilt = keys.restart(&signers[1], b"wots-c-restart");
        assert_eq!(
            rebuilt.me().map(|me| me.index()),
            signers[1].me().map(|me| me.index())
        );
        assert_eq!(wots_c_slots_left(&rebuilt), Some(16));
        assert_eq!(wots_c_slots_left(&signers[1]), Some(10));
    }

    /// The threshold VRF dealing comes from a seed fixed by the validator count, whether or not
    /// it was cached, and setup draws nothing from the input's randomness, so a replay in a
    /// fresh process runs as in a long fuzzing process.
    #[test]
    fn a_threshold_vrf_setup_ignores_the_input() {
        use commonware_consensus::simplex::types::Subject;
        use commonware_cryptography::certificate::{Attestation, Attester as _, Signer as _};
        use commonware_parallel::Sequential;
        use commonware_runtime::Runner as _;
        use commonware_utils::test_rng;

        type S = <SimplexBls12381ThresholdVrf as Simplex>::Scheme;
        const N: u32 = 4;
        const NAMESPACE: &[u8] = b"threshold-vrf-setup";
        let fresh = bls12381_threshold_vrf::fixture::<MinSig, _>(
            &mut TestRng::new(u64::from(N)),
            NAMESPACE,
            N,
        );
        let subject = Subject::<Sha256Digest>::Nullify {
            round: Round::new(Epoch::new(crate::EPOCH), View::new(1)),
        };
        let verifies = |verifier: &S, attestation: &Attestation<S>| {
            verifier.verify_attestation::<_, Sha256Digest>(
                &mut test_rng(),
                subject,
                attestation,
                &Sequential,
            )
        };

        // The first seed may make the fixture, the second takes it from the cache
        for seed in [0, 1] {
            let ((participants, schemes), next) =
                deterministic::Runner::seeded(seed).start(|mut context| async move {
                    let setup = SimplexBls12381ThresholdVrf::setup(&mut context, NAMESPACE, N);
                    (setup, context.next_u64())
                });
            let untouched = deterministic::Runner::seeded(seed)
                .start(|mut context| async move { context.next_u64() });
            assert_eq!(next, untouched, "setup drew from the input's randomness");
            assert_eq!(participants, fresh.participants);
            assert_eq!(schemes.len(), fresh.schemes.len());
            for (scheme, expected) in schemes.iter().zip(&fresh.schemes) {
                assert_eq!(scheme.identity(), fresh.verifier.identity());
                let attestation = scheme
                    .sign::<Sha256Digest>(subject)
                    .expect("a signer signs");
                assert_eq!(
                    Some(&attestation),
                    expected.sign::<Sha256Digest>(subject).as_ref()
                );
                assert!(verifies(&fresh.verifier, &attestation));
            }
        }

        // Another namespace has its own fixture: its signatures do not verify under this one
        let (_, other) = deterministic::Runner::seeded(0).start(|mut context| async move {
            SimplexBls12381ThresholdVrf::setup(&mut context, b"other", N)
        });
        let attestation = other[0]
            .sign::<Sha256Digest>(subject)
            .expect("a signer signs");
        assert!(!verifies(&fresh.verifier, &attestation));
        assert!(verifies(&other[1], &attestation));
    }

    /// The threshold VRF variant elects with [`Random`] whatever term length and lookahead the
    /// input draws: every view is its own term, no leader is known before the certificate that
    /// unlocks its view, and the seeds of fixed synthetic notarizations elect leaders that
    /// round robin does not. Under a correct VRF each seeded leader equals round robin's with
    /// probability 1/4, so all of them do with probability 4^-16 for any fixture.
    #[test]
    fn a_threshold_vrf_elects_from_certificate_seeds() {
        use commonware_consensus::simplex::{
            elector::Mode as _,
            types::{Notarization, Notarize, Proposal},
        };
        use commonware_parallel::Sequential;
        use commonware_runtime::Runner as _;
        use commonware_utils::non_empty;

        type P = SimplexBls12381ThresholdVrf;
        type S = <P as Simplex>::Scheme;
        type Built = <<P as Simplex>::Elector as ElectorConfig<S>>::Elector;
        type Certificate = <S as certificate::Verifier>::Certificate;
        const VIEWS: u64 = 16;

        let (participants, schemes) =
            deterministic::Runner::seeded(0).start(|mut context| async move {
                P::setup(&mut context, b"threshold-vrf-election", 4)
            });
        let participants: Set<_> = participants
            .into_iter()
            .try_collect()
            .expect("participants are unique");
        let vrf = ElectorConfig::<S>::build(
            P::elector(TermLength::new(NZU32!(5)), ViewDelta::new(2)),
            &participants,
        );
        let round_robin = ElectorConfig::<S>::build(RoundRobin::<Sha256>::default(), &participants);
        assert_eq!(vrf.terms(), Terms::rotating());
        assert!(<Built as Elector<S>>::Mode::early::<Certificate>().is_none());

        let round = |view: u64| Round::new(Epoch::new(crate::EPOCH), View::new(view));
        let seeded = (1..=VIEWS).filter(|&view| {
            let proposal = Proposal::new(
                round(view),
                View::new(view - 1),
                Sha256Digest([u8::try_from(view).expect("few views"); 32]),
            );
            let votes: Vec<_> = schemes
                .iter()
                .map(|scheme| Notarize::sign(scheme, proposal.clone()).expect("a signer signs"))
                .collect();
            let notarization =
                Notarization::from_notarizes(&schemes[0], non_empty![@&votes], &Sequential)
                    .expect("every signer forms a quorum");
            let next = round(view + 1);
            vrf.elect(next, Some(&notarization.certificate)) != round_robin.elect(next, ())
        });
        assert!(
            seeded.count() > 0,
            "every seeded leader after views 1 to {VIEWS} is round robin's"
        );
    }

    #[test]
    fn certify_choice_single_cancel_targets_only_idx() {
        let c0 = CertifyChoice::SingleCancel { target_idx: 1 }.into_certifier(1);
        assert!(matches!(c0, Certifier::Cancel));
        let c1 = CertifyChoice::SingleCancel { target_idx: 1 }.into_certifier(0);
        assert!(matches!(c1, Certifier::Always));
    }

    #[test]
    fn certify_choice_single_pending_targets_only_idx() {
        let c0 = CertifyChoice::SinglePending { target_idx: 2 }.into_certifier(2);
        assert!(matches!(c0, Certifier::Pending));
        let c1 = CertifyChoice::SinglePending { target_idx: 2 }.into_certifier(3);
        assert!(matches!(c1, Certifier::Always));
    }

    #[test]
    fn certify_choice_reject_view_is_consistent_across_validators() {
        let choice = CertifyChoice::RejectView {
            view: commonware_consensus::types::View::new(5),
        };
        for validator_idx in [0, 3] {
            let Certifier::Custom(certify) = choice.into_certifier(validator_idx) else {
                panic!("RejectView must construct a custom certifier");
            };
            let result = |view| {
                certify(
                    commonware_consensus::types::Round::new(
                        commonware_consensus::types::Epoch::new(crate::EPOCH),
                        commonware_consensus::types::View::new(view),
                    ),
                    Sha256Digest([0; 32]),
                )
            };
            assert!(!result(5));
            assert!(result(6));
        }
    }

    /// The rejection view of the round-robin instantiations is led by the
    /// first faulty participant in every configuration that samples it, n = 4
    /// to 7, at every term length: in term 2 for five participants and term 3
    /// for the others, inside the term when terms are longer than one view; no
    /// other configuration samples one. The first-leader instantiation names a
    /// view of the first term on its configurations with one fault.
    #[test]
    fn n7_audit_rejection_view_selects_byzantine_leader() {
        fn leader_of<P: Simplex>(
            configuration: Configuration,
            view: View,
            term_length: TermLength,
        ) -> usize {
            use commonware_consensus::simplex::elector::Mode as _;
            use commonware_runtime::Runner as _;

            let participants = deterministic::Runner::seeded(0).start(|mut context| async move {
                P::setup(&mut context, b"rejection-view", configuration.n).0
            });
            let participants = participants
                .into_iter()
                .try_collect::<Set<_>>()
                .expect("public keys are unique");
            let input =
                <<P::Elector as ElectorConfig<P::Scheme>>::Elector as Elector<P::Scheme>>::Mode::input(
                    None,
                );
            P::elector(term_length, ViewDelta::zero())
                .build(&participants)
                .elect(Round::new(Epoch::new(crate::EPOCH), view), input)
                .get() as usize
        }
        fn check<P: Simplex>(sampled: &[(Configuration, u64)], unsampled: &[Configuration]) {
            for length in 1..=crate::MAX_TERM_LENGTH {
                let term_length = TermLength::new(commonware_utils::NZU32!(length));
                for &(configuration, term) in sampled {
                    let view = P::audit_rejection_view(configuration, term_length)
                        .expect("a configuration with a Byzantine participant samples a view");
                    assert_eq!(view.term_index(term_length), term, "{configuration:?}");
                    assert_eq!(
                        leader_of::<P>(configuration, view, term_length),
                        BYZANTINE_IDX,
                        "{configuration:?}"
                    );
                    assert!(
                        length == 1 || view.get() % u64::from(length) != 1,
                        "view {view} starts a term of length {length}"
                    );
                }
                for &configuration in unsampled {
                    assert_eq!(P::audit_rejection_view(configuration, term_length), None);
                }
            }
        }
        let round_robin = [
            (N4F1C3, 3),
            (N5F1C4, 2),
            (N6F1C5, 3),
            (N7F2C5, 3),
            (N7F1C6, 3),
        ];
        let unsampled = [
            crate::N4F0C4,
            crate::N4F3C1,
            crate::N5F0C5,
            crate::N6F0C6,
            crate::N7F0C7,
            crate::N7F5C2,
        ];
        check::<SimplexCertificateMock>(&round_robin, &unsampled);
        check::<SimplexCertificateMockAttributable>(&round_robin, &unsampled);
        check::<SimplexCertificateMockByzantineFirstLeader>(
            &[(N4F1C3, 1), (N5F1C4, 1), (N6F1C5, 1)],
            &[N7F2C5, N7F1C6, crate::N4F0C4, crate::N5F0C5, crate::N6F0C6],
        );
    }

    /// Every instantiation that claims cyclic leaders leads each run of as many
    /// consecutive terms as there are participants with every participant once,
    /// at every term length, n = 4 to 7 alike.
    #[test]
    fn cyclic_electors_lead_every_participant_once_per_cycle() {
        fn check<P: Simplex>() {
            use commonware_consensus::simplex::elector::Mode as _;
            use commonware_runtime::Runner as _;

            assert!(P::CYCLIC_LEADERS);
            for n in [4, 5, 6, 7] {
                let participants = deterministic::Runner::seeded(0)
                    .start(|mut context| async move { P::setup(&mut context, b"cyclic", n).0 });
                let participants = participants
                    .into_iter()
                    .try_collect::<Set<_>>()
                    .expect("public keys are unique");
                let n = n as usize;
                for length in 1..=crate::MAX_TERM_LENGTH {
                    let term_length = TermLength::new(NZU32!(length));
                    let elector = P::elector(term_length, ViewDelta::zero()).build(&participants);
                    let mut leaders = std::collections::BTreeMap::new();
                    for view in 1..=(3 * n as u64 * u64::from(length)) {
                        let view = View::new(view);
                        let input =
                            <<P::Elector as ElectorConfig<P::Scheme>>::Elector as Elector<
                                P::Scheme,
                            >>::Mode::input(None);
                        let leader = elector
                            .elect(Round::new(Epoch::new(crate::EPOCH), view), input)
                            .get();
                        let term = view.term_index(term_length);
                        assert_eq!(*leaders.entry(term).or_insert(leader), leader);
                    }
                    let leaders: Vec<u32> = leaders.into_values().collect();
                    for cycle in leaders.windows(n) {
                        let distinct = cycle.iter().collect::<std::collections::BTreeSet<_>>();
                        assert_eq!(distinct.len(), n, "term length {length}: {leaders:?}");
                    }
                }
            }
        }
        check::<SimplexCertificateMock>();
        check::<SimplexCertificateMockAttributable>();
        check::<SimplexEd25519>();
        check::<SimplexSecp256r1>();
        check::<SimplexCertificateMockCustomRoundRobin>();
        check::<SimplexWotsC>();
    }

    #[test]
    fn byzantine_first_leader_round_robin_pins_first_stable_term() {
        let fixture = cert_mock::fixture_with::<false, true, true, _>(
            &mut commonware_utils::test_rng(),
            b"byzantine-first-leader",
            4,
        );
        let participants = fixture
            .participants
            .into_iter()
            .try_collect::<Set<_>>()
            .expect("public keys are unique");
        let term_length = TermLength::new(NZU32!(2));
        let elector: ByzantineFirstLeaderElector<cert_mock::Scheme<Ed25519PublicKey, false>> =
            ByzantineFirstLeaderRoundRobin {
                term_length,
                optimistic_views: ViewDelta::zero(),
            }
            .build(&participants);

        assert_eq!(
            elector
                .elect(Round::new(Epoch::new(crate::EPOCH), View::new(1)), ())
                .get() as usize,
            BYZANTINE_IDX
        );
        assert_eq!(
            elector
                .elect(Round::new(Epoch::new(crate::EPOCH), View::new(2)), ())
                .get() as usize,
            BYZANTINE_IDX
        );
        assert_ne!(
            elector
                .elect(Round::new(Epoch::new(crate::EPOCH), View::new(3)), ())
                .get() as usize,
            BYZANTINE_IDX
        );
    }
}
