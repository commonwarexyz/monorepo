use super::*;
use crate::{
    Reporter,
    simplex::{
        scheme::reporter::AttributableReporter,
        types::{
            Activity, ConflictingNotarize, Notarization, Notarize, Nullify, Proposal, Subject, Vote,
        },
    },
    types::{Epoch, Round, TermLength, View},
};
use bytes::Bytes;
use commonware_actor::Feedback;
use commonware_codec::{
    Decode, DecodeExt, Encode, Error as CodecError, FixedSize, MaxEncodeSize, ReadSize,
};
use commonware_cryptography::{
    Blake3, Hasher, Sha3_256, Sha256, Signer as _,
    certificate::{
        AssemblyError, Attester, Signer as _, StatefulSigner as _, Verifier, mocks::Fixture,
    },
    ed25519,
    sha256::Digest as Hash,
};
use commonware_cryptography_quasi::{
    QuasiBlake3Q1, QuasiBlake3Q2, QuasiBlake3Q16, QuasiSha3Q16, QuasiSha256Q16,
    consensus::EpochTree as QuasiEpochTree,
    sugar::{
        SugarBlake3S2W1024, SugarBlake3S2W1024Compact, SugarBlake3S3W512UnstretchedCompact,
        SugarBlake3S3W1024, SugarSha3S3W512UnstretchedCompact, SugarSha256S3W512UnstretchedCompact,
    },
};
use commonware_cryptography_slh_dsa::{PrivateKey as SlhPrivateKey, SlhDsaSha2_128s};
use commonware_cryptography_wots_c::{
    TreeLayout, WotsCBlake3W16, WotsCBlake3W512, WotsCSha3W16, WotsCSha256W16,
    consensus::EpochTree as WotsEpochTree,
};
use commonware_math::algebra::Random;
use commonware_parallel::Sequential;
use commonware_utils::{
    Faults as _, N3f1, NZU32, NZUsize, TestRng, TryFromIterator as _, non_empty, ordered::Map,
    sync::Mutex,
};
use core::{iter::empty, marker::PhantomData};
use rand_core::Rng as _;
use rstest::rstest;
use std::sync::Arc;

type NotarizeLayout = TreeLayout<16, 0>;
type QuasiLayout = TreeLayout<32, 0>;
type CounterLayout = TreeLayout<4, 2>;

type TestWotsSuite = WotsSuite<
    WotsCBlake3W16,
    NotarizeLayout,
    QuasiBlake3Q16,
    QuasiLayout,
    WotsCBlake3W16,
    CounterLayout,
>;
type TestSugarSuite = SugarSuite<
    SugarBlake3S3W512UnstretchedCompact,
    NotarizeLayout,
    QuasiBlake3Q16,
    QuasiLayout,
    WotsCBlake3W16,
    CounterLayout,
>;

type SlhSuite = SugarSuite<
    SugarBlake3S2W1024Compact,
    TreeLayout<4, 0>,
    QuasiBlake3Q16,
    TreeLayout<8, 0>,
    WotsCBlake3W16,
    TreeLayout<2, 1>,
>;
type SlhScheme = Scheme<ed25519::PublicKey, SlhSuite, SlhPrivateKey<SlhDsaSha2_128s>>;
type SlhProof = <SlhScheme as Attester>::Signature;

const EPOCH: Epoch = Epoch::new(7);
const NS: &[u8] = b"simplex-quasi-test";

#[derive(Clone, Default)]
struct Collector(Arc<Mutex<Vec<String>>>);

impl Reporter for Collector {
    type Activity = Activity<Scheme<ed25519::PublicKey, TestWotsSuite, ed25519::PrivateKey>, Hash>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let tag = match activity {
            Activity::Notarize(_) => "notarize",
            Activity::Notarization(_) => "notarization",
            Activity::Certification(_) => "certification",
            Activity::Nullify(_) => "nullify",
            Activity::Nullification(_) => "nullification",
            Activity::Finalize(_) => "finalize",
            Activity::Finalization(_) => "finalization",
            Activity::ConflictingNotarize(_) => "conflicting_notarize",
            Activity::ConflictingFinalize(_) => "conflicting_finalize",
            Activity::NullifyFinalize(_) => "nullify_finalize",
        };
        self.0.lock().push(tag.to_string());
        Feedback::Ok
    }
}

fn full_horizon() -> ViewHorizon {
    ViewHorizon::full::<NotarizeLayout>().unwrap()
}

fn timeout(view: u64) -> Subject<'static, Hash> {
    Subject::Nullify {
        round: Round::new(EPOCH, View::new(view)),
    }
}

fn proposal(view: u64) -> Proposal<Hash> {
    Proposal::new(
        Round::new(EPOCH, View::new(view)),
        View::new(view.saturating_sub(1)),
        Hash::from([view as u8; 32]),
    )
}

/// Checks that epoch checkpoints, roster digests, namespaces, and light proofs match the suite's
/// selected hash family across BLAKE3, SHA-256, and SHA3-256 for both WotsSuite and SugarSuite.
#[rstest]
// WotsSuite over BLAKE3.
#[case::wots_blake3(
    PhantomData::<WotsSuite<WotsCBlake3W16, TreeLayout<4, 0>, QuasiBlake3Q16, TreeLayout<8, 0>, WotsCBlake3W16, TreeLayout<2, 1>>>,
    PhantomData::<Blake3>,
    4u32,
)]
// WotsSuite over SHA-256.
#[case::wots_sha256(
    PhantomData::<WotsSuite<WotsCSha256W16, TreeLayout<4, 0>, QuasiSha256Q16, TreeLayout<8, 0>, WotsCSha256W16, TreeLayout<2, 1>>>,
    PhantomData::<Sha256>,
    4u32,
)]
// WotsSuite over SHA3-256.
#[case::wots_sha3(
    PhantomData::<WotsSuite<WotsCSha3W16, TreeLayout<4, 0>, QuasiSha3Q16, TreeLayout<8, 0>, WotsCSha3W16, TreeLayout<2, 1>>>,
    PhantomData::<Sha3_256>,
    4u32,
)]
// SugarSuite over BLAKE3.
#[case::sugar_blake3(
    PhantomData::<SugarSuite<SugarBlake3S3W512UnstretchedCompact, TreeLayout<4, 0>, QuasiBlake3Q16, TreeLayout<8, 0>, WotsCBlake3W16, TreeLayout<2, 1>>>,
    PhantomData::<Blake3>,
    6u32,
)]
// SugarSuite over SHA-256.
#[case::sugar_sha256(
    PhantomData::<SugarSuite<SugarSha256S3W512UnstretchedCompact, TreeLayout<4, 0>, QuasiSha256Q16, TreeLayout<8, 0>, WotsCSha256W16, TreeLayout<2, 1>>>,
    PhantomData::<Sha256>,
    6u32,
)]
// SugarSuite over SHA3-256.
#[case::sugar_sha3(
    PhantomData::<SugarSuite<SugarSha3S3W512UnstretchedCompact, TreeLayout<4, 0>, QuasiSha3Q16, TreeLayout<8, 0>, WotsCSha3W16, TreeLayout<2, 1>>>,
    PhantomData::<Sha3_256>,
    6u32,
)]
fn namespaces_and_checkpoint_match_selected_hash<S, H>(
    #[case] _suite: PhantomData<S>,
    #[case] _hasher: PhantomData<H>,
    #[case] n: u32,
) where
    S: Suite<Digest = H::Digest>,
    H: Hasher<Digest: FixedArray<32>>,
{
    let mut rng = TestRng::new(11);
    let horizon = ViewHorizon::new(NZU32!(3));
    let Fixture {
        schemes, verifier, ..
    } = fixture::<S, ed25519::PrivateKey, _>(&mut rng, NS, EPOCH, horizon, n);

    // Check fixed 136-byte Checkpoint layout and roster commitment.
    let prover = verifier.prover(&Sequential).unwrap();
    let cp = prover.checkpoint();
    assert_eq!(cp.horizon, horizon);
    assert_eq!(cp.participants.get(), n);
    assert_eq!(cp.encode().len(), Checkpoint::<H::Digest>::SIZE);
    assert_eq!(Checkpoint::<H::Digest>::SIZE, 136);
    assert_eq!(Checkpoint::<H::Digest>::decode(cp.encode()).unwrap(), cp);

    let roster_domain = <S::Notarize as private::SealedNotarizer>::Engine::ROSTER_DOMAIN;
    assert_eq!(
        cp.roster,
        H::hash(&[roster_domain, &verifier.fallback.roster().encode()])
    );

    let light = LightVerifier::<ed25519::PublicKey, S, ed25519::PublicKey>::new(NS, EPOCH, cp)
        .expect("checkpoint opens");
    assert_eq!(light.horizon(), horizon);

    // Check Tier-1 Notarize and Finalize full and light verification roundtrips.
    let prop1 = proposal(1);
    let n_votes: Vec<_> = schemes
        .iter()
        .map(|s| {
            s.sign_after(Subject::Notarize { proposal: &prop1 }, 0)
                .unwrap()
        })
        .collect();
    let n_cert = verifier
        .assemble(non_empty![@n_votes], &Sequential)
        .unwrap();
    assert!(verifier.verify_certificate(
        &mut rng,
        Subject::Notarize { proposal: &prop1 },
        &n_cert,
        &Sequential
    ));
    let n_light = prover.prove(n_cert).unwrap();
    assert!(light.verify_certificate(
        &mut rng,
        Subject::Notarize { proposal: &prop1 },
        &n_light,
        &Sequential
    ));

    let f_votes: Vec<_> = schemes
        .iter()
        .map(|s| {
            s.sign_after(Subject::Finalize { proposal: &prop1 }, 0)
                .unwrap()
        })
        .collect();
    let f_cert = verifier
        .assemble(non_empty![@f_votes], &Sequential)
        .unwrap();
    assert!(verifier.verify_certificate(
        &mut rng,
        Subject::Finalize { proposal: &prop1 },
        &f_cert,
        &Sequential
    ));
    let f_light = prover.prove(f_cert).unwrap();
    assert!(light.verify_certificate(
        &mut rng,
        Subject::Finalize { proposal: &prop1 },
        &f_light,
        &Sequential
    ));

    // Wrong namespace rejects the light certificate.
    let wrong_ns =
        LightVerifier::<ed25519::PublicKey, S, ed25519::PublicKey>::new(b"other", EPOCH, cp)
            .unwrap();
    assert!(!wrong_ns.verify_certificate(
        &mut rng,
        Subject::Notarize { proposal: &prop1 },
        &n_light,
        &Sequential
    ));
}

/// Checks Tier-1 slot isolation, Finalize/Nullify mutual exclusion without fallback on conflict,
/// and journal replay recovery across Tier-1, Counter, and Fallback votes.
#[rstest]
// WotsSuite committee.
#[case::wots(PhantomData::<TestWotsSuite>, 4u32)]
// SugarSuite committee.
#[case::sugar(PhantomData::<TestSugarSuite>, 6u32)]
fn per_role_slots_mutual_exclusion_and_crash_replay<S: Suite>(
    #[case] _suite: PhantomData<S>,
    #[case] n: u32,
) {
    let mut rng = TestRng::new(22);
    let horizon = full_horizon();
    let Fixture {
        schemes, verifier, ..
    } = fixture::<S, ed25519::PrivateKey, _>(&mut rng, NS, EPOCH, horizon, n);
    let s0 = &schemes[0];

    // View 1: Notarize spends slot 0, and Finalize spends slot 0 while excluding Nullify slot 1.
    let p1 = proposal(1);
    let n1 = s0
        .sign_after(Subject::Notarize { proposal: &p1 }, 0)
        .unwrap();
    assert!(matches!(n1.signature.get().unwrap(), Proof::Notarize(_)));
    assert!(
        s0.sign_after(Subject::Notarize { proposal: &p1 }, 0)
            .is_none()
    );

    let f1 = s0
        .sign_after(Subject::Finalize { proposal: &p1 }, 0)
        .unwrap();
    match f1.signature.get().unwrap() {
        Proof::Quasi(v) => assert_eq!(v.slot, 0),
        other => panic!("expected Proof::Quasi, got {other:?}"),
    }
    assert!(s0.sign_after(timeout(1), 0).is_none());

    // View 2: Nullify spends slot 3 and excludes Finalize slot 2.
    let nu2 = s0.sign_after(timeout(2), 0).unwrap();
    match nu2.signature.get().unwrap() {
        Proof::Quasi(v) => assert_eq!(v.slot, 3),
        other => panic!("expected Proof::Quasi, got {other:?}"),
    }
    let p2 = proposal(2);
    assert!(
        s0.sign_after(Subject::Finalize { proposal: &p2 }, 0)
            .is_none()
    );

    // Replaying on a fresh scheme with the same keys prevents re-signing spent slots and recovers
    // counter slots.
    let mut rng2 = TestRng::new(22);
    let fresh = fixture::<S, ed25519::PrivateKey, _>(&mut rng2, NS, EPOCH, horizon, n);
    let r0 = &fresh.schemes[0];

    assert_eq!(r0.apply_signature(&n1.signature), None);
    assert_eq!(r0.apply_signature(&f1.signature), None);
    assert_eq!(r0.apply_signature(&nu2.signature), None);
    assert!(
        r0.sign_after(Subject::Notarize { proposal: &p1 }, 0)
            .is_none()
    );
    assert!(
        r0.sign_after(Subject::Finalize { proposal: &p1 }, 0)
            .is_none()
    );
    assert!(r0.sign_after(timeout(1), 0).is_none());
    assert!(
        r0.sign_after(Subject::Finalize { proposal: &p2 }, 0)
            .is_none()
    );
    assert!(r0.sign_after(timeout(2), 0).is_none());

    // Overflow counter vote advances counter and pins its slot on replay.
    let c17 = s0.sign_after(timeout(17), 0).unwrap();
    match c17.signature.get().unwrap() {
        Proof::Counter(v) => assert_eq!(v.slot, 0),
        other => panic!("expected Proof::Counter, got {other:?}"),
    }
    assert_eq!(r0.apply_signature(&c17.signature), Some(0));
    assert_eq!(r0.next_counter_slot(), Some(1));

    // Exhaust the remaining counter slots on s0 so the next overflow vote uses fallback.
    while s0.next_counter_slot().unwrap() < CounterLayout::SLOTS as u64 {
        let v = s0.sign_after(timeout(18), 0).unwrap();
        assert!(matches!(v.signature.get().unwrap(), Proof::Counter(_)));
    }
    let fb30 = s0.sign_after(timeout(30), 0).unwrap();
    assert!(matches!(fb30.signature.get().unwrap(), Proof::Fallback(_)));
    assert_eq!(r0.apply_signature(&fb30.signature), None);
    assert_eq!(r0.next_counter_slot(), Some(1));
    assert_eq!(verifier.apply_signature(&c17.signature), None);
}

/// Checks that certificates and attestations cannot cross roles, views, or epochs, and that
/// mutually exclusive Notarize and Quasi votes cannot be mixed in assembly.
#[rstest]
// WotsSuite committee.
#[case::wots(PhantomData::<TestWotsSuite>, 4u32)]
// SugarSuite committee.
#[case::sugar(PhantomData::<TestSugarSuite>, 6u32)]
fn cross_role_cross_slot_and_cross_epoch_forgeries_rejected<S: Suite>(
    #[case] _suite: PhantomData<S>,
    #[case] n: u32,
) {
    let mut rng = TestRng::new(33);
    let horizon = full_horizon();
    let Fixture {
        schemes, verifier, ..
    } = fixture::<S, ed25519::PrivateKey, _>(&mut rng, NS, EPOCH, horizon, n);
    let prover = verifier.prover(&Sequential).unwrap();
    let light = LightVerifier::<ed25519::PublicKey, S, ed25519::PublicKey>::new(
        NS,
        EPOCH,
        prover.checkpoint(),
    )
    .unwrap();

    let p1 = proposal(1);
    let p2 = proposal(2);
    let n_votes: Vec<_> = schemes
        .iter()
        .map(|s| {
            s.sign_after(Subject::Notarize { proposal: &p1 }, 0)
                .unwrap()
        })
        .collect();
    let n_cert = verifier
        .assemble(non_empty![@n_votes], &Sequential)
        .unwrap();
    let n_light = prover.prove(n_cert.clone()).unwrap();

    // Notarize cert rejected for Finalize, wrong view, and wrong epoch.
    assert!(!verifier.verify_certificate(
        &mut rng,
        Subject::Finalize { proposal: &p1 },
        &n_cert,
        &Sequential
    ));
    assert!(!verifier.verify_certificate(
        &mut rng,
        Subject::Notarize { proposal: &p2 },
        &n_cert,
        &Sequential
    ));
    let wrong_epoch = Proposal::new(
        Round::new(Epoch::new(8), View::new(1)),
        View::new(0),
        p1.payload,
    );
    assert!(!verifier.verify_certificate(
        &mut rng,
        Subject::Notarize {
            proposal: &wrong_epoch
        },
        &n_cert,
        &Sequential
    ));
    assert!(!light.verify_certificate(
        &mut rng,
        Subject::Finalize { proposal: &p1 },
        &n_light,
        &Sequential
    ));

    // Mixing Notarize and Quasi attestations in assemble must fail.
    let n2 = schemes[0]
        .sign_after(Subject::Notarize { proposal: &p2 }, 0)
        .unwrap();
    let f2 = schemes[1]
        .sign_after(Subject::Finalize { proposal: &p2 }, 0)
        .unwrap();
    assert!(matches!(
        verifier.assemble(non_empty![n2, f2], &Sequential),
        Err(AssemblyError::MalformedSignature(_))
    ));
}

/// Checks prefix k * T Tier-1 boundaries, immediate Counter spending at any overflow view without
/// reserve, exhaustion into stateless fallback, and mixed overflow certificates on full and light
/// verifiers.
#[rstest]
// WotsSuite committee.
#[case::wots(PhantomData::<TestWotsSuite>, 4u32)]
// SugarSuite committee.
#[case::sugar(PhantomData::<TestSugarSuite>, 6u32)]
fn stable_leader_k_terms_overflow_and_exhaustion<S: Suite>(
    #[case] _suite: PhantomData<S>,
    #[case] n: u32,
) {
    // Prefix k * T horizon: 3 terms of 5 views -> H1 = 15 inside 16-slot tree.
    let mut rng = TestRng::new(44);
    let horizon = ViewHorizon::terms(TermLength::new(NZU32!(5)), NZU32!(3)).unwrap();
    assert_eq!(horizon.get(), 15);

    let Fixture {
        schemes, verifier, ..
    } = fixture::<S, ed25519::PrivateKey, _>(&mut rng, NS, EPOCH, horizon, n);
    let prover = verifier.prover(&Sequential).unwrap();
    let light = LightVerifier::<ed25519::PublicKey, S, ed25519::PublicKey>::new(
        NS,
        EPOCH,
        prover.checkpoint(),
    )
    .unwrap();

    // Tier-1 boundary (view 15 == H1): aligned Notarize verifies on full and light verifiers.
    let p15 = proposal(15);
    let n15_votes: Vec<_> = schemes
        .iter()
        .map(|s| {
            s.sign_after(Subject::Notarize { proposal: &p15 }, 0)
                .unwrap()
        })
        .collect();
    let n15_cert = verifier
        .assemble(non_empty![@n15_votes], &Sequential)
        .unwrap();
    assert!(verifier.verify_certificate(
        &mut rng,
        Subject::Notarize { proposal: &p15 },
        &n15_cert,
        &Sequential
    ));
    let n15_light = prover.prove(n15_cert).unwrap();
    assert!(light.verify_certificate(
        &mut rng,
        Subject::Notarize { proposal: &p15 },
        &n15_light,
        &Sequential
    ));

    // Past H1 (view 100 with finalized = 0): Counter slots spend immediately with no reserve.
    let subj100 = timeout(100);
    let c100_votes: Vec<_> = schemes
        .iter()
        .map(|s| s.sign_after(subj100, 0).unwrap())
        .collect();
    for v in &c100_votes {
        assert!(matches!(v.signature.get().unwrap(), Proof::Counter(_)));
    }
    let c100_cert = verifier
        .assemble(non_empty![@c100_votes], &Sequential)
        .unwrap();
    let Certificate::Overflow(ref ov) = c100_cert else {
        panic!("expected Overflow");
    };
    assert!(ov.fallback.is_none());
    assert!(verifier.verify_certificate(&mut rng, subj100, &c100_cert, &Sequential));
    let c100_light = prover.prove(c100_cert).unwrap();
    assert!(light.verify_certificate(&mut rng, subj100, &c100_light, &Sequential));

    // Exhaust signer 0's counter slots: it immediately falls back at any overflow view (even
    // view 16 right after H1).
    while schemes[0].next_counter_slot().unwrap() < CounterLayout::SLOTS as u64 {
        let v = schemes[0].sign_after(timeout(101), 0).unwrap();
        assert!(matches!(v.signature.get().unwrap(), Proof::Counter(_)));
    }
    let subj16 = timeout(16);
    let fb0 = schemes[0].sign_after(subj16, 0).unwrap();
    assert!(matches!(fb0.signature.get().unwrap(), Proof::Fallback(_)));

    // Mixed disjoint overflow quorum (signer 0 fallback + signers 1..q counter) verifies on full
    // and light verifiers.
    let q = N3f1::quorum(NonZeroU32::new(n).unwrap()) as usize;
    let mut mixed_votes = vec![fb0];
    for s in &schemes[1..q] {
        mixed_votes.push(s.sign_after(subj16, 0).unwrap());
    }
    let signer1_counter = mixed_votes[1].clone();
    let mixed_cert = verifier
        .assemble(non_empty![@mixed_votes], &Sequential)
        .unwrap();
    let Certificate::Overflow(ref mov) = mixed_cert else {
        panic!("expected Overflow");
    };
    assert!(mov.wots.is_some() && mov.fallback.is_some());
    assert!(verifier.verify_certificate(&mut rng, subj16, &mixed_cert, &Sequential));
    let mixed_light = prover.prove(mixed_cert).unwrap();
    assert!(light.verify_certificate(&mut rng, subj16, &mixed_light, &Sequential));

    // Duplicate signer across counter and fallback bitmaps is rejected by assemble.
    let dup_fb = schemes[1].fallback.sign(subj16).unwrap();
    let dup_fb_att = Attestation {
        signer: dup_fb.signer,
        signature: Proof::Fallback(dup_fb.signature.get().unwrap().clone()).into(),
    };
    assert!(matches!(
        verifier.assemble(non_empty![dup_fb_att, signer1_counter], &Sequential),
        Err(AssemblyError::DuplicateSigner(_))
    ));
}

/// Checks zero registrations (fallback from view 1), partial Tier-1 and Counter registrations with
/// hybrid full/light certificates, and mid-epoch restart after losing Tier-1 or Counter trees.
#[rstest]
// WotsSuite committee (n = 4, q = 3).
#[case::wots(PhantomData::<TestWotsSuite>, 4u32)]
// SugarSuite committee (n = 6, q = 5).
#[case::sugar(PhantomData::<TestSugarSuite>, 6u32)]
fn optional_registrations_zero_partial_hybrid_and_lost_keys<S: Suite>(
    #[case] _suite: PhantomData<S>,
    #[case] n: u32,
) {
    let mut rng = TestRng::new(51);
    let horizon = ViewHorizon::new(NZU32!(4));
    let q = N3f1::quorum(NonZeroU32::new(n).unwrap()) as usize;

    // 1. Zero one-time registrations: pure fallback works from view 1 on full and light verifiers
    // with the exact same 136-byte Checkpoint.
    let zero_flags = vec![(false, false, false); n as usize];
    let zero = fixture_with_registrations::<S, ed25519::PrivateKey, _>(
        &mut rng,
        NS,
        EPOCH,
        horizon,
        &zero_flags,
    );
    let zero_prover = zero.verifier.prover(&Sequential).unwrap();
    let zero_cp = zero_prover.checkpoint();
    assert_eq!(zero_cp.encode().len(), 136);
    let zero_light =
        LightVerifier::<ed25519::PublicKey, S, ed25519::PublicKey>::new(NS, EPOCH, zero_cp)
            .unwrap();

    let p1 = proposal(1);
    let n1_subj = Subject::Notarize { proposal: &p1 };
    let zero_votes: Vec<_> = zero.schemes[..q]
        .iter()
        .map(|s| s.sign_after(n1_subj, 0).unwrap())
        .collect();
    for v in &zero_votes {
        assert!(matches!(v.signature.get().unwrap(), Proof::Fallback(_)));
    }
    let zero_cert = zero
        .verifier
        .assemble(non_empty![@zero_votes], &Sequential)
        .unwrap();
    assert!(matches!(zero_cert, Certificate::Overflow(_)));
    assert!(
        zero.verifier
            .verify_certificate(&mut rng, n1_subj, &zero_cert, &Sequential)
    );
    let zero_lc = zero_prover.prove(zero_cert).unwrap();
    assert!(zero_light.verify_certificate(&mut rng, n1_subj, &zero_lc, &Sequential));

    // 2. Partial registrations: some validators hold Tier-1 + Counter, one holds Counter only, and
    // one holds Fallback only -> HybridNotarize and HybridQuasi verify on full and light verifiers.
    let mut partial_flags = vec![(true, true, true); n as usize];
    partial_flags[n as usize - 2] = (false, false, true);
    partial_flags[n as usize - 1] = (false, false, false);
    let partial = fixture_with_registrations::<S, ed25519::PrivateKey, _>(
        &mut rng,
        NS,
        EPOCH,
        horizon,
        &partial_flags,
    );
    let partial_prover = partial.verifier.prover(&Sequential).unwrap();
    let partial_light = LightVerifier::<ed25519::PublicKey, S, ed25519::PublicKey>::new(
        NS,
        EPOCH,
        partial_prover.checkpoint(),
    )
    .unwrap();

    // Pick a quorum containing Tier-1 signers plus the Counter-only and Fallback-only signers.
    let start = n as usize - q;
    let hybrid_n_votes: Vec<_> = partial.schemes[start..]
        .iter()
        .map(|s| s.sign_after(n1_subj, 0).unwrap())
        .collect();
    assert!(matches!(
        hybrid_n_votes[0].signature.get().unwrap(),
        Proof::Notarize(_)
    ));
    assert!(matches!(
        hybrid_n_votes[q - 2].signature.get().unwrap(),
        Proof::Counter(_)
    ));
    assert!(matches!(
        hybrid_n_votes[q - 1].signature.get().unwrap(),
        Proof::Fallback(_)
    ));
    let hybrid_n_cert = partial
        .verifier
        .assemble(non_empty![@hybrid_n_votes], &Sequential)
        .unwrap();
    assert!(matches!(hybrid_n_cert, Certificate::HybridNotarize(_, _)));
    assert!(
        partial
            .verifier
            .verify_certificate(&mut rng, n1_subj, &hybrid_n_cert, &Sequential)
    );
    let hybrid_n_light = partial_prover.prove(hybrid_n_cert.clone()).unwrap();
    assert!(partial_light.verify_certificate(&mut rng, n1_subj, &hybrid_n_light, &Sequential));
    // HybridNotarize rejected for Finalize on full and light verifiers.
    assert!(!partial.verifier.verify_certificate(
        &mut rng,
        Subject::Finalize { proposal: &p1 },
        &hybrid_n_cert,
        &Sequential
    ));
    assert!(!partial_light.verify_certificate(
        &mut rng,
        Subject::Finalize { proposal: &p1 },
        &hybrid_n_light,
        &Sequential
    ));

    // HybridQuasi (Finalize) verifies on full and light verifiers.
    let f1_subj = Subject::Finalize { proposal: &p1 };
    let hybrid_q_votes: Vec<_> = partial.schemes[start..]
        .iter()
        .map(|s| s.sign_after(f1_subj, 0).unwrap())
        .collect();
    let hybrid_q_cert = partial
        .verifier
        .assemble(non_empty![@hybrid_q_votes], &Sequential)
        .unwrap();
    assert!(matches!(hybrid_q_cert, Certificate::HybridQuasi(_, _)));
    assert!(
        partial
            .verifier
            .verify_certificate(&mut rng, f1_subj, &hybrid_q_cert, &Sequential)
    );
    let hybrid_q_light = partial_prover.prove(hybrid_q_cert).unwrap();
    assert!(partial_light.verify_certificate(&mut rng, f1_subj, &hybrid_q_light, &Sequential));

    // 3. Lost local one-time trees mid-epoch: restart with None for lost trees, sign via fallback,
    // and ensure apply_signature on a prior Counter vote returns None when counter tree is gone.
    let mut ids: Vec<_> = (0..n)
        .map(|_| ed25519::PrivateKey::random(&mut rng))
        .collect();
    ids.sort_by_key(ed25519::PrivateKey::public_key);
    let mut regs = Vec::new();
    let mut fb_keys = Vec::new();
    let mut counter0_tree = None;
    let notarize_active = horizon
        .notarize_active_roots::<<S::Notarize as Notarizer>::Layout>()
        .unwrap();
    let quasi_active = horizon.quasi_active_roots::<S::QuasiLayout>().unwrap();
    for (i, id) in ids.iter().enumerate() {
        let mut s1 = [0u8; 32];
        let mut s2 = [0u8; 32];
        let mut s3 = [0u8; 32];
        let mut l1 = [0u8; 16];
        let mut l2 = [0u8; 16];
        let mut l3 = [0u8; 16];
        rng.fill_bytes(&mut s1);
        rng.fill_bytes(&mut s2);
        rng.fill_bytes(&mut s3);
        rng.fill_bytes(&mut l1);
        rng.fill_bytes(&mut l2);
        rng.fill_bytes(&mut l3);
        let (_, n_roots) = <S::Notarize as private::SealedNotarizer>::Engine::build_mock_tree(
            s1,
            l1,
            notarize_active,
            &Sequential,
        );
        let q_tree = QuasiEpochTree::<S::Quasi, S::QuasiLayout>::build_prefix(
            s2,
            l2,
            quasi_active,
            &Sequential,
        );
        let c_tree = WotsEpochTree::<S::Counter, S::CounterLayout>::build(s3, l3);
        let fb = ed25519::PrivateKey::random(&mut rng);
        regs.push((
            id.public_key(),
            Registration::<S, ed25519::PublicKey> {
                notarize: Some(n_roots),
                quasi: Some(q_tree.roots()),
                counter: Some(c_tree.roots()),
                fallback: fb.public_key(),
            },
        ));
        if i == 0 {
            counter0_tree = Some(c_tree);
        }
        fb_keys.push(fb);
    }
    let committee = Map::try_from_iter(regs).unwrap();
    let prior_s0 = Scheme::signer(
        NS,
        EPOCH,
        horizon,
        committee.clone(),
        Keys {
            notarize: None,
            quasi: None,
            counter: counter0_tree,
            fallback: fb_keys[0].clone(),
        },
    )
    .unwrap();
    let prior_c = prior_s0.sign_after(timeout(5), 0).unwrap();
    assert!(matches!(
        prior_c.signature.get().unwrap(),
        Proof::Counter(_)
    ));

    // Restart validator 0 with all three one-time trees lost.
    let lost_s0 = Scheme::signer(
        NS,
        EPOCH,
        horizon,
        committee,
        Keys {
            notarize: None,
            quasi: None,
            counter: None,
            fallback: fb_keys[0].clone(),
        },
    )
    .unwrap();
    assert_eq!(lost_s0.next_counter_slot(), None);
    assert_eq!(lost_s0.apply_signature(&prior_c.signature), None);
    let lost_vote = lost_s0.sign_after(n1_subj, 0).unwrap();
    assert!(matches!(
        lost_vote.signature.get().unwrap(),
        Proof::Fallback(_)
    ));
    assert!(lost_s0.verify_attestation(&mut rng, n1_subj, &lost_vote, &Sequential));
}

/// Checks that assemble prefers Tier 1, then Counter, then Fallback up to exact quorum, and that
/// optimistic_assemble skips verifying unneeded pending fallback votes once quorum is reached.
#[rstest]
// WotsSuite committee (n = 4, q = 3).
#[case::wots(PhantomData::<TestWotsSuite>, 4u32)]
// SugarSuite committee (n = 6, q = 5).
#[case::sugar(PhantomData::<TestSugarSuite>, 6u32)]
fn assemble_and_optimistic_assemble_prefer_smallest_and_skip_unneeded_fallback<S: Suite>(
    #[case] _suite: PhantomData<S>,
    #[case] n: u32,
) {
    let mut rng = TestRng::new(62);
    let horizon = ViewHorizon::new(NZU32!(4));
    let q = N3f1::quorum(NonZeroU32::new(n).unwrap()) as usize;
    let Fixture {
        schemes, verifier, ..
    } = fixture::<S, ed25519::PrivateKey, _>(&mut rng, NS, EPOCH, horizon, n);

    let p1 = proposal(1);
    let subj = Subject::Notarize { proposal: &p1 };

    // Supply q Tier-1 votes plus 1 Fallback vote: assemble must pick exact q Tier-1 votes and
    // drop the Fallback vote completely.
    let mut votes: Vec<_> = schemes[..q]
        .iter()
        .map(|s| s.sign_after(subj, 0).unwrap())
        .collect();
    let fb_att = schemes[q].fallback.sign(subj).unwrap();
    let fb_vote = Attestation {
        signer: fb_att.signer,
        signature: Proof::Fallback(fb_att.signature.get().unwrap().clone()).into(),
    };
    votes.push(fb_vote);

    let cert = verifier.assemble(non_empty![@votes], &Sequential).unwrap();
    let Certificate::Notarize(ref inner) = cert else {
        panic!("expected pure Certificate::Notarize");
    };
    assert_eq!(
        <S::Notarize as private::SealedNotarizer>::Engine::cert_len(inner),
        q
    );
    assert!(verifier.verify_certificate(&mut rng, subj, &cert, &Sequential));

    // In optimistic_assemble, supply q valid pending Tier-1 votes plus an invalid pending
    // fallback vote (signed over a different subject): fast path must succeed without verifying
    // the unneeded fallback vote.
    let p2 = proposal(2);
    let subj2 = Subject::Notarize { proposal: &p2 };
    let mut pending: Vec<_> = schemes[..q]
        .iter()
        .map(|s| s.sign_after(subj2, 0).unwrap())
        .collect();
    let wrong_fb = schemes[q].fallback.sign(subj).unwrap();
    pending.push(Attestation {
        signer: wrong_fb.signer,
        signature: Proof::Fallback(wrong_fb.signature.get().unwrap().clone()).into(),
    });
    let Ok(opt_cert) = verifier.optimistic_assemble(&mut rng, subj2, pending, empty(), &Sequential)
    else {
        panic!("pure Tier-1 quorum must succeed without checking unneeded fallback");
    };
    assert!(matches!(opt_cert, Certificate::Notarize(_)));
    assert!(verifier.verify_certificate(&mut rng, subj2, &opt_cert, &Sequential));
}

/// Checks that shrink_certificate upgrades Overflow and Hybrid certificates into pure Tier-1 (and
/// Fallback overflow into pure Counter past H1), trims surplus signers, drops FallbackProof on
/// light clients, and reports invalid pending signers.
#[rstest]
// WotsSuite committee (n = 4, q = 3).
#[case::wots(PhantomData::<TestWotsSuite>, 4u32)]
// SugarSuite committee (n = 6, q = 5).
#[case::sugar(PhantomData::<TestSugarSuite>, 6u32)]
fn shrink_certificate_upgrades_tiers_strips_surplus_and_reports_invalid<S: Suite>(
    #[case] _suite: PhantomData<S>,
    #[case] n: u32,
) {
    let mut rng = TestRng::new(73);
    let horizon = ViewHorizon::new(NZU32!(4));
    let q = N3f1::quorum(NonZeroU32::new(n).unwrap()) as usize;
    let Fixture {
        schemes, verifier, ..
    } = fixture::<S, ed25519::PrivateKey, _>(&mut rng, NS, EPOCH, horizon, n);
    let prover = verifier.prover(&Sequential).unwrap();
    let light = LightVerifier::<ed25519::PublicKey, S, ed25519::PublicKey>::new(
        NS,
        EPOCH,
        prover.checkpoint(),
    )
    .unwrap();

    // 1. In view 1, build a pure Fallback Overflow cert, then shrink with verified + pending
    // Tier-1 votes (plus one bad pending Tier-1 vote) -> collapses to pure Notarize and blocks
    // the invalid pending signer.
    let p1 = proposal(1);
    let subj1 = Subject::Notarize { proposal: &p1 };
    let fb_votes: Vec<_> = schemes[..q]
        .iter()
        .map(|s| {
            let att = s.fallback.sign(subj1).unwrap();
            Attestation {
                signer: att.signer,
                signature: Proof::Fallback(att.signature.get().unwrap().clone()).into(),
            }
        })
        .collect();
    let fb_cert = verifier
        .assemble(non_empty![@fb_votes], &Sequential)
        .unwrap();
    assert!(matches!(fb_cert, Certificate::Overflow(_)));
    assert!(verifier.can_shrink_certificate(subj1, &fb_cert));

    let t1_votes: Vec<_> = schemes[..q]
        .iter()
        .map(|s| s.sign_after(subj1, 0).unwrap())
        .collect();
    // Forged pending vote from signer q: signed over wrong proposal (same slot 0).
    let wrong_p1 = Proposal::new(p1.round, p1.parent, Hash::from([0xee; 32]));
    let bad_t1 = schemes[q]
        .sign_after(
            Subject::Notarize {
                proposal: &wrong_p1,
            },
            0,
        )
        .unwrap();

    let verified_local = [t1_votes[0].clone()];
    let mut pending_local = t1_votes[1..].to_vec();
    pending_local.push(bad_t1.clone());

    let (shrunk, invalid) = verifier.shrink_certificate(
        &mut rng,
        subj1,
        fb_cert,
        pending_local,
        verified_local.iter(),
        &Sequential,
    );
    assert_eq!(invalid, vec![bad_t1.signer]);
    assert!(matches!(shrunk, Certificate::Notarize(_)));
    assert!(!verifier.can_shrink_certificate(subj1, &shrunk));
    assert!(verifier.verify_certificate(&mut rng, subj1, &shrunk, &Sequential));
    let shrunk_light = prover.prove(shrunk).unwrap();
    assert!(matches!(shrunk_light, Certificate::Notarize(_)));
    assert!(light.verify_certificate(&mut rng, subj1, &shrunk_light, &Sequential));

    // 2. Past H1 (view 10), shrink a pure Fallback cert using Counter votes + invalid Counter vote.
    let subj10 = timeout(10);
    let fb10: Vec<_> = schemes[..q]
        .iter()
        .map(|s| {
            let att = s.fallback.sign(subj10).unwrap();
            Attestation {
                signer: att.signer,
                signature: Proof::Fallback(att.signature.get().unwrap().clone()).into(),
            }
        })
        .collect();
    let fb10_cert = verifier.assemble(non_empty![@fb10], &Sequential).unwrap();
    let c10_votes: Vec<_> = schemes[..q]
        .iter()
        .map(|s| s.sign_after(subj10, 0).unwrap())
        .collect();
    let bad_c10 = schemes[q].sign_after(timeout(11), 0).unwrap();
    let mut pending_c10 = c10_votes[1..].to_vec();
    pending_c10.push(bad_c10.clone());

    let (shrunk_c, invalid_c) = verifier.shrink_certificate(
        &mut rng,
        subj10,
        fb10_cert,
        pending_c10,
        core::iter::once(&c10_votes[0]),
        &Sequential,
    );
    assert_eq!(invalid_c, vec![bad_c10.signer]);
    let Certificate::Overflow(ref ov) = shrunk_c else {
        panic!("expected Overflow");
    };
    assert!(ov.wots.is_some() && ov.fallback.is_none());
    assert!(verifier.verify_certificate(&mut rng, subj10, &shrunk_c, &Sequential));
    let shrunk_c_light = prover.prove(shrunk_c).unwrap();
    let Certificate::Overflow(ref ov_l) = shrunk_c_light else {
        panic!("expected Overflow light cert");
    };
    assert!(ov_l.fallback.is_none());
    assert!(light.verify_certificate(&mut rng, subj10, &shrunk_c_light, &Sequential));

    // 3. Bloated n-signer Quasi cert shrinks cleanly to exact q signers.
    let f2_subj = Subject::Finalize {
        proposal: &proposal(2),
    };
    let all_q_votes: Vec<_> = schemes
        .iter()
        .map(|s| s.sign_after(f2_subj, 0).unwrap())
        .collect();
    let raw_quasi_atts = NonEmpty::try_new(all_q_votes.iter().map(|att| {
        let Proof::Quasi(vote) = att.signature.get().unwrap() else {
            panic!("expected Proof::Quasi");
        };
        Attestation {
            signer: att.signer,
            signature: vote.clone().into(),
        }
    }))
    .unwrap();
    let bloated = Certificate::Quasi(
        verifier
            .quasi
            .assemble(raw_quasi_atts, &Sequential)
            .unwrap(),
    );
    assert!(verifier.can_shrink_certificate(f2_subj, &bloated));
    let (trimmed, trimmed_bad) =
        verifier.shrink_certificate(&mut rng, f2_subj, bloated, empty(), empty(), &Sequential);
    assert!(trimmed_bad.is_empty());
    let Certificate::Quasi(ref q_inner) = trimmed else {
        panic!("expected Certificate::Quasi");
    };
    assert_eq!(q_inner.signatures().len(), q);
    assert!(!verifier.can_shrink_certificate(f2_subj, &trimmed));
    assert!(verifier.verify_certificate(&mut rng, f2_subj, &trimmed, &Sequential));
}

/// Checks that construction enforces committee soundness, layout capacity, duplicate registration
/// rejection, and local key ownership.
#[test]
fn construction_rejects_unsound_committees_incompatible_layouts_duplicates_and_bad_keys() {
    let mut rng = TestRng::new(55);

    // 1. Empty committee -> InvalidCommitteeSize.
    let empty_map: Map<ed25519::PublicKey, Registration<TestWotsSuite, ed25519::PublicKey>> =
        Map::try_from_iter(empty()).unwrap();
    assert_eq!(
        Scheme::<ed25519::PublicKey, TestWotsSuite, ed25519::PrivateKey>::verifier(
            NS,
            EPOCH,
            full_horizon(),
            empty_map,
        )
        .unwrap_err(),
        Error::InvalidCommitteeSize
    );

    // 2. Horizon exceeding layout -> IncompatibleHorizon.
    assert_eq!(
        check_config::<TestWotsSuite>(NZU32!(4), ViewHorizon::new(NZU32!(17))),
        Err(Error::IncompatibleHorizon)
    );
    type TinyCounter = WotsSuite<
        WotsCBlake3W16,
        TreeLayout<4, 0>,
        QuasiBlake3Q16,
        TreeLayout<8, 0>,
        WotsCBlake3W16,
        TreeLayout<1, 0>,
    >;
    assert_eq!(
        check_config::<TinyCounter>(NZU32!(4), ViewHorizon::new(NZU32!(4))),
        Err(Error::IncompatibleHorizon)
    );

    // 3. Sugar committee soundness -> UnsupportedNotarizeCommittee (n = 4, 5, 94 fail S3*).
    for bad_n in [NZU32!(4), NZU32!(5), NZU32!(94)] {
        assert_eq!(
            check_config::<TestSugarSuite>(bad_n, full_horizon()),
            Err(Error::UnsupportedNotarizeCommittee {
                participants: bad_n.get(),
                slots: NotarizeLayout::SLOTS,
            })
        );
    }
    assert!(check_config::<TestSugarSuite>(NZU32!(6), full_horizon()).is_ok());

    // 4. QUASI committee soundness -> UnsupportedQuasiCommittee (Q1 rejects n = 91, Q16 rejects n = 1).
    type Q1Wots = WotsSuite<
        WotsCBlake3W16,
        TreeLayout<4, 0>,
        QuasiBlake3Q1,
        TreeLayout<8, 0>,
        WotsCBlake3W16,
        TreeLayout<2, 1>,
    >;
    assert_eq!(
        check_config::<Q1Wots>(NZU32!(91), ViewHorizon::new(NZU32!(4))),
        Err(Error::UnsupportedQuasiCommittee {
            participants: 91,
            slots: 8,
        })
    );
    assert_eq!(
        check_config::<TestWotsSuite>(NZU32!(1), full_horizon()),
        Err(Error::UnsupportedQuasiCommittee {
            participants: 1,
            slots: QuasiLayout::SLOTS,
        })
    );

    // 5. Duplicate fallback key across two validators -> DuplicateRegistration.
    let mut ids: Vec<_> = (0..4)
        .map(|_| ed25519::PrivateKey::random(&mut rng))
        .collect();
    ids.sort_by_key(ed25519::PrivateKey::public_key);
    let shared_fb = ed25519::PrivateKey::random(&mut rng).public_key();
    let mut regs = Vec::new();
    let mut local_keys = Vec::new();
    for (i, id) in ids.iter().enumerate() {
        let mut s1 = [0u8; 32];
        let mut s2 = [0u8; 32];
        let mut s3 = [0u8; 32];
        let mut l1 = [0u8; 16];
        let mut l2 = [0u8; 16];
        let mut l3 = [0u8; 16];
        rng.fill_bytes(&mut s1);
        rng.fill_bytes(&mut s2);
        rng.fill_bytes(&mut s3);
        rng.fill_bytes(&mut l1);
        rng.fill_bytes(&mut l2);
        rng.fill_bytes(&mut l3);
        let nt = WotsEpochTree::<WotsCBlake3W16, NotarizeLayout>::build(s1, l1);
        let qt = QuasiEpochTree::<QuasiBlake3Q16, QuasiLayout>::build(s2, l2);
        let ct = WotsEpochTree::<WotsCBlake3W16, CounterLayout>::build(s3, l3);
        let fb = ed25519::PrivateKey::random(&mut rng);
        regs.push((
            id.public_key(),
            Registration::<TestWotsSuite, ed25519::PublicKey> {
                notarize: Some(nt.roots()),
                quasi: Some(qt.roots()),
                counter: Some(ct.roots()),
                fallback: if i < 2 {
                    shared_fb.clone()
                } else {
                    fb.public_key()
                },
            },
        ));
        local_keys.push((nt, qt, ct, fb));
    }
    let dup_map = Map::try_from_iter(regs).unwrap();
    assert_eq!(
        Scheme::<ed25519::PublicKey, TestWotsSuite, ed25519::PrivateKey>::verifier(
            NS,
            EPOCH,
            full_horizon(),
            dup_map,
        )
        .unwrap_err(),
        Error::DuplicateRegistration
    );

    // 6. Mismatched local keys (validator 0's trees + validator 1's fallback key) -> InvalidLocalKeys.
    let good_regs: Vec<_> = ids
        .iter()
        .zip(&local_keys)
        .map(|(id, (nt, qt, ct, fb))| {
            (
                id.public_key(),
                Registration::<TestWotsSuite, ed25519::PublicKey> {
                    notarize: Some(nt.roots()),
                    quasi: Some(qt.roots()),
                    counter: Some(ct.roots()),
                    fallback: fb.public_key(),
                },
            )
        })
        .collect();
    let good_map = Map::try_from_iter(good_regs).unwrap();
    let mut iter = local_keys.into_iter();
    let (nt0, qt0, ct0, _fb0) = iter.next().unwrap();
    let (_nt1, _qt1, _ct1, fb1) = iter.next().unwrap();
    assert_eq!(
        Scheme::<ed25519::PublicKey, TestWotsSuite, ed25519::PrivateKey>::signer(
            NS,
            EPOCH,
            full_horizon(),
            good_map.clone(),
            Keys {
                notarize: Some(nt0),
                quasi: Some(qt0),
                counter: Some(ct0),
                fallback: fb1.clone(),
            },
        )
        .unwrap_err(),
        Error::InvalidLocalKeys
    );

    // 7. Duplicate Some(notarize), Some(quasi), and Some(counter) roots fail on BOTH verifier and
    // signer with DuplicateRegistration.
    for dup_kind in ["notarize", "quasi", "counter"] {
        let mut modified: Vec<_> = good_map
            .keys()
            .iter()
            .cloned()
            .zip(good_map.values().iter().cloned())
            .collect();
        match dup_kind {
            "notarize" => modified[1].1.notarize = modified[0].1.notarize.clone(),
            "quasi" => modified[1].1.quasi = modified[0].1.quasi.clone(),
            "counter" => modified[1].1.counter = modified[0].1.counter.clone(),
            _ => unreachable!(),
        }
        let dup_tier_map = Map::try_from_iter(modified).unwrap();
        assert_eq!(
            Scheme::<ed25519::PublicKey, TestWotsSuite, ed25519::PrivateKey>::verifier(
                NS,
                EPOCH,
                full_horizon(),
                dup_tier_map.clone(),
            )
            .unwrap_err(),
            Error::DuplicateRegistration,
            "verifier must reject duplicate {dup_kind} roots"
        );
        assert_eq!(
            Scheme::<ed25519::PublicKey, TestWotsSuite, ed25519::PrivateKey>::signer(
                NS,
                EPOCH,
                full_horizon(),
                dup_tier_map,
                Keys {
                    notarize: None,
                    quasi: None,
                    counter: None,
                    fallback: fb1.clone(),
                },
            )
            .unwrap_err(),
            Error::DuplicateRegistration,
            "signer must reject duplicate {dup_kind} roots"
        );
    }

    // 8. Prefix local trees below horizon/capacity fail with InvalidLocalKeys.
    let short_n = WotsEpochTree::<WotsCBlake3W16, NotarizeLayout>::build_prefix(
        [0x11; 32],
        [0x21; 16],
        NZUsize!(4),
        &Sequential,
    );
    let short_q = QuasiEpochTree::<QuasiBlake3Q16, QuasiLayout>::build_prefix(
        [0x12; 32],
        [0x22; 16],
        NZUsize!(8),
        &Sequential,
    );
    let short_c = WotsEpochTree::<WotsCBlake3W16, CounterLayout>::build_prefix(
        [0x13; 32],
        [0x23; 16],
        NZUsize!(1),
        &Sequential,
    );
    let mut prefix_entries: Vec<_> = good_map
        .keys()
        .iter()
        .cloned()
        .zip(good_map.values().iter().cloned())
        .collect();
    prefix_entries[1].1.notarize = Some(short_n.roots());
    prefix_entries[1].1.quasi = Some(short_q.roots());
    prefix_entries[1].1.counter = Some(short_c.roots());
    let prefix_map = Map::try_from_iter(prefix_entries).unwrap();
    assert_eq!(
        Scheme::<ed25519::PublicKey, TestWotsSuite, ed25519::PrivateKey>::signer(
            NS,
            EPOCH,
            full_horizon(),
            prefix_map.clone(),
            Keys {
                notarize: Some(short_n),
                quasi: None,
                counter: None,
                fallback: fb1.clone(),
            },
        )
        .unwrap_err(),
        Error::InvalidLocalKeys
    );
    assert_eq!(
        Scheme::<ed25519::PublicKey, TestWotsSuite, ed25519::PrivateKey>::signer(
            NS,
            EPOCH,
            full_horizon(),
            prefix_map.clone(),
            Keys {
                notarize: None,
                quasi: Some(short_q),
                counter: None,
                fallback: fb1.clone(),
            },
        )
        .unwrap_err(),
        Error::InvalidLocalKeys
    );
    assert_eq!(
        Scheme::<ed25519::PublicKey, TestWotsSuite, ed25519::PrivateKey>::signer(
            NS,
            EPOCH,
            full_horizon(),
            prefix_map,
            Keys {
                notarize: None,
                quasi: None,
                counter: Some(short_c),
                fallback: fb1,
            },
        )
        .unwrap_err(),
        Error::InvalidLocalKeys
    );
}

/// Checks view 0 rejection, empty-overflow and overlapping-signer Hybrid rejection, tampered
/// light checkpoint rejection, pooled mixed batches, shrink transitions, optimistic_assemble
/// error reporting, zero-root can_shrink_certificate, and saturating max_certificate_size bounds.
#[test]
fn negative_boundaries_pooled_batches_shrink_and_bounds() {
    let mut rng = TestRng::new(91);
    let h1 = ViewHorizon::new(NZU32!(4));
    // 4 validators (quorum = 3): validators 0, 1 have Tier-1 + Counter, validator 2 has Counter
    // only, validator 3 is fallback-only.
    let Fixture {
        schemes, verifier, ..
    } = fixture_with_registrations::<TestWotsSuite, ed25519::PrivateKey, _>(
        &mut rng,
        NS,
        EPOCH,
        h1,
        &[
            (true, true, true),
            (true, true, true),
            (false, false, true),
            (false, false, false),
        ],
    );
    let prover = verifier.prover(&Sequential).unwrap();
    let cp = prover.checkpoint();
    let light =
        LightVerifier::<ed25519::PublicKey, TestWotsSuite, ed25519::PublicKey>::new(NS, EPOCH, cp)
            .unwrap();

    // 1. View 0 rejected on sign, attest verification, and full/light certificate verification.
    let p0 = proposal(0);
    let s0 = Subject::Notarize { proposal: &p0 };
    assert!(schemes[0].sign_after(s0, 0).is_none());
    let p1 = proposal(1);
    let s1 = Subject::Notarize { proposal: &p1 };
    let v0 = schemes[0].sign_after(s1, 0).unwrap();
    let v1 = schemes[1].sign_after(s1, 0).unwrap();
    let v2 = schemes[2].sign_after(s1, 0).unwrap();
    let v3 = schemes[3].sign_after(s1, 0).unwrap();
    assert!(!verifier.verify_attestation(&mut rng, s0, &v0, &Sequential));

    let hybrid_notarize = verifier
        .assemble(non_empty![v0.clone(), v1.clone(), v2.clone()], &Sequential)
        .unwrap();
    assert!(matches!(hybrid_notarize, Certificate::HybridNotarize(_, _)));
    assert!(!verifier.verify_certificate(&mut rng, s0, &hybrid_notarize, &Sequential));
    let hybrid_notarize_light = prover.prove(hybrid_notarize.clone()).unwrap();
    assert!(!light.verify_certificate(&mut rng, s0, &hybrid_notarize_light, &Sequential));
    assert!(
        hybrid_notarize_light.encode_size()
            <= LightVerifier::<ed25519::PublicKey, TestWotsSuite, ed25519::PublicKey>::max_certificate_size(4)
    );

    // 2. HybridNotarize with empty overflow, empty wire Overflow, or cross-tier duplicate signer
    // is rejected everywhere without oversized bitmap allocations.
    let Certificate::HybridNotarize(ref n_part, _) = hybrid_notarize else {
        panic!("expected HybridNotarize");
    };
    let empty_overflow_hybrid = Certificate::HybridNotarize(
        n_part.clone(),
        crate::simplex::scheme::wots_c::fallback::Certificate {
            wots: None,
            fallback: None,
        },
    );
    assert!(!verifier.verify_certificate(&mut rng, s1, &empty_overflow_hybrid, &Sequential));
    assert!(prover.prove(empty_overflow_hybrid).is_none());

    // Empty wire Overflow ([2, 0, 0]) and quorum_three at u32::MAX fail closed with zero allocation.
    assert!(proof::quorum_three(NZU32!(u32::MAX), None, None, None).is_err());
    let empty_wire_overflow = <Scheme<
        ed25519::PublicKey,
        TestWotsSuite,
        ed25519::PrivateKey,
    > as Verifier>::Certificate::decode_cfg(
        Bytes::from_static(&[2u8, 0, 0]),
        &verifier.certificate_codec_config(),
    )
    .unwrap();
    assert!(!verifier.verify_certificate(&mut rng, s1, &empty_wire_overflow, &Sequential));
    assert!(prover.prove(empty_wire_overflow).is_none());

    // Cross-tier overlapping signer: n_part has valid Tier-1 votes from {0, 1}, and signer 0 also
    // contributes a valid Counter vote for the same subject s1. Summed counts reach quorum (2 + 1)
    // while distinct signers are only 2, so full and light verification must reject it.
    let dup_counter_att = schemes[0].counter.sign_after(s1, 0).unwrap();
    let dup_counter_cert = verifier
        .counter
        .assemble(non_empty![dup_counter_att], &Sequential)
        .unwrap();
    let dup_hybrid = Certificate::HybridNotarize(
        n_part.clone(),
        crate::simplex::scheme::wots_c::fallback::Certificate {
            wots: Some(dup_counter_cert),
            fallback: None,
        },
    );
    assert!(!verifier.verify_certificate(&mut rng, s1, &dup_hybrid, &Sequential));
    let dup_hybrid_light = prover.prove(dup_hybrid).unwrap();
    assert!(!light.verify_certificate(&mut rng, s1, &dup_hybrid_light, &Sequential));

    // Raw assemble rejects mixed-slot and out-of-horizon aligned Notarize votes while keeping
    // mixed-slot Counter votes valid.
    let p_other = proposal(2);
    let s_other = Subject::Notarize { proposal: &p_other };
    let v1_slot1 = schemes[1].sign_after(s_other, 0).unwrap();
    assert_eq!(
        verifier
            .assemble(non_empty![v0.clone(), v1_slot1, v2.clone()], &Sequential)
            .unwrap_err(),
        AssemblyError::RecoveryFailed
    );
    let Proof::Notarize(mut ooh_vote) = v0.signature.get().unwrap().clone() else {
        panic!("expected Tier-1 Notarize vote");
    };
    ooh_vote.slot = h1.get();
    let ooh_att = Attestation::<Scheme<ed25519::PublicKey, TestWotsSuite, ed25519::PrivateKey>> {
        signer: v0.signer,
        signature: Proof::Notarize(ooh_vote).into(),
    };
    assert_eq!(
        verifier
            .assemble(non_empty![ooh_att, v1.clone(), v2.clone()], &Sequential)
            .unwrap_err(),
        AssemblyError::MalformedSignature(v0.signer)
    );
    // Mixed-slot Counter votes (signer 0 at slot 1, signer 1 at slot 0, signer 2 at slot 1) assemble.
    let c0_slot1 = schemes[0].sign_after(timeout(5), 0).unwrap();
    let c1_slot0 = schemes[1].sign_after(timeout(5), 0).unwrap();
    let c2_slot1 = schemes[2].sign_after(timeout(5), 0).unwrap();
    assert!(matches!(
        verifier
            .assemble(non_empty![c0_slot1, c1_slot0, c2_slot1], &Sequential)
            .unwrap(),
        Certificate::Overflow(_)
    ));

    // Tampered checkpoint roster digest rejects FallbackProof light certificates.
    let mut bad_cp = cp;
    let mut raw = [0u8; 32];
    raw.copy_from_slice(bad_cp.roster.as_ref());
    raw[0] ^= 0xff;
    bad_cp.roster = commonware_cryptography::blake3::Digest::from(raw);
    let bad_light = LightVerifier::<ed25519::PublicKey, TestWotsSuite, ed25519::PublicKey>::new(
        NS, EPOCH, bad_cp,
    )
    .unwrap();
    let fb_hybrid = verifier
        .assemble(non_empty![v0.clone(), v1.clone(), v3.clone()], &Sequential)
        .unwrap();
    let fb_hybrid_light = prover.prove(fb_hybrid.clone()).unwrap();
    assert!(light.verify_certificate(&mut rng, s1, &fb_hybrid_light, &Sequential));
    assert!(!bad_light.verify_certificate(&mut rng, s1, &fb_hybrid_light, &Sequential));

    // 3. Pooled verify_certificates isolates valid and invalid certificates on full and light.
    let p2 = proposal(2);
    let s2 = Subject::Notarize { proposal: &p2 };
    let t1 = timeout(1);
    let q_votes: Vec<_> = schemes[..3]
        .iter()
        .map(|s| s.sign_after(t1, 0).unwrap())
        .collect();
    let hybrid_quasi = verifier
        .assemble(non_empty![@q_votes], &Sequential)
        .unwrap();
    assert!(matches!(hybrid_quasi, Certificate::HybridQuasi(_, _)));
    let hybrid_quasi_light = prover.prove(hybrid_quasi.clone()).unwrap();

    // Wrong-slot HybridNotarize: valid at view 1, verified against view 2 -> false.
    let full_results = verifier.verify_certificates(
        &mut rng,
        &[
            (s1, &hybrid_notarize),
            (s2, &hybrid_notarize),
            (t1, &hybrid_quasi),
            (s1, &fb_hybrid),
        ],
        &Sequential,
    );
    assert_eq!(full_results, vec![true, false, true, true]);
    let light_results = light.verify_certificates(
        &mut rng,
        &[
            (s1, &hybrid_notarize_light),
            (s2, &hybrid_notarize_light),
            (t1, &hybrid_quasi_light),
            (s1, &fb_hybrid_light),
        ],
        &Sequential,
    );
    assert_eq!(light_results, vec![true, false, true, true]);

    // 4. optimistic_assemble Err preserves results across all pending votes including fallback.
    let bad_v0 = Attestation {
        signer: v0.signer,
        signature: schemes[0].sign_after(s2, 0).unwrap().signature,
    };
    let opt_err = verifier
        .optimistic_assemble(
            &mut rng,
            s1,
            vec![bad_v0, v3.clone()],
            [&v1, &v2],
            &Sequential,
        )
        .unwrap_err();
    assert_eq!(opt_err.invalid, vec![v0.signer]);
    assert_eq!(opt_err.verified.len(), 1);
    assert_eq!(opt_err.verified[0].signer, v3.signer);

    // 5. Shrink transitions: Hybrid(Tier-1 + Fallback) -> Hybrid(Tier-1 + Counter), and pure
    // Counter Overflow past H1 is a no-op. Zero-root committee can_shrink_certificate is false
    // for exact-quorum pure fallback.
    let (shrunk_fb, invalid) =
        verifier.shrink_certificate(&mut rng, s1, fb_hybrid, vec![v2], empty(), &Sequential);
    assert!(invalid.is_empty());
    let Certificate::HybridNotarize(_, ref shrunk_o) = shrunk_fb else {
        panic!("expected HybridNotarize");
    };
    assert!(shrunk_o.wots.is_some());
    assert!(shrunk_o.fallback.is_none());
    assert!(verifier.verify_certificate(&mut rng, s1, &shrunk_fb, &Sequential));

    // Past H1 (view 5 > 4): exact-quorum pure Counter Overflow does not shrink.
    let s5 = timeout(5);
    let c5_votes: Vec<_> = schemes[..3]
        .iter()
        .map(|s| s.sign_after(s5, 0).unwrap())
        .collect();
    let counter_cert = verifier
        .assemble(non_empty![@c5_votes], &Sequential)
        .unwrap();
    assert!(!verifier.can_shrink_certificate(s5, &counter_cert));
    let (after_noop, inv_noop) = verifier.shrink_certificate(
        &mut rng,
        s5,
        counter_cert.clone(),
        empty(),
        empty(),
        &Sequential,
    );
    assert!(inv_noop.is_empty());
    assert_eq!(after_noop, counter_cert);

    // Zero one-time roots: exact-quorum pure fallback cannot shrink.
    let zero_fx = fixture_with_registrations::<TestWotsSuite, ed25519::PrivateKey, _>(
        &mut rng,
        NS,
        EPOCH,
        h1,
        &[(false, false, false); 4],
    );
    let z_votes: Vec<_> = zero_fx.schemes[..3]
        .iter()
        .map(|s| s.sign_after(s1, 0).unwrap())
        .collect();
    let z_cert = zero_fx
        .verifier
        .assemble(non_empty![@z_votes], &Sequential)
        .unwrap();
    assert!(!zero_fx.verifier.can_shrink_certificate(s1, &z_cert));

    // 6. Static max_certificate_size and Notarization::max_encode_size saturate without overflow.
    assert!(SlhScheme::max_certificate_size(u32::MAX) > 0);
    assert!(
        LightVerifier::<
            ed25519::PublicKey,
            SlhSuite,
            commonware_cryptography_slh_dsa::PublicKey<SlhDsaSha2_128s>,
        >::max_certificate_size(u32::MAX)
            > 0
    );
    assert!(Notarization::<SlhScheme, Hash>::max_encode_size(u32::MAX) > 0);
    assert!(
        crate::simplex::scheme::wots_c::fallback::Scheme::<
            ed25519::PublicKey,
            WotsCBlake3W16,
            TreeLayout<2, 3>,
            SlhPrivateKey<SlhDsaSha2_128s>,
        >::max_certificate_size(u32::MAX)
            > 0
    );
    assert!(
        crate::simplex::scheme::wots_c::fallback::LightVerifier::<
            ed25519::PublicKey,
            WotsCBlake3W16,
            TreeLayout<2, 3>,
            commonware_cryptography_slh_dsa::PublicKey<SlhDsaSha2_128s>,
        >::max_certificate_size(u32::MAX)
            > 0
    );
}

/// Checks that non-attributable QUASI schemes suppress per-vote activity and fault proofs in
/// AttributableReporter while still forwarding certificates.
#[test]
fn non_attributable_scheme_filters_votes_and_passes_certificates_in_reporter() {
    assert!(!Scheme::<
        ed25519::PublicKey,
        TestWotsSuite,
        ed25519::PrivateKey,
    >::is_attributable());
    assert!(!Scheme::<
        ed25519::PublicKey,
        TestSugarSuite,
        ed25519::PrivateKey,
    >::is_attributable());

    let mut rng = TestRng::new(66);
    let Fixture {
        schemes, verifier, ..
    } = fixture::<TestWotsSuite, ed25519::PrivateKey, _>(&mut rng, NS, EPOCH, full_horizon(), 4);

    let collector = Collector::default();
    let mut reporter = AttributableReporter::new(
        TestRng::new(67),
        verifier.clone(),
        collector.clone(),
        Sequential,
        true,
    );

    let p1 = proposal(1);
    let votes: Vec<_> = schemes
        .iter()
        .map(|s| Notarize::sign(s, p1.clone()).unwrap())
        .collect();
    let cert = Notarization::from_notarizes(&verifier, non_empty![@&votes], &Sequential).unwrap();
    let mut alt_vote = votes[0].clone();
    alt_vote.proposal = Proposal::new(p1.round, p1.parent, Hash::from([0xee; 32]));
    let conflict = ConflictingNotarize::new(votes[0].clone(), alt_vote);

    reporter.report(Activity::Notarize(votes[0].clone()));
    reporter.report(Activity::ConflictingNotarize(conflict));
    reporter.report(Activity::Notarization(cert));
    assert_eq!(*collector.0.lock(), vec!["notarization"]);
}

/// Checks lazy enum framing across all four Proof tags with SLH-DSA fallback and verifies that
/// unknown enum tags are rejected by both peek_size and decode.
#[test]
fn lazy_framing_slh_dsa_fallback_and_unknown_tag_rejection() {
    assert_eq!(SlhProof::MAX_ENCODE_SIZE, 1 + 7_856);

    let mut rng = TestRng::new(77);
    let horizon = ViewHorizon::new(NZU32!(4));
    let Fixture {
        schemes, verifier, ..
    } = fixture::<SlhSuite, SlhPrivateKey<SlhDsaSha2_128s>, _>(&mut rng, NS, EPOCH, horizon, 5);

    let notarize_sample = schemes[0]
        .sign_after(
            Subject::Notarize {
                proposal: &proposal(1),
            },
            0,
        )
        .unwrap()
        .signature
        .get()
        .unwrap()
        .clone();
    let quasi_sample = schemes[0]
        .sign_after(timeout(1), 0)
        .unwrap()
        .signature
        .get()
        .unwrap()
        .clone();
    let counter_sample = schemes[0]
        .sign_after(timeout(5), 0)
        .unwrap()
        .signature
        .get()
        .unwrap()
        .clone();
    // Exhaust the remaining counter slots so subsequent overflow votes use SLH-DSA fallback.
    while schemes[0].next_counter_slot().unwrap() < 4 {
        let _ = schemes[0].sign_after(timeout(6), 0).unwrap();
    }
    let fallback_sample = schemes[0]
        .sign_after(timeout(20), 0)
        .unwrap()
        .signature
        .get()
        .unwrap()
        .clone();
    assert!(matches!(fallback_sample, Proof::Fallback(_)));

    let samples = [
        notarize_sample,
        quasi_sample,
        counter_sample,
        fallback_sample,
    ];
    for proof in &samples {
        let encoded = proof.encode();
        assert_eq!(
            SlhProof::peek_size(&encoded.clone(), &()).unwrap(),
            encoded.len()
        );
        assert_eq!(SlhProof::decode(encoded).unwrap(), *proof);
    }

    // Unknown enum tag 4 is rejected by both peek_size and decode.
    let bad = Bytes::from_static(&[4u8; 32]);
    assert!(matches!(
        SlhProof::peek_size(&bad, &()),
        Err(CodecError::InvalidEnum(4))
    ));
    assert!(matches!(
        SlhProof::decode(bad),
        Err(CodecError::InvalidEnum(4))
    ));

    // Also verify Vote<SlhScheme, Hash> roundtrip on SLH-DSA fallback.
    let v = Nullify::sign::<Hash>(&schemes[0], Round::new(EPOCH, View::new(20))).unwrap();
    let vote: Vote<SlhScheme, Hash> = Vote::Nullify(v.clone());
    let decoded = Vote::<SlhScheme, Hash>::decode(vote.encode()).unwrap();
    assert_eq!(decoded.encode(), vote.encode());
    assert!(v.verify::<_, Hash>(&mut rng, &verifier, &Sequential));
}

/// Checks exact happy-path full and light certificate sizes for large n = 100 WotsSuite and
/// n = 96 SugarSuite committees, plus soundness config checks at n = 63 and n = 62.
#[test]
fn slot_major_large_committees_end_to_end_and_exact_sizes() {
    // 1. WotsSuite at n = 100 (n = 3f + 1): W512 Notarize + Q1 Fin/Null + W512 Counter.
    type Wots100 = WotsSuite<
        WotsCBlake3W512,
        TreeLayout<4096, 0>,
        QuasiBlake3Q1,
        TreeLayout<8192, 0>,
        WotsCBlake3W512,
        TreeLayout<4, 1>,
    >;
    let mut rng = TestRng::new(88);
    let h1 = ViewHorizon::new(NZU32!(2));
    let wots_fix = fixture::<Wots100, ed25519::PrivateKey, _>(&mut rng, NS, EPOCH, h1, 100);
    let wots_prover = wots_fix.verifier.prover(&Sequential).unwrap();
    let wots_cp = wots_prover.checkpoint();
    assert_eq!(wots_cp.encode().len(), 136);
    let wots_lv =
        LightVerifier::<ed25519::PublicKey, Wots100, ed25519::PublicKey>::new(NS, EPOCH, wots_cp)
            .unwrap();

    let p1 = proposal(1);
    let n_atts: Vec<_> = wots_fix.schemes[..67]
        .iter()
        .map(|s| {
            s.sign_after(Subject::Notarize { proposal: &p1 }, 0)
                .unwrap()
        })
        .collect();
    let n_cert = wots_fix
        .verifier
        .assemble(non_empty![@n_atts], &Sequential)
        .unwrap();
    assert_eq!(n_cert.encode().len(), 1 + 21 + 67 * 244); // 16,370 B
    let n_light = wots_prover.prove(n_cert).unwrap();
    assert_eq!(n_light.encode().len(), 1 + 21 + 67 * 244 + 3_762); // 20,132 B
    assert!(wots_lv.verify_certificate(
        &mut rng,
        Subject::Notarize { proposal: &p1 },
        &n_light,
        &Sequential
    ));

    let f_atts: Vec<_> = wots_fix.schemes[..67]
        .iter()
        .map(|s| {
            s.sign_after(Subject::Finalize { proposal: &p1 }, 0)
                .unwrap()
        })
        .collect();
    let f_cert = wots_fix
        .verifier
        .assemble(non_empty![@f_atts], &Sequential)
        .unwrap();
    assert_eq!(f_cert.encode().len(), 1 + 21 + 67 * 36); // 2,434 B
    let f_light = wots_prover.prove(f_cert).unwrap();
    assert_eq!(f_light.encode().len(), 1 + 21 + 67 * 36 + 3_794); // 6,228 B (13 upper chunk siblings)
    assert!(wots_lv.verify_certificate(
        &mut rng,
        Subject::Finalize { proposal: &p1 },
        &f_light,
        &Sequential
    ));

    // 2. SugarSuite at n = 96 (g = 3): S3W1024 Notarize + Q1 Fin/Null + W512 Counter.
    type Sugar96 = SugarSuite<
        SugarBlake3S3W1024,
        TreeLayout<4096, 0>,
        QuasiBlake3Q1,
        TreeLayout<8192, 0>,
        WotsCBlake3W512,
        TreeLayout<4, 1>,
    >;
    let sugar_fix = fixture::<Sugar96, ed25519::PrivateKey, _>(&mut rng, NS, EPOCH, h1, 96);
    let sugar_prover = sugar_fix.verifier.prover(&Sequential).unwrap();
    let sugar_lv = LightVerifier::<ed25519::PublicKey, Sugar96, ed25519::PublicKey>::new(
        NS,
        EPOCH,
        sugar_prover.checkpoint(),
    )
    .unwrap();

    let s_atts: Vec<_> = sugar_fix.schemes[..65]
        .iter()
        .map(|s| {
            s.sign_after(Subject::Notarize { proposal: &p1 }, 0)
                .unwrap()
        })
        .collect();
    let s_cert = sugar_fix
        .verifier
        .assemble(non_empty![@s_atts], &Sequential)
        .unwrap();
    assert_eq!(s_cert.encode().len(), 1 + 20 + 65 * 148); // 9,641 B
    let s_light = sugar_prover.prove(s_cert).unwrap();
    assert_eq!(s_light.encode().len(), 1 + 20 + 65 * 148 + 3_698); // 13,339 B
    assert!(sugar_lv.verify_certificate(
        &mut rng,
        Subject::Notarize { proposal: &p1 },
        &s_light,
        &Sequential
    ));

    // 3. SugarSuite at n = 63 (g = 3) and n = 62 (g = 2).
    type Sugar63 = SugarSuite<
        SugarBlake3S3W1024,
        TreeLayout<4096, 0>,
        QuasiBlake3Q2,
        TreeLayout<8192, 0>,
        WotsCBlake3W512,
        TreeLayout<4, 1>,
    >;
    assert!(check_config::<Sugar63>(NZU32!(63), h1).is_ok());
    assert!(
        check_config::<
            SugarSuite<
                SugarBlake3S2W1024,
                TreeLayout<4096, 0>,
                QuasiBlake3Q2,
                TreeLayout<8192, 0>,
                WotsCBlake3W512,
                TreeLayout<4, 1>,
            >,
        >(NZU32!(62), h1)
        .is_ok()
    );
}

#[cfg(feature = "arbitrary")]
mod conformance {
    use super::*;
    use commonware_codec::conformance::CodecConformance;
    use commonware_cryptography_quasi::consensus::VoteSignature as QuasiVoteSignature;
    use commonware_cryptography_wots_c::consensus::VoteSignature as WotsVoteSignature;

    type WotsVote = WotsVoteSignature<WotsCBlake3W16, TreeLayout<4, 0>>;
    type SugarVote = QuasiVoteSignature<SugarBlake3S3W1024, TreeLayout<4, 0>>;
    type QuasiVote = QuasiVoteSignature<QuasiBlake3Q1, TreeLayout<8, 0>>;
    type CounterVote = WotsVoteSignature<WotsCBlake3W16, TreeLayout<2, 1>>;

    type WotsConfSuite = WotsSuite<
        WotsCBlake3W16,
        TreeLayout<4, 0>,
        QuasiBlake3Q1,
        TreeLayout<8, 0>,
        WotsCBlake3W16,
        TreeLayout<2, 1>,
    >;
    type SugarConfSuite = SugarSuite<
        SugarBlake3S3W1024,
        TreeLayout<4, 0>,
        QuasiBlake3Q1,
        TreeLayout<8, 0>,
        WotsCBlake3W16,
        TreeLayout<2, 1>,
    >;

    type WotsScheme = Scheme<ed25519::PublicKey, WotsConfSuite, ed25519::PrivateKey>;
    type SugarScheme = Scheme<ed25519::PublicKey, SugarConfSuite, ed25519::PrivateKey>;
    type WotsLightCert =
        light::LightCertificate<ed25519::PublicKey, WotsConfSuite, ed25519::PublicKey>;
    type SugarLightCert =
        light::LightCertificate<ed25519::PublicKey, SugarConfSuite, ed25519::PublicKey>;

    commonware_conformance::conformance_tests! {
        CodecConformance<ViewHorizon>,
        CodecConformance<Checkpoint<Hash>>,
        CodecConformance<Proof<WotsVote, QuasiVote, CounterVote, ed25519::Signature>>,
        CodecConformance<Proof<SugarVote, QuasiVote, CounterVote, ed25519::Signature>>,
        CodecConformance<<WotsScheme as Verifier>::Certificate>,
        CodecConformance<<SugarScheme as Verifier>::Certificate>,
        CodecConformance<WotsLightCert>,
        CodecConformance<SugarLightCert>,
    }
}
