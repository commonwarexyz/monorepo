use super::*;
use crate::{
    Reporter,
    simplex::{
        scheme::{Namespace, reporter::AttributableReporter},
        types::{
            Activity, ConflictingNotarize, Finalization, Finalize, Notarization, Notarize,
            Nullification, Nullify, Proposal, Subject, Vote,
        },
    },
    types::{Round, View},
};
use bytes::Bytes;
use commonware_actor::Feedback;
use commonware_codec::{DecodeExt, Encode, EncodeSize, Error, MaxEncodeSize};
use commonware_cryptography::{
    Blake3, Digest, Hasher, Sha3_256, Sha256, Signer as _, Verifier as _,
    certificate::{
        AssemblyError, Attestation, Attester, StatefulSigner as _, Verifier, mocks::Fixture,
    },
    ed25519,
    sha256::Digest as Hash,
};
use commonware_cryptography_quasi::{
    QuasiBlake3Q0, QuasiBlake3Q1, QuasiBlake3Q2, QuasiBlake3Q16, QuasiSha3Q16, QuasiSha256Q16,
    TreeLayout as QuasiTreeLayout,
    consensus::{
        EpochTree as QuasiEpochTree, LightClientVerifier as QuasiLightClientVerifier,
        SlotSigner as QuasiSlotSigner,
    },
    sugar::{
        SugarBlake3S2W1024Compact, SugarBlake3S3W512Unstretched, SugarBlake3S3W1024,
        SugarSha3S3W512Unstretched, SugarSha256S3W512Unstretched,
    },
};
use commonware_cryptography_slh_dsa::{PrivateKey, SlhDsaSha2_128s};
use commonware_parallel::Sequential;
use commonware_utils::{N3f1, TestRng, non_empty, test_rng};
use core::{marker::PhantomData, num::NonZeroU32};
use rand_core::Rng as _;
use rstest::rstest;
use std::sync::{Arc, Mutex};

type SugarLayout = QuasiTreeLayout<8, 0>;
type QuasiLayout = QuasiTreeLayout<16, 0>;
type TestScheme = Scheme<
    ed25519::PublicKey,
    SugarBlake3S3W512Unstretched,
    SugarLayout,
    QuasiBlake3Q16,
    QuasiLayout,
    ed25519::PrivateKey,
>;
type Light = LightVerifier<
    ed25519::PublicKey,
    SugarBlake3S3W512Unstretched,
    SugarLayout,
    QuasiBlake3Q16,
    QuasiLayout,
    ed25519::PublicKey,
>;

const EPOCH: Epoch = Epoch::new(7);
const NS: &[u8] = b"simplex-quasi-test";

fn committee() -> Fixture<TestScheme> {
    // n = 6 gives N3f1 overlap g = 6 - 3*1 = 3.
    fixture(&mut TestRng::new(41), NS, EPOCH, 6)
}

fn timeout(view: u64) -> Subject<'static, Hash> {
    Subject::Nullify {
        round: Round::new(EPOCH, View::new(view)),
    }
}

fn proposal(view: u64) -> Proposal<Hash> {
    Proposal::new(
        Round::new(EPOCH, View::new(view)),
        View::new(view - 1),
        Hash([1; 32]),
    )
}

#[rstest]
#[case::blake3(PhantomData::<(SugarBlake3S3W512Unstretched, QuasiBlake3Q16, Blake3)>)]
#[case::sha256(PhantomData::<(SugarSha256S3W512Unstretched, QuasiSha256Q16, Sha256)>)]
#[case::sha3(PhantomData::<(SugarSha3S3W512Unstretched, QuasiSha3Q16, Sha3_256)>)]
fn namespaces_and_checkpoint_match_selected_hash<
    S: SugarVariant,
    Q: QuasiVariant<Digest = S::Digest>,
    H: Hasher<Digest = S::Digest>,
>(
    #[case] _suite: PhantomData<(S, Q, H)>,
) {
    type ES = QuasiTreeLayout<2, 0>;
    type EQ = QuasiTreeLayout<4, 0>;
    let mut rng = test_rng();
    // n = 6 (quorum = 5, g = 3).
    let Fixture {
        schemes, verifier, ..
    } = fixture::<S, ES, Q, EQ, ed25519::PrivateKey, _>(&mut rng, NS, EPOCH, 6);
    let roster = verifier.fallback.roster();
    let prover = verifier.prover(&Sequential).unwrap();
    let cp = prover.checkpoint();
    assert_eq!(cp.roster, H::hash(&[ROSTER_DOMAIN, &roster.encode()]));

    let derive = |domain: &[u8]| {
        H::hash(&[
            domain,
            &EPOCH.get().to_be_bytes(),
            &sugar::parameters::<S, ES>(),
            &quasi_consensus::parameters::<Q, EQ>(),
            &cp.roster,
            NS,
        ])
    };
    let sugar_ns = derive(SUGAR_DOMAIN);
    let quasi_ns = derive(QUASI_DOMAIN);
    let fallback_ns = derive(FALLBACK_DOMAIN);

    // Notarize(2) -> Sugar-QUASI slot 1.
    let prop2 = proposal(2);
    let notarize_subj = Subject::Notarize { proposal: &prop2 };
    let n_votes: Vec<_> = schemes[..5]
        .iter()
        .map(|s| s.sign_after(notarize_subj, 0).unwrap())
        .collect();
    let n_cert = verifier
        .assemble(non_empty![@n_votes], &Sequential)
        .unwrap();
    let Certificate::Sugar(sugar_light) = prover.prove(n_cert).unwrap() else {
        panic!("in-horizon notarization must produce Sugar-QUASI light certificate");
    };
    let sugar_lv =
        QuorumLightVerifier::<ed25519::PublicKey, S, ES>::new(&sugar_ns, cp.sugar).unwrap();
    assert!(sugar_lv.verify_certificate(&mut rng, notarize_subj, &sugar_light, &Sequential));

    // Finalize(2) -> Deterministic QUASI even slot 2.
    let fin_subj = Subject::Finalize { proposal: &prop2 };
    let f_votes: Vec<_> = schemes[..5]
        .iter()
        .map(|s| s.sign_after(fin_subj, 0).unwrap())
        .collect();
    let f_cert = verifier
        .assemble(non_empty![@f_votes], &Sequential)
        .unwrap();
    let Certificate::Quasi(quasi_light) = prover.prove(f_cert).unwrap() else {
        panic!("in-horizon finalization must produce Deterministic QUASI light certificate");
    };
    let quasi_lv =
        QuorumLightVerifier::<ed25519::PublicKey, Q, EQ>::new(&quasi_ns, cp.quasi).unwrap();
    assert!(quasi_lv.verify_certificate(&mut rng, fin_subj, &quasi_light, &Sequential));

    // Nullify(3) -> fallback beyond horizon (ES::SLOTS = 2).
    let fb_vote = schemes[0].sign_after(timeout(3), 0).unwrap();
    let Proof::Fallback(sig) = fb_vote.signature.get().unwrap() else {
        panic!("view 3 must use fallback");
    };
    let round = Round::new(EPOCH, View::new(3)).encode();
    let key = &roster.values()[0];
    assert!(key.verify(&Namespace::new(&fallback_ns).nullify, &round, sig));
    assert!(!key.verify(&Namespace::new(&sugar_ns).nullify, &round, sig));
    assert!(!key.verify(&Namespace::new(&quasi_ns).nullify, &round, sig));
}

#[test]
fn per_role_slots_mutual_exclusion_salt_isolation_and_crash_replay() {
    let Fixture {
        schemes, verifier, ..
    } = committee();
    let voter = &schemes[0];
    let clone = voter.clone();
    let mut rng = test_rng();

    // View 8 (last in-horizon view): Notarize -> Sugar slot 7, Finalize -> QUASI slot 14, Nullify -> QUASI slot 15.
    let p8 = proposal(8);
    let notarize8 = Subject::Notarize { proposal: &p8 };
    let finalize8 = Subject::Finalize { proposal: &p8 };
    let nullify8 = timeout(8);

    // Signing Notarize(8) spends Sugar slot 7 and leaves QUASI slots 14 and 15 available.
    let n_att = voter.sign_after(notarize8, 0).unwrap();
    assert!(matches!(n_att.signature.get(), Some(Proof::Sugar(s)) if s.slot == 7));
    assert!(clone.sign_after(notarize8, 0).is_none());
    assert!(verifier.verify_attestation(&mut rng, notarize8, &n_att, &Sequential));

    // Signing Finalize(8) spends QUASI slot 14 and atomically excludes Nullify(8) at slot 15 across clones.
    let f_att = voter.sign_after(finalize8, 0).unwrap();
    assert!(matches!(f_att.signature.get(), Some(Proof::Quasi(s)) if s.slot == 14));
    assert!(clone.sign_after(finalize8, 0).is_none());
    assert!(clone.sign_after(nullify8, 0).is_none());
    assert!(verifier.verify_attestation(&mut rng, finalize8, &f_att, &Sequential));

    // Signing Nullify(5) spends QUASI slot 9 and excludes Finalize(5) at slot 8, while keeping
    // Notarize(5) at Sugar slot 4 isolated in its separate tree with its secret salt untouched.
    let p5 = proposal(5);
    let nu5 = voter.sign_after(timeout(5), 0).unwrap();
    assert!(matches!(nu5.signature.get(), Some(Proof::Quasi(s)) if s.slot == 9));
    assert!(
        clone
            .sign_after(Subject::Finalize { proposal: &p5 }, 0)
            .is_none()
    );
    let n5 = voter
        .sign_after(Subject::Notarize { proposal: &p5 }, 0)
        .unwrap();
    assert!(matches!(n5.signature.get(), Some(Proof::Sugar(s)) if s.slot == 4));
    assert!(verifier.verify_attestation(
        &mut rng,
        Subject::Notarize { proposal: &p5 },
        &n5,
        &Sequential
    ));

    // Crash/journal replay into a fresh instance restores both Sugar and paired QUASI exclusions.
    let restarted = committee().schemes.remove(0);
    assert_eq!(restarted.apply_signature(&n_att.signature), None);
    assert_eq!(restarted.apply_signature(&f_att.signature), None);
    assert_eq!(restarted.apply_signature(&nu5.signature), None);
    // Duplicate replay is idempotent.
    assert_eq!(restarted.apply_signature(&f_att.signature), None);

    assert!(restarted.sign_after(notarize8, 0).is_none());
    assert!(restarted.sign_after(finalize8, 0).is_none());
    assert!(restarted.sign_after(nullify8, 0).is_none());
    assert!(restarted.sign_after(timeout(5), 0).is_none());
    assert!(
        restarted
            .sign_after(Subject::Finalize { proposal: &p5 }, 0)
            .is_none()
    );

    // Unspent Sugar slots and fallback views remain available after replay.
    let n5_re = restarted
        .sign_after(Subject::Notarize { proposal: &p5 }, 0)
        .unwrap();
    assert!(matches!(n5_re.signature.get(), Some(Proof::Sugar(s)) if s.slot == 4));
    let fb9 = restarted.sign_after(timeout(9), 0).unwrap();
    assert!(matches!(fb9.signature.get(), Some(Proof::Fallback(_))));
    assert!(verifier.verify_attestation(&mut rng, timeout(9), &fb9, &Sequential));

    // View 0, wrong epoch, and verifier signing are rejected.
    assert!(voter.sign_after(timeout(0), 0).is_none());
    assert!(
        voter
            .sign_after::<Hash>(
                Subject::Nullify {
                    round: Round::new(EPOCH.next(), View::new(1)),
                },
                0,
            )
            .is_none()
    );
    assert!(verifier.sign_after(timeout(1), 0).is_none());
}

#[test]
fn cross_role_cross_slot_and_cross_scheme_forgeries_rejected() {
    let Fixture {
        schemes, verifier, ..
    } = committee();
    let prover = verifier.prover(&Sequential).unwrap();
    let light = Light::new(NS, EPOCH, prover.checkpoint()).unwrap();
    let mut rng = test_rng();

    let p3 = proposal(3);
    let notarize3 = Subject::Notarize { proposal: &p3 };
    let finalize3 = Subject::Finalize { proposal: &p3 };
    let nullify3 = timeout(3);
    let fallback9 = timeout(9);

    let build_cert = |subj: Subject<'_, Hash>| {
        let votes: Vec<_> = schemes[..5]
            .iter()
            .map(|s| s.sign_after(subj, 0).unwrap())
            .collect();
        (
            votes.clone(),
            verifier.assemble(non_empty![@votes], &Sequential).unwrap(),
        )
    };

    let (n_votes, n_cert) = build_cert(notarize3);
    let (f_votes, f_cert) = build_cert(finalize3);
    let (fb_votes, fb_cert) = build_cert(fallback9);

    // Valid batch succeeds and mismatched subjects fail.
    let batch = [
        (notarize3, &n_cert),
        (finalize3, &f_cert),
        (fallback9, &fb_cert),
        (finalize3, &n_cert),
        (nullify3, &f_cert),
        (notarize3, &f_cert),
        (notarize3, &fb_cert),
        (fallback9, &f_cert),
    ];
    assert_eq!(
        verifier.verify_certificates(&mut rng, &batch, &Sequential),
        [true, true, true, false, false, false, false, false]
    );

    // Same strict routing holds for LightVerifier in batch and single verification.
    let n_lc = prover.prove(n_cert).unwrap();
    let f_lc = prover.prove(f_cert).unwrap();
    let fb_lc = prover.prove(fb_cert).unwrap();
    let lc_batch = [
        (notarize3, &n_lc),
        (finalize3, &f_lc),
        (fallback9, &fb_lc),
        (nullify3, &f_lc),
        (finalize3, &n_lc),
        (fallback9, &n_lc),
        (notarize3, &fb_lc),
    ];
    assert_eq!(
        light.verify_certificates(&mut rng, &lc_batch, &Sequential),
        [true, true, true, false, false, false, false]
    );

    // Cannot verify a Sugar-QUASI Notarize(3) signed at unrelated slot 1 instead of slot 2.
    let wrong_sugar_atts: Vec<_> = schemes[..5]
        .iter()
        .map(|s| {
            let mut sq = s.sugar_signer.as_ref().unwrap().lock();
            let sig = sq.sign(1, notarize3).unwrap();
            Attestation::<TestScheme> {
                signer: sq.index(),
                signature: Proof::Sugar(sig).into(),
            }
        })
        .collect();
    for att in &wrong_sugar_atts {
        assert!(!verifier.verify_attestation(&mut rng, notarize3, att, &Sequential));
    }
    let wrong_sugar_cert = verifier
        .assemble(non_empty![@wrong_sugar_atts], &Sequential)
        .unwrap();
    assert!(!verifier.verify_certificate(&mut rng, notarize3, &wrong_sugar_cert, &Sequential));
    let wrong_sugar_lc = prover.prove(wrong_sugar_cert).unwrap();
    assert!(!light.verify_certificate(&mut rng, notarize3, &wrong_sugar_lc, &Sequential));

    // Cannot verify a QUASI Finalize(3) signed at unrelated even slot 2 instead of slot 4.
    let wrong_quasi_atts: Vec<_> = schemes[..5]
        .iter()
        .map(|s| {
            let mut q = s.quasi_signer.as_ref().unwrap().lock();
            let sig = q.sign(2, finalize3).unwrap();
            Attestation::<TestScheme> {
                signer: q.index(),
                signature: Proof::Quasi(sig).into(),
            }
        })
        .collect();
    for att in &wrong_quasi_atts {
        assert!(!verifier.verify_attestation(&mut rng, finalize3, att, &Sequential));
    }
    let wrong_quasi_cert = verifier
        .assemble(non_empty![@wrong_quasi_atts], &Sequential)
        .unwrap();
    assert!(!verifier.verify_certificate(&mut rng, finalize3, &wrong_quasi_cert, &Sequential));
    let wrong_quasi_lc = prover.prove(wrong_quasi_cert).unwrap();
    assert!(!light.verify_certificate(&mut rng, finalize3, &wrong_quasi_lc, &Sequential));

    // Mixing scheme variants inside assemble must fail.
    let mixed = vec![
        n_votes[0].clone(),
        f_votes[1].clone(),
        fb_votes[2].clone(),
        n_votes[3].clone(),
        n_votes[4].clone(),
    ];
    assert!(matches!(
        verifier.assemble(non_empty![@mixed], &Sequential),
        Err(AssemblyError::MalformedSignature(_))
    ));

    // Tampered checkpoint roster digest invalidates all three schemes via derived namespaces.
    let mut bad_cp = prover.checkpoint();
    bad_cp.roster = Digest::EMPTY;
    let bad_light = Light::new(NS, EPOCH, bad_cp).unwrap();
    assert!(!bad_light.verify_certificate(&mut rng, notarize3, &n_lc, &Sequential));
    assert!(!bad_light.verify_certificate(&mut rng, finalize3, &f_lc, &Sequential));
    assert!(!bad_light.verify_certificate(&mut rng, fallback9, &fb_lc, &Sequential));
}

#[test]
fn construction_rejects_unsound_committees_and_incompatible_layouts() {
    type SmallQuasiLayout = QuasiTreeLayout<8, 0>;

    // Helper generating n validator key sets with prefix 1 root for fast soundness checks.
    let build_roots = |n: usize, seed: u64| {
        let mut rng = TestRng::new(seed);
        let mut entries: Vec<_> = (0..n)
            .map(|_| {
                let id = ed25519::PrivateKey::from_seed(rng.next_u64());
                let fb = ed25519::PrivateKey::from_seed(rng.next_u64());
                let mut ss = [0u8; 32];
                let mut sl = [0u8; 16];
                let mut qs = [0u8; 32];
                let mut ql = [0u8; 16];
                rng.fill_bytes(&mut ss);
                rng.fill_bytes(&mut sl);
                rng.fill_bytes(&mut qs);
                rng.fill_bytes(&mut ql);
                (
                    id.public_key(),
                    fb.public_key(),
                    QuasiEpochTree::<SugarBlake3S3W512Unstretched, SugarLayout>::build_prefix(
                        ss,
                        sl,
                        1,
                        &Sequential,
                    )
                    .roots(),
                    QuasiEpochTree::<SugarBlake3S2W1024Compact, SugarLayout>::build_prefix(
                        ss,
                        sl,
                        1,
                        &Sequential,
                    )
                    .roots(),
                    QuasiEpochTree::<QuasiBlake3Q16, QuasiLayout>::build_prefix(
                        qs,
                        ql,
                        1,
                        &Sequential,
                    )
                    .roots(),
                    QuasiEpochTree::<QuasiBlake3Q1, QuasiLayout>::build_prefix(
                        qs,
                        ql,
                        1,
                        &Sequential,
                    )
                    .roots(),
                    QuasiEpochTree::<QuasiBlake3Q16, SmallQuasiLayout>::build_prefix(
                        qs,
                        ql,
                        1,
                        &Sequential,
                    )
                    .roots(),
                )
            })
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let s3 = BiMap::try_from(
            entries
                .iter()
                .map(|(pk, _, r, ..)| (pk.clone(), r.clone()))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let s2 = BiMap::try_from(
            entries
                .iter()
                .map(|(pk, _, _, r, ..)| (pk.clone(), r.clone()))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let q16 = BiMap::try_from(
            entries
                .iter()
                .map(|(pk, _, _, _, r, ..)| (pk.clone(), r.clone()))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let q1 = BiMap::try_from(
            entries
                .iter()
                .map(|(pk, _, _, _, _, r, _)| (pk.clone(), r.clone()))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let small_q = BiMap::try_from(
            entries
                .iter()
                .map(|(pk, _, _, _, _, _, r)| (pk.clone(), r.clone()))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let roster = BiMap::try_from(
            entries
                .iter()
                .map(|(pk, fb, ..)| (pk.clone(), fb.clone()))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        (s3, s2, q16, q1, small_q, roster)
    };

    // Square n = 4 (g = 1): rejected by BOTH g >= 3 and g >= 2 profiles.
    let (s3_4, s2_4, q16_4, _, _, r_4) = build_roots(4, 71);
    assert!(TestScheme::verifier(NS, EPOCH, s3_4, q16_4.clone(), r_4.clone()).is_none());
    assert!(
        Scheme::<
            ed25519::PublicKey,
            SugarBlake3S2W1024Compact,
            SugarLayout,
            QuasiBlake3Q16,
            QuasiLayout,
            ed25519::PrivateKey,
        >::verifier(NS, EPOCH, s2_4, q16_4, r_4)
        .is_none()
    );

    // n = 5 (g = 2): rejected by g >= 3, accepted by g >= 2.
    let (s3_5, s2_5, q16_5, _, _, r_5) = build_roots(5, 72);
    assert!(TestScheme::verifier(NS, EPOCH, s3_5, q16_5.clone(), r_5.clone()).is_none());
    assert!(
        Scheme::<
            ed25519::PublicKey,
            SugarBlake3S2W1024Compact,
            SugarLayout,
            QuasiBlake3Q16,
            QuasiLayout,
            ed25519::PrivateKey,
        >::verifier(NS, EPOCH, s2_5, q16_5, r_5)
        .is_some()
    );

    // n = 6 (g = 3): rejected when Q1 is unsound (needs n >= 92), Q0 (D = 0) lacks payload
    // binding, or EQ::SLOTS < 2 * ES::SLOTS.
    let (s3_6, _, _, q1_6, small_q_6, r_6) = build_roots(6, 73);
    assert!(
        Scheme::<
            ed25519::PublicKey,
            SugarBlake3S3W512Unstretched,
            SugarLayout,
            QuasiBlake3Q1,
            QuasiLayout,
            ed25519::PrivateKey,
        >::verifier(NS, EPOCH, s3_6.clone(), q1_6, r_6.clone())
        .is_none()
    );
    assert!(
        Scheme::<
            ed25519::PublicKey,
            SugarBlake3S3W512Unstretched,
            SugarLayout,
            QuasiBlake3Q16,
            SmallQuasiLayout,
            ed25519::PrivateKey,
        >::verifier(NS, EPOCH, s3_6, small_q_6, r_6)
        .is_none()
    );

    let mut q0_rng = TestRng::new(74);
    let mut q0_entries: Vec<_> = (0..6)
        .map(|_| {
            let id = ed25519::PrivateKey::from_seed(q0_rng.next_u64());
            let fb = ed25519::PrivateKey::from_seed(q0_rng.next_u64());
            let mut ss = [0u8; 32];
            let mut sl = [0u8; 16];
            let mut qs = [0u8; 32];
            let mut ql = [0u8; 16];
            q0_rng.fill_bytes(&mut ss);
            q0_rng.fill_bytes(&mut sl);
            q0_rng.fill_bytes(&mut qs);
            q0_rng.fill_bytes(&mut ql);
            (
                id.public_key(),
                fb,
                QuasiEpochTree::<SugarBlake3S3W512Unstretched, SugarLayout>::build(ss, sl),
                QuasiEpochTree::<QuasiBlake3Q0, QuasiLayout>::build(qs, ql),
            )
        })
        .collect();
    q0_entries.sort_by(|a, b| a.0.cmp(&b.0));
    let q0_s3_roots = BiMap::try_from(
        q0_entries
            .iter()
            .map(|(pk, _, st, _)| (pk.clone(), st.roots()))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let q0_roots = BiMap::try_from(
        q0_entries
            .iter()
            .map(|(pk, _, _, qt)| (pk.clone(), qt.roots()))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let q0_roster = BiMap::try_from(
        q0_entries
            .iter()
            .map(|(pk, fb, _, _)| (pk.clone(), fb.public_key()))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert!(
        Scheme::<
            ed25519::PublicKey,
            SugarBlake3S3W512Unstretched,
            SugarLayout,
            QuasiBlake3Q0,
            QuasiLayout,
            ed25519::PrivateKey,
        >::verifier(
            NS,
            EPOCH,
            q0_s3_roots.clone(),
            q0_roots.clone(),
            q0_roster.clone()
        )
        .is_none()
    );
    let (_, fb0, st0, q0t0) = q0_entries.remove(0);
    assert!(
        Scheme::<
            ed25519::PublicKey,
            SugarBlake3S3W512Unstretched,
            SugarLayout,
            QuasiBlake3Q0,
            QuasiLayout,
            ed25519::PrivateKey,
        >::signer(NS, EPOCH, q0_s3_roots, q0_roots, q0_roster, st0, q0t0, fb0)
        .is_none()
    );

    // LightVerifier rejects Q0, mismatched participant counts, and square n = 64 checkpoints.
    let Fixture { verifier, .. } = committee();
    let cp = verifier.prover(&Sequential).unwrap().checkpoint();
    assert!(
        LightVerifier::<
            ed25519::PublicKey,
            SugarBlake3S3W512Unstretched,
            SugarLayout,
            QuasiBlake3Q0,
            QuasiLayout,
            ed25519::PublicKey,
        >::new(NS, EPOCH, cp)
        .is_none()
    );
    let mut mismatch_cp = cp;
    mismatch_cp.quasi.participants = NonZeroU32::new(5).unwrap();
    assert!(Light::new(NS, EPOCH, mismatch_cp).is_none());

    let mut square64_cp = cp;
    square64_cp.sugar.participants = NonZeroU32::new(64).unwrap();
    square64_cp.quasi.participants = NonZeroU32::new(64).unwrap();
    assert!(Light::new(NS, EPOCH, square64_cp).is_none());
}

#[derive(Clone, Default)]
struct RecordingReporter(Arc<Mutex<Vec<Activity<TestScheme, Hash>>>>);

impl Reporter for RecordingReporter {
    type Activity = Activity<TestScheme, Hash>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        self.0.lock().unwrap().push(activity);
        Feedback::Ok
    }
}

#[test]
fn non_attributable_scheme_filters_votes_and_passes_certificates_in_reporter() {
    assert!(!TestScheme::is_attributable());
    assert!(TestScheme::is_batchable());

    let Fixture {
        schemes, verifier, ..
    } = committee();
    let inner = RecordingReporter::default();
    let mut reporter = AttributableReporter::new(
        test_rng(),
        verifier.clone(),
        inner.clone(),
        Sequential,
        true,
    );

    let p1 = proposal(1);
    let mut p1_alt = p1.clone();
    p1_alt.payload = Hash([2; 32]);
    let notarize = Notarize::sign(&schemes[0], p1.clone()).unwrap();
    let notarize_alt = Notarize::sign(&committee().schemes[0], p1_alt).unwrap();
    let finalize = Finalize::sign(&schemes[0], p1.clone()).unwrap();
    let nullify = Nullify::sign::<Hash>(&schemes[1], Round::new(EPOCH, View::new(1))).unwrap();

    // Individual votes and fault proofs are dropped because is_attributable() == false.
    let conflict = ConflictingNotarize::new(notarize.clone(), notarize_alt);
    assert_eq!(reporter.report(Activity::Notarize(notarize)), Feedback::Ok);
    assert_eq!(reporter.report(Activity::Finalize(finalize)), Feedback::Ok);
    assert_eq!(reporter.report(Activity::Nullify(nullify)), Feedback::Ok);
    assert_eq!(
        reporter.report(Activity::ConflictingNotarize(conflict)),
        Feedback::Ok
    );
    assert!(inner.0.lock().unwrap().is_empty());

    // Valid quorum certificates pass through and are verified (quorum = 5 of 6).
    let p2 = proposal(2);
    let n_votes: Vec<_> = schemes[..5]
        .iter()
        .map(|s| Notarize::sign(s, p2.clone()).unwrap())
        .collect();
    let f_votes: Vec<_> = schemes[..5]
        .iter()
        .map(|s| Finalize::sign(s, p2.clone()).unwrap())
        .collect();
    let nu_votes: Vec<_> = schemes[..5]
        .iter()
        .map(|s| Nullify::sign::<Hash>(s, Round::new(EPOCH, View::new(3))).unwrap())
        .collect();

    let notarization =
        Notarization::from_notarizes(&verifier, non_empty![@&n_votes], &Sequential).unwrap();
    let finalization =
        Finalization::from_finalizes(&verifier, non_empty![@&f_votes], &Sequential).unwrap();
    let nullification =
        Nullification::from_nullifies(&verifier, non_empty![@&nu_votes], &Sequential).unwrap();

    assert_eq!(
        reporter.report(Activity::Notarization(notarization)),
        Feedback::Ok
    );
    assert_eq!(
        reporter.report(Activity::Finalization(finalization)),
        Feedback::Ok
    );
    assert_eq!(
        reporter.report(Activity::Nullification(nullification)),
        Feedback::Ok
    );
    assert_eq!(inner.0.lock().unwrap().len(), 3);
}

#[test]
fn lazy_framing_unpadded_slh_dsa_fallback_and_unknown_tag_rejection() {
    type SlhScheme = Scheme<
        ed25519::PublicKey,
        SugarBlake3S3W1024,
        QuasiTreeLayout<2, 0>,
        QuasiBlake3Q16,
        QuasiTreeLayout<4, 0>,
        PrivateKey<SlhDsaSha2_128s>,
    >;
    let Fixture {
        schemes, verifier, ..
    }: Fixture<SlhScheme> = fixture(&mut test_rng(), NS, EPOCH, 6);
    let mut rng = test_rng();

    // Unpadded exact wire sizes for all 3 tags under pure slot-major HEIGHT = 0:
    //   Notarize(1) -> tag 0 + 4 B slot + 144 B S3W1024 + 0 B path = 149 B
    //   Finalize(1) -> tag 1 + 4 B slot + 288 B Q16     + 0 B path = 293 B
    //   Nullify(3)  -> tag 2 + 7856 B SLH-DSA                      = 7857 B
    let p1 = proposal(1);
    let n_att = schemes[0]
        .sign_after(Subject::Notarize { proposal: &p1 }, 0)
        .unwrap();
    let f_att = schemes[0]
        .sign_after(Subject::Finalize { proposal: &p1 }, 0)
        .unwrap();
    let fb_att = schemes[0].sign_after(timeout(3), 0).unwrap();

    for (att, payload_bytes) in [(&n_att, 4 + 144), (&f_att, 4 + 288), (&fb_att, 7856)] {
        let encoded = att.encode();
        assert_eq!(encoded.len(), att.signer.encode_size() + 1 + payload_bytes);
        assert!(encoded.len() <= Attestation::<SlhScheme>::MAX_ENCODE_SIZE);
        let decoded = Attestation::<SlhScheme>::decode(encoded).unwrap();
        assert_eq!(decoded.signature.encode_inline_size(), 0);
        assert_eq!(decoded, *att);
    }

    // Framing keeps adjacent lazy attestations independent even when one has a corrupt slot.
    let slot_off = n_att.signer.encode_size() + 1;
    let mut pair = (n_att.clone(), f_att.clone()).encode_mut();
    pair[slot_off..slot_off + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    let (bad_first, good_second) =
        <(Attestation<SlhScheme>, Attestation<SlhScheme>)>::decode(pair.freeze()).unwrap();
    assert!(bad_first.signature.get().is_none());
    assert!(!verifier.verify_attestation(
        &mut rng,
        Subject::Notarize { proposal: &p1 },
        &bad_first,
        &Sequential
    ));
    assert!(verifier.verify_attestation(
        &mut rng,
        Subject::Finalize { proposal: &p1 },
        &good_second,
        &Sequential
    ));

    // Unknown tag 3 fails cleanly in both lazy peek_size and direct Read.
    assert!(matches!(
        Attestation::<SlhScheme>::decode(Bytes::from_static(&[0, 3])),
        Err(Error::InvalidEnum(3))
    ));
    assert!(matches!(
        <SlhScheme as Attester>::Signature::decode(Bytes::from_static(&[3])),
        Err(Error::InvalidEnum(3))
    ));
    let vote = Vote::<SlhScheme, Hash>::Nullify(
        Nullify::sign::<Hash>(&schemes[1], Round::new(EPOCH, View::new(3))).unwrap(),
    );
    assert!(vote.encode_size() <= Vote::<SlhScheme, Hash>::MAX_ENCODE_SIZE);

    // Certificate size bounds saturate instead of wrapping on wide participant limits.
    type SlhLight = LightVerifier<
        ed25519::PublicKey,
        SugarBlake3S3W1024,
        QuasiTreeLayout<2, 0>,
        QuasiBlake3Q16,
        QuasiTreeLayout<4, 0>,
        commonware_cryptography_slh_dsa::PublicKey<SlhDsaSha2_128s>,
    >;
    assert!(SlhScheme::max_certificate_size(600_000) >= SlhScheme::max_certificate_size(6));
    assert!(SlhLight::max_certificate_size(600_000) >= SlhLight::max_certificate_size(6));
}

#[test]
fn slot_major_96_and_63_validators_end_to_end_and_exact_sizes() {
    // 1. n = 96, quorum = 65 (g = 3): S3W1024 Notarize (144 B/row) + Q1 Finalize/Nullify (32 B/row).
    type ES4 = QuasiTreeLayout<4, 0>;
    type EQ8 = QuasiTreeLayout<8, 0>;
    type Prod96 = Scheme<
        ed25519::PublicKey,
        SugarBlake3S3W1024,
        ES4,
        QuasiBlake3Q1,
        EQ8,
        ed25519::PrivateKey,
    >;
    type Light96 = LightVerifier<
        ed25519::PublicKey,
        SugarBlake3S3W1024,
        ES4,
        QuasiBlake3Q1,
        EQ8,
        ed25519::PublicKey,
    >;

    let mut rng = TestRng::new(96);
    let Fixture {
        schemes, verifier, ..
    }: Fixture<Prod96> = fixture(&mut rng, NS, EPOCH, 96);
    let prover = verifier.prover(&Sequential).unwrap();
    let light = Light96::new(NS, EPOCH, prover.checkpoint()).unwrap();

    let p1 = proposal(1);
    let n_votes: Vec<_> = schemes[..65]
        .iter()
        .map(|s| Notarize::sign(s, p1.clone()).unwrap())
        .collect();
    let f_votes: Vec<_> = schemes[..65]
        .iter()
        .map(|s| Finalize::sign(s, p1.clone()).unwrap())
        .collect();
    let nu_votes: Vec<_> = schemes[..65]
        .iter()
        .map(|s| Nullify::sign::<Hash>(s, Round::new(EPOCH, View::new(2))).unwrap())
        .collect();

    let notarize_cert = verifier
        .assemble(
            non_empty![@n_votes.iter().map(|v| v.attestation.clone())],
            &Sequential,
        )
        .unwrap();
    let finalize_cert = verifier
        .assemble(
            non_empty![@f_votes.iter().map(|v| v.attestation.clone())],
            &Sequential,
        )
        .unwrap();
    let nullify_cert = verifier
        .assemble(
            non_empty![@nu_votes.iter().map(|v| v.attestation.clone())],
            &Sequential,
        )
        .unwrap();

    let n_subj = Subject::Notarize { proposal: &p1 };
    let f_subj = Subject::Finalize { proposal: &p1 };
    let nu_subj = timeout(2);
    assert_eq!(
        verifier.verify_certificates(
            &mut rng,
            &[
                (n_subj, &notarize_cert),
                (f_subj, &finalize_cert),
                (nu_subj, &nullify_cert),
            ],
            &Sequential,
        ),
        [true, true, true]
    );

    // Exact pure slot-major certificate sizes at n = 96, quorum = 65:
    //   Notarize (S3W1024): 1 B tag + 20 B bitmap + 65 * (4 + 144) B = 9,641 B
    //   Finalize (Q1):      1 B tag + 20 B bitmap + 65 * (4 +  32) B = 2,361 B
    //   Nullify  (Q1):      1 B tag + 20 B bitmap + 65 * (4 +  32) B = 2,361 B
    assert_eq!(notarize_cert.encode().len(), 9_641);
    assert_eq!(finalize_cert.encode().len(), 2_361);
    assert_eq!(nullify_cert.encode().len(), 2_361);
    assert!(notarize_cert.encode().len() <= Prod96::max_certificate_size(96));
    assert!(finalize_cert.encode().len() <= Prod96::max_certificate_size(96));

    let n_lc = prover.prove(notarize_cert).unwrap();
    let f_lc = prover.prove(finalize_cert).unwrap();
    let nu_lc = prover.prove(nullify_cert).unwrap();
    assert_eq!(
        light.verify_certificates(
            &mut rng,
            &[(n_subj, &n_lc), (f_subj, &f_lc), (nu_subj, &nu_lc)],
            &Sequential,
        ),
        [true, true, true]
    );
    // Light-client sizes (4/8-slot horizon: 2/3 chunk siblings + 6 validator siblings):
    //   Notarize light: 9,641 + (65*48 + 2 + (6 + 2)*32) = 9,641 + 3,378 = 13,019 B
    //   Finalize light: 2,361 + (65*48 + 2 + (6 + 3)*32) = 2,361 + 3,410 =  5,771 B
    assert_eq!(n_lc.encode().len(), 13_019);
    assert_eq!(f_lc.encode().len(), 5_771);
    assert_eq!(nu_lc.encode().len(), 5_771);
    assert!(n_lc.encode().len() <= Light96::max_certificate_size(96));
    assert!(f_lc.encode().len() <= Light96::max_certificate_size(96));

    // 2. n = 63, quorum = 43 (g = 3): S3W1024 Notarize (144 B/row) + Q2 Finalize/Nullify (48 B/row).
    type Prod63 = Scheme<
        ed25519::PublicKey,
        SugarBlake3S3W1024,
        ES4,
        QuasiBlake3Q2,
        EQ8,
        ed25519::PrivateKey,
    >;
    let Fixture {
        schemes: s63,
        verifier: v63,
        ..
    }: Fixture<Prod63> = fixture(&mut rng, NS, EPOCH, 63);
    let n63_votes: Vec<_> = s63[..43]
        .iter()
        .map(|s| Notarize::sign(s, p1.clone()).unwrap())
        .collect();
    let f63_votes: Vec<_> = s63[..43]
        .iter()
        .map(|s| Finalize::sign(s, p1.clone()).unwrap())
        .collect();
    let n63_cert = v63
        .assemble(
            non_empty![@n63_votes.iter().map(|v| v.attestation.clone())],
            &Sequential,
        )
        .unwrap();
    let f63_cert = v63
        .assemble(
            non_empty![@f63_votes.iter().map(|v| v.attestation.clone())],
            &Sequential,
        )
        .unwrap();
    assert_eq!(
        v63.verify_certificates(
            &mut rng,
            &[(n_subj, &n63_cert), (f_subj, &f63_cert)],
            &Sequential
        ),
        [true, true]
    );
    // Exact sizes at n = 63, quorum = 43:
    //   Notarize (S3W1024): 1 B tag + 16 B bitmap + 43 * (4 + 144) B = 6,381 B
    //   Finalize (Q2):      1 B tag + 16 B bitmap + 43 * (4 +  48) B = 2,253 B
    assert_eq!(n63_cert.encode().len(), 6_381);
    assert_eq!(f63_cert.encode().len(), 2_253);

    // 3. Exact 4,096-view (8,192 QUASI slots) pure slot-major light-client sizes at n = 96 using
    // prefix-built trees (identical 4096/8192 tree geometry in milliseconds).
    type ES4096 = QuasiTreeLayout<4096, 0>;
    type EQ8192 = QuasiTreeLayout<8192, 0>;
    let mut keys = Vec::with_capacity(96);
    for _ in 0..96 {
        let id = ed25519::PrivateKey::from_seed(rng.next_u64()).public_key();
        let mut ss = [0u8; 32];
        let mut sl = [0u8; 16];
        let mut qs = [0u8; 32];
        let mut ql = [0u8; 16];
        rng.fill_bytes(&mut ss);
        rng.fill_bytes(&mut sl);
        rng.fill_bytes(&mut qs);
        rng.fill_bytes(&mut ql);
        keys.push((id, ss, sl, qs, ql));
    }
    keys.sort_by(|a, b| a.0.cmp(&b.0));

    let s_trees: Vec<_> = keys
        .iter()
        .map(|(_, ss, sl, _, _)| {
            QuasiEpochTree::<SugarBlake3S3W1024, ES4096>::build_prefix(*ss, *sl, 2, &Sequential)
        })
        .collect();
    let q_trees: Vec<_> = keys
        .iter()
        .map(|(_, _, _, qs, ql)| {
            QuasiEpochTree::<QuasiBlake3Q1, EQ8192>::build_prefix(*qs, *ql, 2, &Sequential)
        })
        .collect();
    let s_roots = BiMap::try_from(
        keys.iter()
            .zip(s_trees.iter())
            .map(|((pk, ..), t)| (pk.clone(), t.roots()))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let q_roots = BiMap::try_from(
        keys.iter()
            .zip(q_trees.iter())
            .map(|((pk, ..), t)| (pk.clone(), t.roots()))
            .collect::<Vec<_>>(),
    )
    .unwrap();

    let s_schemes: Vec<_> = s_trees
        .into_iter()
        .take(65)
        .map(|t| {
            QuorumScheme::<ed25519::PublicKey, SugarBlake3S3W1024, ES4096>::signer(
                NS,
                s_roots.clone(),
                t,
            )
            .unwrap()
        })
        .collect();
    let s_ver =
        QuorumScheme::<ed25519::PublicKey, SugarBlake3S3W1024, ES4096>::verifier(NS, s_roots)
            .unwrap();
    let s_atts: Vec<_> = s_schemes
        .iter()
        .map(|s| s.sign_after(n_subj, 0).unwrap())
        .collect();
    let s_cert = s_ver.assemble(non_empty![@s_atts], &Sequential).unwrap();
    let s_super = s_ver.epoch_super_tree(&Sequential).unwrap();
    let s_light = s_super.prove_certificate(s_cert.clone()).unwrap();
    let s_lc =
        QuasiLightClientVerifier::<ed25519::PublicKey, SugarBlake3S3W1024, ES4096, Namespace>::new(
            NS,
            s_super.commitment(),
        )
        .unwrap();
    assert!(s_lc.verify_certificate::<N3f1>(
        n_subj,
        &s_light.certificate,
        &s_light.proof,
        &Sequential
    ));
    // S3W1024 slot-major (4096 views, n = 96, t = 65):
    //   Full Certificate (+1 B enum tag): 1 + 9,640 = 9,641 B
    //   Light Certificate (+1 B enum tag): 9,641 + (65*48 + 2 + (6 + 12)*32) = 13,339 B
    assert_eq!(1 + s_cert.encode().len(), 9_641);
    assert_eq!(1 + s_light.encode().len(), 13_339);

    let mut q_signers: Vec<_> = q_trees
        .into_iter()
        .take(65)
        .map(|t| {
            QuasiSlotSigner::<ed25519::PublicKey, QuasiBlake3Q1, EQ8192, Namespace>::new(
                NS, &q_roots, t,
            )
            .unwrap()
        })
        .collect();
    let q_ver =
        QuorumScheme::<ed25519::PublicKey, QuasiBlake3Q1, EQ8192>::verifier(NS, q_roots).unwrap();
    let q_atts: Vec<_> = q_signers
        .iter_mut()
        .map(|s| Attestation {
            signer: s.index(),
            signature: s.sign(0, f_subj).unwrap().into(),
        })
        .collect();
    let q_cert = q_ver.assemble(non_empty![@q_atts], &Sequential).unwrap();
    let q_super = q_ver.epoch_super_tree(&Sequential).unwrap();
    let q_light = q_super.prove_certificate(q_cert.clone()).unwrap();
    let q_lc =
        QuasiLightClientVerifier::<ed25519::PublicKey, QuasiBlake3Q1, EQ8192, Namespace>::new(
            NS,
            q_super.commitment(),
        )
        .unwrap();
    assert!(q_lc.verify_certificate::<N3f1>(
        f_subj,
        &q_light.certificate,
        &q_light.proof,
        &Sequential
    ));
    // Q1 slot-major (8192 slots = 4096 views, n = 96, t = 65):
    //   Full Certificate (+1 B enum tag): 1 + 2,360 = 2,361 B
    //   Light Certificate (+1 B enum tag): 2,361 + (65*48 + 2 + (6 + 13)*32) = 6,091 B
    assert_eq!(1 + q_cert.encode().len(), 2_361);
    assert_eq!(1 + q_light.encode().len(), 6_091);
}

#[cfg(feature = "arbitrary")]
mod conformance {
    use super::*;
    use crate::simplex::types::Artifact;
    use commonware_codec::conformance::CodecConformance;

    type Signature = <TestScheme as Attester>::Signature;
    type Cert = <TestScheme as Verifier>::Certificate;
    type LightCert = <Light as Verifier>::Certificate;
    type TestCheckpoint = Checkpoint<
        <SugarBlake3S3W512Unstretched as SugarVariant>::Digest,
        <QuasiBlake3Q16 as QuasiVariant>::Digest,
    >;

    commonware_conformance::conformance_tests! {
        CodecConformance<Artifact<TestScheme, Hash>> => 64,
        CodecConformance<Signature> => 64,
        CodecConformance<Cert> => 64,
        CodecConformance<LightCert> => 64,
        CodecConformance<TestCheckpoint> => 64,
        CodecConformance<FallbackProof<ed25519::PublicKey, ed25519::PublicKey>> => 64,
    }
}
