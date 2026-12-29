use super::*;
use crate::{
    Reporter as _,
    simplex::{
        scheme::{Namespace, reporter::AttributableReporter, wots_c},
        types::{
            Activity, ConflictingNotarize, Finalization, Finalize, Notarization, Notarize,
            Nullification, Nullify, Proposal, Subject, Vote,
        },
    },
    types::{Round, View},
};
use commonware_actor::Feedback;
use commonware_codec::{DecodeExt, Encode, EncodeSize, Error, MaxEncodeSize};
use commonware_cryptography::{
    Blake3, Hasher, Sha3_256, Sha256, Signer as _, Verifier as _,
    certificate::{
        AssemblyError, Attestation, Attester, StatefulSigner as _, Verifier, mocks::Fixture,
    },
    ed25519,
    sha256::Digest as Hash,
};
use commonware_cryptography_quasi::{
    QuasiBlake3Q0, QuasiBlake3Q1, QuasiBlake3Q16, QuasiSha3Q16, QuasiSha256Q16,
    TreeLayout as QuasiTreeLayout,
    consensus::{
        EpochTree as QuasiEpochTree, LightClientVerifier as QuasiLightClientVerifier,
        SlotSigner as QuasiSlotSigner,
    },
};
use commonware_cryptography_slh_dsa::{PrivateKey, SlhDsaSha2_128s};
use commonware_cryptography_wots_c::{
    TreeLayout as WotsTreeLayout, WotsCBlake3W16, WotsCBlake3W256Balanced, WotsCBlake3W512,
    WotsCSha3W16, WotsCSha256W16,
    consensus::{EpochTree as WotsEpochTree, LightClientVerifier as WotsLightClientVerifier},
};
use commonware_parallel::Sequential;
use commonware_utils::{N3f1, TestRng, non_empty, test_rng};
use core::{marker::PhantomData, num::NonZeroU32};
use rand_core::Rng as _;
use rstest::rstest;
use std::sync::{Arc, Mutex};

type WotsLayout = WotsTreeLayout<8, 0>;
type QuasiLayout = QuasiTreeLayout<16, 0>;
type TestScheme = Scheme<
    ed25519::PublicKey,
    WotsCBlake3W16,
    WotsLayout,
    QuasiBlake3Q16,
    QuasiLayout,
    ed25519::PrivateKey,
>;
type Light = LightVerifier<
    ed25519::PublicKey,
    WotsCBlake3W16,
    WotsLayout,
    QuasiBlake3Q16,
    QuasiLayout,
    ed25519::PublicKey,
>;

const EPOCH: Epoch = Epoch::new(7);
const NS: &[u8] = b"simplex-wots-c-quasi-test";

fn committee() -> Fixture<TestScheme> {
    fixture(&mut TestRng::new(41), NS, EPOCH, 4)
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
#[case::blake3(PhantomData::<(WotsCBlake3W16, QuasiBlake3Q16, Blake3)>)]
#[case::sha256(PhantomData::<(WotsCSha256W16, QuasiSha256Q16, Sha256)>)]
#[case::sha3(PhantomData::<(WotsCSha3W16, QuasiSha3Q16, Sha3_256)>)]
fn namespaces_and_checkpoint_match_selected_hash<
    V: WotsVariant,
    Q: QuasiVariant<Digest = V::Digest>,
    H: Hasher<Digest = V::Digest>,
>(
    #[case] _suite: PhantomData<(V, Q, H)>,
) {
    type EW = WotsTreeLayout<2, 0>;
    type EQ = QuasiTreeLayout<4, 0>;
    let mut rng = test_rng();
    let Fixture {
        schemes, verifier, ..
    } = fixture::<V, EW, Q, EQ, ed25519::PrivateKey, _>(&mut rng, NS, EPOCH, 4);
    let roster = verifier.fallback.roster();
    let prover = verifier.prover(&Sequential).unwrap();
    let cp = prover.checkpoint();
    assert_eq!(cp.roster, H::hash(&[ROSTER_DOMAIN, &roster.encode()]));

    let derive = |domain: &[u8]| {
        H::hash(&[
            domain,
            &EPOCH.get().to_be_bytes(),
            &wots_consensus::parameters::<V, EW>(),
            &quasi_consensus::parameters::<Q, EQ>(),
            &cp.roster,
            NS,
        ])
    };
    let wots_ns = derive(WOTS_DOMAIN);
    let quasi_ns = derive(QUASI_DOMAIN);
    let fallback_ns = derive(FALLBACK_DOMAIN);

    // Notarize(2) -> WOTS+C slot 1.
    let prop2 = proposal(2);
    let notarize_subj = Subject::Notarize { proposal: &prop2 };
    let n_votes: Vec<_> = schemes[..3]
        .iter()
        .map(|s| s.sign_after(notarize_subj, 0).unwrap())
        .collect();
    let n_cert = verifier
        .assemble(non_empty![@n_votes], &Sequential)
        .unwrap();
    let Certificate::Wots(wots_light) = prover.prove(n_cert).unwrap() else {
        panic!("in-horizon notarization must produce WOTS+C light certificate");
    };
    let wots_lv = wots_c::LightVerifier::<ed25519::PublicKey, V, EW>::new(&wots_ns, cp.wots);
    assert!(wots_lv.verify_certificate(&mut rng, notarize_subj, &wots_light, &Sequential));

    // Finalize(2) -> QUASI even slot 2.
    let fin_subj = Subject::Finalize { proposal: &prop2 };
    let f_votes: Vec<_> = schemes[..3]
        .iter()
        .map(|s| s.sign_after(fin_subj, 0).unwrap())
        .collect();
    let f_cert = verifier
        .assemble(non_empty![@f_votes], &Sequential)
        .unwrap();
    let Certificate::Quasi(quasi_light) = prover.prove(f_cert).unwrap() else {
        panic!("in-horizon finalization must produce QUASI light certificate");
    };
    let quasi_lv =
        QuasiLightVerifier::<ed25519::PublicKey, Q, EQ>::new(&quasi_ns, cp.quasi).unwrap();
    assert!(quasi_lv.verify_certificate(&mut rng, fin_subj, &quasi_light, &Sequential));

    // Nullify(3) -> fallback beyond horizon (EW::SLOTS = 2).
    let fb_vote = schemes[0].sign_after(timeout(3), 0).unwrap();
    let Proof::Fallback(sig) = fb_vote.signature.get().unwrap() else {
        panic!("view 3 must use fallback");
    };
    let round = Round::new(EPOCH, View::new(3)).encode();
    let key = &roster.values()[0];
    assert!(key.verify(&Namespace::new(&fallback_ns).nullify, &round, sig));
    assert!(!key.verify(&Namespace::new(&wots_ns).nullify, &round, sig));
    assert!(!key.verify(&Namespace::new(&quasi_ns).nullify, &round, sig));
}

#[test]
fn per_role_slots_mutual_exclusion_and_crash_replay() {
    let Fixture {
        schemes, verifier, ..
    } = committee();
    let voter = &schemes[0];
    let clone = voter.clone();
    let mut rng = test_rng();

    // View 8 (last in-horizon view): Notarize -> WOTS slot 7, Finalize -> QUASI slot 14, Nullify -> QUASI slot 15.
    let p8 = proposal(8);
    let notarize8 = Subject::Notarize { proposal: &p8 };
    let finalize8 = Subject::Finalize { proposal: &p8 };
    let nullify8 = timeout(8);

    // Signing Notarize(8) spends WOTS slot 7 and leaves QUASI slots 14 & 15 available.
    let n_att = voter.sign_after(notarize8, 0).unwrap();
    assert!(matches!(n_att.signature.get(), Some(Proof::Wots(s)) if s.slot == 7));
    assert!(clone.sign_after(notarize8, 0).is_none());
    assert!(verifier.verify_attestation(&mut rng, notarize8, &n_att, &Sequential));

    // Signing Finalize(8) spends QUASI slot 14 and atomically excludes Nullify(8) at slot 15 across clones.
    let f_att = voter.sign_after(finalize8, 0).unwrap();
    assert!(matches!(f_att.signature.get(), Some(Proof::Quasi(s)) if s.slot == 14));
    assert!(clone.sign_after(finalize8, 0).is_none());
    assert!(clone.sign_after(nullify8, 0).is_none());
    assert!(verifier.verify_attestation(&mut rng, finalize8, &f_att, &Sequential));

    // Conversely, on view 5 signing Nullify(5) spends QUASI slot 9 and excludes Finalize(5) at slot 8,
    // while leaving Notarize(5) at WOTS slot 4 available.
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
    assert!(matches!(n5.signature.get(), Some(Proof::Wots(s)) if s.slot == 4));

    // Crash/journal replay into a fresh instance restores both WOTS and paired QUASI exclusions.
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

    // Unspent views and fallback views remain available after replay.
    let n5_re = restarted
        .sign_after(Subject::Notarize { proposal: &p5 }, 0)
        .unwrap();
    assert!(matches!(n5_re.signature.get(), Some(Proof::Wots(s)) if s.slot == 4));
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
        let votes: Vec<_> = schemes[..3]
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

    // Cannot verify a QUASI signature signed for Finalize(3) at odd slot 5 (Nullify's slot).
    let wrong_slot_atts: Vec<_> = schemes[..3]
        .iter()
        .map(|s| {
            let mut q = s.quasi_signer.as_ref().unwrap().lock();
            // Sign finalize3 at unrelated even slot 2 instead of slot 4.
            let sig = q.sign(2, finalize3).unwrap();
            Attestation::<TestScheme> {
                signer: q.index(),
                signature: Proof::Quasi(sig).into(),
            }
        })
        .collect();
    for att in &wrong_slot_atts {
        assert!(!verifier.verify_attestation(&mut rng, finalize3, att, &Sequential));
    }
    let wrong_slot_cert = verifier
        .assemble(non_empty![@wrong_slot_atts], &Sequential)
        .unwrap();
    assert!(!verifier.verify_certificate(&mut rng, finalize3, &wrong_slot_cert, &Sequential));
    let wrong_slot_lc = prover.prove(wrong_slot_cert).unwrap();
    assert!(!light.verify_certificate(&mut rng, finalize3, &wrong_slot_lc, &Sequential));

    // Mixing scheme variants inside assemble MUST fail.
    let mixed = vec![n_votes[0].clone(), f_votes[1].clone(), fb_votes[2].clone()];
    assert!(matches!(
        verifier.assemble(non_empty![@mixed], &Sequential),
        Err(AssemblyError::MalformedSignature(_))
    ));

    // Tampered checkpoint roster digest invalidates all three schemes via derived namespaces.
    let mut bad_cp = prover.checkpoint();
    bad_cp.roster = commonware_cryptography::Digest::EMPTY;
    let bad_light = Light::new(NS, EPOCH, bad_cp).unwrap();
    assert!(!bad_light.verify_certificate(&mut rng, notarize3, &n_lc, &Sequential));
    assert!(!bad_light.verify_certificate(&mut rng, finalize3, &f_lc, &Sequential));
    assert!(!bad_light.verify_certificate(&mut rng, fallback9, &fb_lc, &Sequential));
}

#[test]
fn construction_rejects_unsound_committees_and_incompatible_layouts() {
    let mut rng = TestRng::new(77);
    let n = 4usize;
    let mut entries: Vec<_> = (0..n)
        .map(|_| {
            let id = ed25519::PrivateKey::from_seed(rng.next_u64());
            let fb = ed25519::PrivateKey::from_seed(rng.next_u64());
            let mut ws = [0u8; 32];
            let mut wl = [0u8; 16];
            let mut qs = [0u8; 32];
            let mut ql = [0u8; 16];
            rng.fill_bytes(&mut ws);
            rng.fill_bytes(&mut wl);
            rng.fill_bytes(&mut qs);
            rng.fill_bytes(&mut ql);
            (
                id.public_key(),
                fb,
                WotsEpochTree::<WotsCBlake3W16, WotsLayout>::build(ws, wl),
                QuasiEpochTree::<QuasiBlake3Q1, QuasiLayout>::build(qs, ql),
                QuasiEpochTree::<QuasiBlake3Q0, QuasiLayout>::build(qs, ql),
                QuasiEpochTree::<QuasiBlake3Q16, WotsTreeLayoutShim>::build(qs, ql),
            )
        })
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    type WotsTreeLayoutShim = QuasiTreeLayout<8, 0>;

    let wots_roots = BiMap::try_from(
        entries
            .iter()
            .map(|(pk, _, wt, _, _, _)| (pk.clone(), wt.roots()))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let q1_roots = BiMap::try_from(
        entries
            .iter()
            .map(|(pk, _, _, qt, _, _)| (pk.clone(), qt.roots()))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let q0_roots = BiMap::try_from(
        entries
            .iter()
            .map(|(pk, _, _, _, qt, _)| (pk.clone(), qt.roots()))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let small_q_roots = BiMap::try_from(
        entries
            .iter()
            .map(|(pk, _, _, _, _, qt)| (pk.clone(), qt.roots()))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let roster = BiMap::try_from(
        entries
            .iter()
            .map(|(pk, fb, _, _, _, _)| (pk.clone(), fb.public_key()))
            .collect::<Vec<_>>(),
    )
    .unwrap();

    // Q1 is unsound for n = 4 (needs n >= 92).
    assert!(
        Scheme::<
            ed25519::PublicKey,
            WotsCBlake3W16,
            WotsLayout,
            QuasiBlake3Q1,
            QuasiLayout,
            ed25519::PrivateKey,
        >::verifier(NS, EPOCH, wots_roots.clone(), q1_roots, roster.clone())
        .is_none()
    );

    // Fixed-statement Q0 (D = 0) does not bind proposal payloads and is rejected at every boundary.
    assert!(
        Scheme::<
            ed25519::PublicKey,
            WotsCBlake3W16,
            WotsLayout,
            QuasiBlake3Q0,
            QuasiLayout,
            ed25519::PrivateKey,
        >::verifier(
            NS,
            EPOCH,
            wots_roots.clone(),
            q0_roots.clone(),
            roster.clone()
        )
        .is_none()
    );
    let (_, fb0, wt0, _, q0t0, _) = entries.remove(0);
    assert!(
        Scheme::<
            ed25519::PublicKey,
            WotsCBlake3W16,
            WotsLayout,
            QuasiBlake3Q0,
            QuasiLayout,
            ed25519::PrivateKey,
        >::signer(
            NS,
            EPOCH,
            wots_roots.clone(),
            q0_roots,
            roster.clone(),
            wt0,
            q0t0,
            fb0,
        )
        .is_none()
    );

    // EQ::SLOTS (8) < 2 * EW::SLOTS (16) is incompatible.
    assert!(
        Scheme::<
            ed25519::PublicKey,
            WotsCBlake3W16,
            WotsLayout,
            QuasiBlake3Q16,
            WotsTreeLayoutShim,
            ed25519::PrivateKey,
        >::verifier(NS, EPOCH, wots_roots, small_q_roots, roster)
        .is_none()
    );

    // LightVerifier rejects Q0 and mismatched participant counts between WOTS and QUASI commitments.
    let Fixture { verifier, .. } = committee();
    let cp = verifier.prover(&Sequential).unwrap().checkpoint();
    assert!(
        LightVerifier::<
            ed25519::PublicKey,
            WotsCBlake3W16,
            WotsLayout,
            QuasiBlake3Q0,
            QuasiLayout,
            ed25519::PublicKey,
        >::new(NS, EPOCH, cp)
        .is_none()
    );
    let mut bad_cp = cp;
    bad_cp.quasi.participants = NonZeroU32::new(5).unwrap();
    assert!(Light::new(NS, EPOCH, bad_cp).is_none());
}

#[derive(Clone, Default)]
struct RecordingReporter(Arc<Mutex<Vec<Activity<TestScheme, Hash>>>>);

impl crate::Reporter for RecordingReporter {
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

    // Valid quorum certificates pass through and are verified.
    let p2 = proposal(2);
    let n_votes: Vec<_> = schemes[..3]
        .iter()
        .map(|s| Notarize::sign(s, p2.clone()).unwrap())
        .collect();
    let f_votes: Vec<_> = schemes[..3]
        .iter()
        .map(|s| Finalize::sign(s, p2.clone()).unwrap())
        .collect();
    let nu_votes: Vec<_> = schemes[..3]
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
        WotsCBlake3W16,
        WotsTreeLayout<2, 0>,
        QuasiBlake3Q16,
        QuasiTreeLayout<4, 0>,
        PrivateKey<SlhDsaSha2_128s>,
    >;
    let Fixture {
        schemes, verifier, ..
    }: Fixture<SlhScheme> = fixture(&mut test_rng(), NS, EPOCH, 4);
    let mut rng = test_rng();

    // Check unpadded exact wire sizes for all 3 tags under pure slot-major HEIGHT = 0:
    //   Notarize(1) -> tag 0 + 4 B slot + 528 B W16 + 0 B path = 533 B
    //   Finalize(1) -> tag 1 + 4 B slot + 288 B Q16 + 0 B path = 293 B
    //   Nullify(3)  -> tag 2 + 7856 B SLH-DSA                  = 7857 B
    let p1 = proposal(1);
    let n_att = schemes[0]
        .sign_after(Subject::Notarize { proposal: &p1 }, 0)
        .unwrap();
    let f_att = schemes[0]
        .sign_after(Subject::Finalize { proposal: &p1 }, 0)
        .unwrap();
    let fb_att = schemes[0].sign_after(timeout(3), 0).unwrap();

    for (att, payload_bytes) in [(&n_att, 4 + 528), (&f_att, 4 + 288), (&fb_att, 7856)] {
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
        Attestation::<SlhScheme>::decode(bytes::Bytes::from_static(&[0, 3])),
        Err(Error::InvalidEnum(3))
    ));
    assert!(matches!(
        <SlhScheme as Attester>::Signature::decode(bytes::Bytes::from_static(&[3])),
        Err(Error::InvalidEnum(3))
    ));
    let vote = Vote::<SlhScheme, Hash>::Nullify(
        Nullify::sign::<Hash>(&schemes[1], Round::new(EPOCH, View::new(3))).unwrap(),
    );
    assert!(vote.encode_size() <= Vote::<SlhScheme, Hash>::MAX_ENCODE_SIZE);

    // Certificate size bounds saturate instead of wrapping on wide participant limits.
    type SlhLight = LightVerifier<
        ed25519::PublicKey,
        WotsCBlake3W16,
        WotsTreeLayout<2, 0>,
        QuasiBlake3Q16,
        QuasiTreeLayout<4, 0>,
        commonware_cryptography_slh_dsa::PublicKey<SlhDsaSha2_128s>,
    >;
    assert!(SlhScheme::max_certificate_size(600_000) >= SlhScheme::max_certificate_size(4));
    assert!(SlhLight::max_certificate_size(600_000) >= SlhLight::max_certificate_size(4));
}

#[test]
fn slot_major_100_validators_67_signers_end_to_end_and_exact_sizes() {
    // Full end-to-end Scheme verification at n = 100, t = 67 with pure slot-major HEIGHT = 0,
    // WotsCBlake3W256Balanced for Notarize and QuasiBlake3Q1 for Finalize & Nullify.
    type EW16 = WotsTreeLayout<16, 0>;
    type EQ32 = QuasiTreeLayout<32, 0>;
    type ProdScheme = Scheme<
        ed25519::PublicKey,
        WotsCBlake3W256Balanced,
        EW16,
        QuasiBlake3Q1,
        EQ32,
        ed25519::PrivateKey,
    >;
    type ProdLight = LightVerifier<
        ed25519::PublicKey,
        WotsCBlake3W256Balanced,
        EW16,
        QuasiBlake3Q1,
        EQ32,
        ed25519::PublicKey,
    >;

    let mut rng = TestRng::new(100);
    let Fixture {
        schemes, verifier, ..
    }: Fixture<ProdScheme> = fixture(&mut rng, NS, EPOCH, 100);
    let prover = verifier.prover(&Sequential).unwrap();
    let light = ProdLight::new(NS, EPOCH, prover.checkpoint()).unwrap();

    // Sign Notarize(1), Finalize(1), and Nullify(2) with 67 of 100 signers.
    let p1 = proposal(1);
    let n_votes: Vec<_> = schemes[..67]
        .iter()
        .map(|s| Notarize::sign(s, p1.clone()).unwrap())
        .collect();
    let f_votes: Vec<_> = schemes[..67]
        .iter()
        .map(|s| Finalize::sign(s, p1.clone()).unwrap())
        .collect();
    let nu_votes: Vec<_> = schemes[..67]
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

    // Pure slot-major certificate sizes (independent of view horizon!):
    //   Notarize (W256Balanced): 1 B tag + 21 B bitmap + 67 * (4 + 272) B = 18,514 B
    //   Finalize (Q1):           1 B tag + 21 B bitmap + 67 * (4 + 32) B  =  2,434 B
    //   Nullify  (Q1):           1 B tag + 21 B bitmap + 67 * (4 + 32) B  =  2,434 B
    assert_eq!(notarize_cert.encode().len(), 18_514);
    assert_eq!(finalize_cert.encode().len(), 2_434);
    assert_eq!(nullify_cert.encode().len(), 2_434);
    assert!(notarize_cert.encode().len() <= ProdScheme::max_certificate_size(100));
    assert!(finalize_cert.encode().len() <= ProdScheme::max_certificate_size(100));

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

    // Exact light-client sizes at 16-view / 32-slot horizon (4 / 5 chunk siblings + 5 val siblings):
    //   Notarize light: 18,514 + (67*48 + 2 + (5 + 4)*32) = 18,514 + 3,506 = 22,020 B
    //   Finalize light:  2,434 + (67*48 + 2 + (5 + 5)*32) =  2,434 + 3,538 =  5,972 B
    //   Nullify  light:  2,434 + (67*48 + 2 + (5 + 5)*32) =  2,434 + 3,538 =  5,972 B
    assert_eq!(n_lc.encode().len(), 22_020);
    assert_eq!(f_lc.encode().len(), 5_972);
    assert_eq!(nu_lc.encode().len(), 5_972);
    assert!(n_lc.encode().len() <= ProdLight::max_certificate_size(100));
    assert!(f_lc.encode().len() <= ProdLight::max_certificate_size(100));

    // Also measure exact 4,096-view (8,192 QUASI slots) pure slot-major sizes for both
    // W256Balanced and W512 using prefix-built trees (fast, identical 4096/8192 tree geometry).
    type EW4096 = WotsTreeLayout<4096, 0>;
    type EQ8192 = QuasiTreeLayout<8192, 0>;
    let mut keys = Vec::with_capacity(100);
    for _ in 0..100 {
        let id = ed25519::PrivateKey::from_seed(rng.next_u64()).public_key();
        let mut ws = [0u8; 32];
        let mut wl = [0u8; 16];
        let mut qs = [0u8; 32];
        let mut ql = [0u8; 16];
        rng.fill_bytes(&mut ws);
        rng.fill_bytes(&mut wl);
        rng.fill_bytes(&mut qs);
        rng.fill_bytes(&mut ql);
        keys.push((id, ws, wl, qs, ql));
    }
    keys.sort_by(|a, b| a.0.cmp(&b.0));
    let w512_trees: Vec<_> = keys
        .iter()
        .map(|(_, ws, wl, _, _)| {
            WotsEpochTree::<WotsCBlake3W512, EW4096>::build_prefix(*ws, *wl, 2, &Sequential)
        })
        .collect();
    let q1_trees: Vec<_> = keys
        .iter()
        .map(|(_, _, _, qs, ql)| {
            QuasiEpochTree::<QuasiBlake3Q1, EQ8192>::build_prefix(*qs, *ql, 4, &Sequential)
        })
        .collect();
    let w512_roots = BiMap::try_from(
        keys.iter()
            .zip(w512_trees.iter())
            .map(|((pk, ..), t)| (pk.clone(), t.roots()))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let q1_roots = BiMap::try_from(
        keys.iter()
            .zip(q1_trees.iter())
            .map(|((pk, ..), t)| (pk.clone(), t.roots()))
            .collect::<Vec<_>>(),
    )
    .unwrap();

    // Sign & prove slot 0 in W512 (4096 views) and slot 0 / 1 in Q1 (8192 slots).
    let w_schemes: Vec<_> = w512_trees
        .into_iter()
        .take(67)
        .map(|t| {
            wots_c::Scheme::<ed25519::PublicKey, WotsCBlake3W512, EW4096>::signer(
                NS,
                w512_roots.clone(),
                t,
            )
            .unwrap()
        })
        .collect();
    let w_ver =
        wots_c::Scheme::<ed25519::PublicKey, WotsCBlake3W512, EW4096>::verifier(NS, w512_roots);
    let w_atts: Vec<_> = w_schemes
        .iter()
        .map(|s| s.sign_after(n_subj, 0).unwrap())
        .collect();
    let w_cert = w_ver.assemble(non_empty![@w_atts], &Sequential).unwrap();
    let w_super = w_ver.epoch_super_tree(&Sequential).unwrap();
    let w_light = w_super.prove_certificate(w_cert.clone()).unwrap();
    let w_lc =
        WotsLightClientVerifier::<ed25519::PublicKey, WotsCBlake3W512, EW4096, Namespace>::new(
            NS,
            w_super.commitment(),
        );
    assert!(w_lc.verify_certificate::<N3f1>(
        n_subj,
        &w_light.certificate,
        &w_light.proof,
        &Sequential
    ));
    // W512 slot-major (4096 views):
    //   Full Certificate (+1 B enum tag): 1 + (21 + 67*(4 + 240)) = 16,370 B
    //   Light Certificate (+1 B enum tag): 16,370 + (67*48 + 2 + (5 + 12)*32) = 20,132 B
    assert_eq!(1 + w_cert.encode().len(), 16_370);
    assert_eq!(1 + w_light.encode().len(), 20_132);

    let mut q_signers: Vec<_> = q1_trees
        .into_iter()
        .take(67)
        .map(|t| {
            QuasiSlotSigner::<ed25519::PublicKey, QuasiBlake3Q1, EQ8192, Namespace>::new(
                NS, &q1_roots, t,
            )
            .unwrap()
        })
        .collect();
    let q_ver =
        QuasiScheme::<ed25519::PublicKey, QuasiBlake3Q1, EQ8192>::verifier(NS, q1_roots).unwrap();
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
    // Q1 slot-major (8192 slots = 4096 views):
    //   Full Certificate (+1 B enum tag): 1 + (21 + 67*(4 + 32)) = 2,434 B
    //   Light Certificate (+1 B enum tag): 2,434 + (67*48 + 2 + (5 + 13)*32) = 6,228 B
    assert_eq!(1 + q_cert.encode().len(), 2_434);
    assert_eq!(1 + q_light.encode().len(), 6_228);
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
        <WotsCBlake3W16 as WotsVariant>::Digest,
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
