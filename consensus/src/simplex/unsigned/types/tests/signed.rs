use super::*;
use crate::simplex::{
    types::Finalization,
    unsigned::verifier::{
        FinalizeSubject, Verifier, bls12381_multisig, bls12381_threshold, ed25519 as u_ed25519,
        fn_dsa as u_fn_dsa, ml_dsa as u_ml_dsa, secp256r1 as u_secp256r1,
    },
};
use commonware_codec::types::lazy::Lazy;
use commonware_cryptography::{
    bls12381::primitives::variant::{MinPk, MinSig},
    certificate::{Roster, Signer, UnboundedCodec, Verifier as CryptographicVerifier},
    ed25519::PublicKey as Ed25519PublicKey,
};
use commonware_cryptography_fn_dsa::FnDsa512;
use commonware_cryptography_ml_dsa::MlDsa65;
use commonware_utils::{N3f1, test_rng};

#[test]
fn test_signed_codec_and_size_bounds() {
    fn check_signed_bounds<I>(
        schemes: Vec<Verifier<I::Name, Signed<I>>>,
        verifier: Verifier<I::Name, Signed<I>>,
    ) where
        I: Signer
            + UnboundedCodec
            + for<'a> CryptographicVerifier<
                Subject<'a, Sha256Digest> = FinalizeSubject<'a>,
                Faults = N3f1,
            >,
        I::Certificate: 'static,
    {
        let n = u32::try_from(verifier.participants().len()).unwrap();
        let cand = Candidate::new(
            Round::new(Epoch::new(u64::MAX), View::new(u64::MAX - 1)),
            View::new(u64::MAX - 2),
            Id::new(digest(33)),
            digest(44),
        );
        let id = cand.id();
        let votes: Vec<_> = schemes
            .iter()
            .enumerate()
            .map(|(i, s)| (Participant::from_usize(i), s.finalizer().sign(&id).unwrap()))
            .collect();
        let sig0 = votes[0].1.clone();
        let inner = verifier.finalizer().assemble(votes.into_iter()).unwrap();
        let fin_cert = Certificate::finalization(cand.parent_id, inner);
        let receipt = verifier.receipt((0..n).map(Participant::new)).unwrap();
        let receipt_never = verifier
            .receipt_never((0..n).map(Participant::new))
            .unwrap();

        let records: Vec<Record<Sha256Digest, Lazy<I::Signature>, I::Certificate>> = vec![
            Record::Vote(Vote::Notarize(cand.clone())),
            Record::Vote(Vote::Finalize(cand.clone(), sig0.clone())),
            Record::Notarized {
                candidate: cand.clone(),
                signers: receipt_never.clone(),
            },
            Record::Nullified {
                round: cand.round,
                signers: receipt_never.clone(),
            },
            Record::Finalized {
                candidate: cand.clone(),
                signers: receipt,
            },
            Record::Finalized {
                candidate: cand.clone(),
                signers: fin_cert.clone(),
            },
            Record::Certified {
                round: cand.round,
                payload: cand.payload,
                success: true,
            },
            Record::Echo {
                candidate: cand.clone(),
                triggers: receipt_never,
            },
            Record::Floor(cand.clone()),
        ];

        let max_rec =
            Record::<Sha256Digest, Lazy<I::Signature>, I::Certificate>::max_encode_size_with_inner(
                n,
                Signed::<I>::max_certificate_size(n),
            );
        let cfg = verifier.certificate_codec_config();
        for rec in records {
            let bytes = rec.encode();
            assert!(
                bytes.len() <= max_rec,
                "record size {} exceeded bound {}",
                bytes.len(),
                max_rec
            );
            let decoded =
                Record::<Sha256Digest, Lazy<I::Signature>, I::Certificate>::decode_cfg(bytes, &cfg)
                    .expect("signed record decodes");
            assert_eq!(decoded, rec);
        }

        let finalization: Finalization<Verifier<I::Name, Signed<I>>, Sha256Digest> = Finalization {
            proposal: cand.proposal(),
            certificate: fin_cert,
        };
        // The hand-over message carries the fields of a finalization inline: its tag, then the
        // bytes of the finalization.
        let handover = Message::<Sha256Digest, Signed<I>>::Finalization {
            proposal: finalization.proposal.clone(),
            certificate: finalization.certificate.clone(),
        };
        assert_eq!(handover.encode()[0], 2);
        assert_eq!(handover.encode()[1..], finalization.encode()[..]);

        let cfg = (MAX_BATCH_SIZE, verifier.certificate_codec_config());
        let max_payload = signed_max_payload_size::<Sha256Digest, I>(n);
        let full_batch = Batch::new(vec![Statement::Finalize(cand, sig0); MAX_BATCH_SIZE]).unwrap();
        let messages: Vec<Message<Sha256Digest, Signed<I>>> = vec![
            Message::Batch(full_batch.clone()),
            Message::Have(Round::new(Epoch::new(7), View::zero()), None),
            Message::Have(
                Round::new(Epoch::new(u64::MAX), View::new(u64::MAX - 1)),
                Some(Participant::new(n - 1)),
            ),
            handover,
        ];
        for (message, tag) in messages.into_iter().zip([0u8, 1, 1, 2]) {
            let bytes = message.encode();
            assert_eq!(bytes[0], tag);
            assert!(bytes.len() <= max_payload);
            let decoded = Message::<Sha256Digest, Signed<I>>::decode_cfg(bytes, &cfg)
                .expect("signed message decodes");
            assert_eq!(decoded, message);
        }

        // A signed batch carries a tag byte in front of the batch bytes.
        let tagged = Message::<Sha256Digest, Signed<I>>::Batch(full_batch.clone()).encode();
        assert_eq!(tagged[0], 0);
        assert_eq!(&tagged[1..], full_batch.encode().as_ref());

        // An untagged batch and an unknown tag are rejected.
        assert!(Message::<Sha256Digest, Signed<I>>::decode_cfg(full_batch.encode(), &cfg).is_err());
        assert!(
            Message::<Sha256Digest, Signed<I>>::decode_cfg(Bytes::from_static(&[3u8]), &cfg)
                .is_err()
        );

        // Have at u64::MAX decodes. The state drops it, because no held view lies above it.
        let last_have: Message<Sha256Digest, Signed<I>> =
            Message::Have(Round::new(Epoch::new(1), View::new(u64::MAX)), None);
        assert_eq!(
            Message::<Sha256Digest, Signed<I>>::decode_cfg(last_have.encode(), &cfg).unwrap(),
            last_have
        );

        let out_of_range: Message<Sha256Digest, Signed<I>> =
            Message::Have(Round::zero(), Some(Participant::new(n)));
        assert!(
            Message::<Sha256Digest, Signed<I>>::decode_cfg(out_of_range.encode(), &cfg).is_err()
        );

        // A batch above MAX_BATCH_SIZE statements is rejected.
        let oversized = Message::<Sha256Digest, Signed<I>>::Batch(
            Batch::new(vec![
                Statement::Nullify(Round::new(
                    Epoch::new(1),
                    View::new(1)
                ));
                MAX_BATCH_SIZE + 1
            ])
            .unwrap(),
        );
        assert!(Message::<Sha256Digest, Signed<I>>::decode_cfg(oversized.encode(), &cfg).is_err());
    }

    let mut rng = test_rng();
    let ns = b"types_signed_bounds";

    let fx_ed = u_ed25519::fixture(&mut rng, ns, 4);
    let ed_sig = fx_ed.schemes[0]
        .sign::<Sha256Digest>(FinalizeSubject {
            id: &sample_candidate().id(),
        })
        .unwrap()
        .signature;
    check_signed_bounds(
        fx_ed.schemes.into_iter().map(Verifier::signed).collect(),
        Verifier::signed(fx_ed.verifier),
    );

    let fx_secp = u_secp256r1::fixture(&mut rng, ns, 4);
    check_signed_bounds(
        fx_secp.schemes.into_iter().map(Verifier::signed).collect(),
        Verifier::signed(fx_secp.verifier),
    );

    let fx_mpk = bls12381_multisig::fixture::<MinPk, _>(&mut rng, ns, 4);
    check_signed_bounds(
        fx_mpk.schemes.into_iter().map(Verifier::signed).collect(),
        Verifier::signed(fx_mpk.verifier),
    );

    let fx_msig = bls12381_multisig::fixture::<MinSig, _>(&mut rng, ns, 4);
    check_signed_bounds(
        fx_msig.schemes.into_iter().map(Verifier::signed).collect(),
        Verifier::signed(fx_msig.verifier),
    );

    let fx_tpk = bls12381_threshold::fixture::<MinPk, _>(&mut rng, ns, 4);
    check_signed_bounds(
        fx_tpk.schemes.into_iter().map(Verifier::signed).collect(),
        Verifier::signed(fx_tpk.verifier),
    );

    let fx_tsig = bls12381_threshold::fixture::<MinSig, _>(&mut rng, ns, 4);
    check_signed_bounds(
        fx_tsig.schemes.into_iter().map(Verifier::signed).collect(),
        Verifier::signed(fx_tsig.verifier),
    );

    let fx_ml = u_ml_dsa::fixture::<MlDsa65, _>(&mut rng, ns, 4);
    check_signed_bounds(
        fx_ml.schemes.into_iter().map(Verifier::signed).collect(),
        Verifier::signed(fx_ml.verifier),
    );

    let fx_fn = u_fn_dsa::fixture::<FnDsa512, _>(&mut rng, ns, 4);
    check_signed_bounds(
        fx_fn.schemes.into_iter().map(Verifier::signed).collect(),
        Verifier::signed(fx_fn.verifier),
    );

    // A Finalize statement from one mode fails to decode in the other mode.
    let cand = sample_candidate();
    let pure_batch = Batch::new(vec![Statement::Finalize(cand.clone(), Signature)]).unwrap();
    assert!(
        Batch::<Sha256Digest, Lazy<commonware_cryptography::ed25519::Signature>>::decode_cfg(
            pure_batch.encode(),
            &MAX_BATCH_SIZE,
        )
        .is_err(),
        "pure Finalize batch must fail signed decode"
    );
    let signed_batch = Batch::new(vec![Statement::Finalize(cand, ed_sig)]).unwrap();
    assert!(
        Batch::<Sha256Digest, Signature>::decode_cfg(signed_batch.encode(), &MAX_BATCH_SIZE)
            .is_err(),
        "signed Finalize batch must fail pure decode"
    );
}

#[test]
fn test_wide_signed_message_payload_bound() {
    // The bound grows with the committee for certificates that list their signers.
    assert!(
        signed_max_payload_size::<Sha256Digest, u_ed25519::Scheme<Ed25519PublicKey>>(1000)
            > signed_max_payload_size::<Sha256Digest, u_ed25519::Scheme<Ed25519PublicKey>>(4)
    );

    // With 600 signers the widest certificate exceeds the full batch bound, so the
    // finalization term sets the payload limit, and the limit is tight for it.
    let n = 600u32;
    let cand = Candidate::new(
        Round::new(Epoch::new(u64::MAX), View::new(u64::MAX - 1)),
        View::new(u64::MAX - 2),
        Id::new(digest(33)),
        digest(44),
    );
    let inner = commonware_cryptography::ed25519::certificate::Certificate::new(
        commonware_cryptography::certificate::Signers::new(n, (0..n).map(Participant::new))
            .unwrap(),
        (0..n)
            .map(|_| Lazy::deferred(&mut Bytes::from(vec![7u8; 64]), ()))
            .collect(),
    );
    let wide: Message<Sha256Digest, Signed<u_ed25519::Scheme<Ed25519PublicKey>>> =
        Message::Finalization {
            proposal: cand.proposal(),
            certificate: Certificate::finalization(cand.parent_id, inner),
        };
    let bytes = wide.encode();
    let bound = signed_max_payload_size::<Sha256Digest, u_ed25519::Scheme<Ed25519PublicKey>>(n);
    assert!(bytes.len() > Batch::<Sha256Digest, Signature>::max_encode_size(MAX_BATCH_SIZE));
    assert!(bytes.len() <= bound && bound - bytes.len() < 20);
    let cfg = (MAX_BATCH_SIZE, (n as usize, n as usize));
    assert_eq!(
        Message::<Sha256Digest, Signed<u_ed25519::Scheme<Ed25519PublicKey>>>::decode_cfg(
            bytes, &cfg
        )
        .unwrap(),
        wide
    );
}
