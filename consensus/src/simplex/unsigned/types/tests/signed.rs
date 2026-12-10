use super::*;

#[test]
fn test_signed_record_and_payload_size_bounds_and_cross_variant_batch_rejection() {
    fn check_signed_bounds<I>(
        schemes: Vec<Scheme<I::PublicKey, Signed<I>>>,
        verifier: Scheme<I::PublicKey, Signed<I>>,
    ) where
        I: CertificateScheme
            + for<'a> CertVerifier<Subject<'a, Sha256Digest> = FinalizeSubject<'a>, Faults = N3f1>,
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
                signers: fin_cert,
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

        // A full batch of 64 signed Finalize statements fits
        // max_payload_size::<Sha256Digest, Signed<I>>(n).
        let full_fin_batch =
            Batch::new(vec![Statement::Finalize(cand, sig0); MAX_BATCH_SIZE]).unwrap();
        let max_payload = max_payload_size::<Sha256Digest, Signed<I>>(n);
        let fin_bytes = full_fin_batch.encode();
        assert!(fin_bytes.len() <= max_payload);
        assert_eq!(
            Batch::<Sha256Digest, Lazy<I::Signature>>::decode_cfg(fin_bytes, &MAX_BATCH_SIZE)
                .unwrap(),
            full_fin_batch
        );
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
        fx_ed.schemes.into_iter().map(Scheme::signed).collect(),
        Scheme::signed(fx_ed.verifier),
    );

    let fx_secp = u_secp256r1::fixture(&mut rng, ns, 4);
    check_signed_bounds(
        fx_secp.schemes.into_iter().map(Scheme::signed).collect(),
        Scheme::signed(fx_secp.verifier),
    );

    let fx_mpk = bls12381_multisig::fixture::<MinPk, _>(&mut rng, ns, 4);
    check_signed_bounds(
        fx_mpk.schemes.into_iter().map(Scheme::signed).collect(),
        Scheme::signed(fx_mpk.verifier),
    );

    let fx_msig = bls12381_multisig::fixture::<MinSig, _>(&mut rng, ns, 4);
    check_signed_bounds(
        fx_msig.schemes.into_iter().map(Scheme::signed).collect(),
        Scheme::signed(fx_msig.verifier),
    );

    let fx_tpk = bls12381_threshold::fixture::<MinPk, _>(&mut rng, ns, 4);
    check_signed_bounds(
        fx_tpk.schemes.into_iter().map(Scheme::signed).collect(),
        Scheme::signed(fx_tpk.verifier),
    );

    let fx_tsig = bls12381_threshold::fixture::<MinSig, _>(&mut rng, ns, 4);
    check_signed_bounds(
        fx_tsig.schemes.into_iter().map(Scheme::signed).collect(),
        Scheme::signed(fx_tsig.verifier),
    );

    let fx_ml = u_ml_dsa::fixture::<MlDsa65, _>(&mut rng, ns, 4);
    check_signed_bounds(
        fx_ml.schemes.into_iter().map(Scheme::signed).collect(),
        Scheme::signed(fx_ml.verifier),
    );

    let fx_fn = u_fn_dsa::fixture::<FnDsa512, _>(&mut rng, ns, 4);
    check_signed_bounds(
        fx_fn.schemes.into_iter().map(Scheme::signed).collect(),
        Scheme::signed(fx_fn.verifier),
    );

    // Cross-variant Batch rejection: pure Finalize bytes fail signed decode and signed
    // Finalize bytes fail pure decode.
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

/// Fails if a pure engine can encode a message kind that its peers reject at decode.
#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "a pure engine sends batches only")]
fn test_pure_message_encodes_batches_only() {
    let have = Message::<Sha256Digest, Unsigned>::Have(Round::new(Epoch::new(0), View::new(1)));
    let _ = have.encode();
}

/// Checks the tags, the round trip and the payload bound of every message kind under each
/// inner scheme, and that the widest certificate sets the bound.
#[test]
fn test_signed_message_wire_format_and_bounds() {
    fn check_signed_message<I>(
        schemes: Vec<Scheme<I::PublicKey, Signed<I>>>,
        verifier: Scheme<I::PublicKey, Signed<I>>,
    ) where
        I: CertificateScheme
            + for<'a> CertVerifier<Subject<'a, Sha256Digest> = FinalizeSubject<'a>, Faults = N3f1>,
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
        let finalization: Finalization<Scheme<I::PublicKey, Signed<I>>, Sha256Digest> =
            Finalization {
                proposal: cand.proposal(),
                certificate: Certificate::finalization(cand.parent_id, inner),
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
        let max_payload = max_payload_size::<Sha256Digest, Signed<I>>(n);
        let full_batch = Batch::new(vec![Statement::Finalize(cand, sig0); MAX_BATCH_SIZE]).unwrap();
        let messages: Vec<Message<Sha256Digest, Signed<I>>> = vec![
            Message::Batch(full_batch.clone()),
            Message::Have(Round::new(Epoch::new(7), View::zero())),
            Message::Have(Round::new(Epoch::new(u64::MAX), View::new(u64::MAX - 1))),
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
            Message::Have(Round::new(Epoch::new(1), View::new(u64::MAX)));
        assert_eq!(
            Message::<Sha256Digest, Signed<I>>::decode_cfg(last_have.encode(), &cfg).unwrap(),
            last_have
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
    let ns = b"types_message_bounds";
    let fx_ed = u_ed25519::fixture(&mut rng, ns, 4);
    check_signed_message(
        fx_ed.schemes.into_iter().map(Scheme::signed).collect(),
        Scheme::signed(fx_ed.verifier),
    );
    let fx_secp = u_secp256r1::fixture(&mut rng, ns, 4);
    check_signed_message(
        fx_secp.schemes.into_iter().map(Scheme::signed).collect(),
        Scheme::signed(fx_secp.verifier),
    );
    let fx_mpk = bls12381_multisig::fixture::<MinPk, _>(&mut rng, ns, 4);
    check_signed_message(
        fx_mpk.schemes.into_iter().map(Scheme::signed).collect(),
        Scheme::signed(fx_mpk.verifier),
    );
    let fx_msig = bls12381_multisig::fixture::<MinSig, _>(&mut rng, ns, 4);
    check_signed_message(
        fx_msig.schemes.into_iter().map(Scheme::signed).collect(),
        Scheme::signed(fx_msig.verifier),
    );
    let fx_tpk = bls12381_threshold::fixture::<MinPk, _>(&mut rng, ns, 4);
    check_signed_message(
        fx_tpk.schemes.into_iter().map(Scheme::signed).collect(),
        Scheme::signed(fx_tpk.verifier),
    );
    let fx_tsig = bls12381_threshold::fixture::<MinSig, _>(&mut rng, ns, 4);
    check_signed_message(
        fx_tsig.schemes.into_iter().map(Scheme::signed).collect(),
        Scheme::signed(fx_tsig.verifier),
    );
    let fx_ml = u_ml_dsa::fixture::<MlDsa65, _>(&mut rng, ns, 4);
    check_signed_message(
        fx_ml.schemes.into_iter().map(Scheme::signed).collect(),
        Scheme::signed(fx_ml.verifier),
    );
    let fx_fn = u_fn_dsa::fixture::<FnDsa512, _>(&mut rng, ns, 4);
    check_signed_message(
        fx_fn.schemes.into_iter().map(Scheme::signed).collect(),
        Scheme::signed(fx_fn.verifier),
    );

    // The bound grows with the committee for certificates that list their signers.
    assert!(
        max_payload_size::<Sha256Digest, Signed<u_ed25519::Scheme>>(1000)
            > max_payload_size::<Sha256Digest, Signed<u_ed25519::Scheme>>(4)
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
    let inner = commonware_cryptography::ed25519::certificate::Certificate {
        signers: commonware_cryptography::certificate::Signers::new(
            n,
            (0..n).map(Participant::new),
        )
        .unwrap(),
        signatures: (0..n)
            .map(|_| Lazy::deferred(&mut Bytes::from(vec![7u8; 64]), ()))
            .collect(),
    };
    let wide: Message<Sha256Digest, Signed<u_ed25519::Scheme>> = Message::Finalization {
        proposal: cand.proposal(),
        certificate: Certificate::finalization(cand.parent_id, inner),
    };
    let bytes = wide.encode();
    let bound = max_payload_size::<Sha256Digest, Signed<u_ed25519::Scheme>>(n);
    assert!(bytes.len() > Batch::<Sha256Digest, Signature>::max_encode_size(MAX_BATCH_SIZE));
    assert!(bytes.len() <= bound && bound - bytes.len() < 20);
    let cfg = (MAX_BATCH_SIZE, (n as usize, n as usize));
    assert_eq!(
        Message::<Sha256Digest, Signed<u_ed25519::Scheme>>::decode_cfg(bytes, &cfg).unwrap(),
        wide
    );
}
