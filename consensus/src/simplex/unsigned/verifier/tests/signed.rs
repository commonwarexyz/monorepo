use super::{super::signed::FINALIZE_NAMESPACE_SUFFIX, *};
use commonware_cryptography::bls12381::primitives::variant::{MinPk, MinSig};
use commonware_cryptography_fn_dsa::FnDsa512;
use commonware_cryptography_ml_dsa::MlDsa65;
use commonware_utils::{TryCollect as _, non_empty, ordered::BiMap};

const TEST_NS: &[u8] = b"unsigned_signed_finalize_scheme_test";

/// Returns whether one signature verifies for `id` in a quorum attempt that cannot assemble.
fn signature_verifies<I>(
    verifier: &Verifier<I::Name, Signed<I>>,
    signer: Participant,
    id: &Id,
    signature: &Lazy<I::Signature>,
) -> bool
where
    I: Signer
        + UnboundedCodec
        + for<'a> CryptoVerifier<Subject<'a, Sha256Digest> = FinalizeSubject<'a>, Faults = N3f1>,
    I::Certificate: 'static,
{
    let mut generator = Signed::<I>::generator(&mut test_rng());
    match verifier
        .finalizer()
        .optimistic_assemble(&mut generator, id, &[(signer, signature)], &[])
    {
        Ok(_) => true,
        Err((verified, invalid)) => {
            assert_eq!(
                verified.len() + invalid.len(),
                1,
                "one verdict per signature"
            );
            verified == [signer]
        }
    }
}

#[test]
fn test_signed_transfer() {
    type SignedEd = Verifier<PublicKey, Signed<ed25519::Scheme<PublicKey>>>;
    assert_eq!(
        <SignedEd as CertificateVerifier<Sha256Digest>>::TRANSFER,
        Transfer::Finalizations
    );
    assert!(<SignedEd as CertificateVerifier<Sha256Digest>>::TRANSFER.finalizations());
    assert_eq!(
        <Verifier<PublicKey> as CertificateVerifier<Sha256Digest>>::TRANSFER,
        Transfer::Nothing
    );
}

#[test]
fn test_signed_finalize_all_inner_schemes_verify_and_fail_closed() {
    fn check_inner<I>(
        rng: &mut impl CryptoRng,
        schemes: Vec<Verifier<I::Name, Signed<I>>>,
        verifier: Verifier<I::Name, Signed<I>>,
    ) where
        I: Signer
            + UnboundedCodec
            + for<'a> CryptoVerifier<Subject<'a, Sha256Digest> = FinalizeSubject<'a>, Faults = N3f1>,
        I::Certificate: 'static,
    {
        let proposal = sample_proposal();
        let parent_id = Id::new(Sha256Digest::from([3u8; 32]));
        let cand = Candidate::new(proposal.round, proposal.parent, parent_id, proposal.payload);
        let id = cand.id();

        assert_eq!(verifier.me(), None);
        for (index, signer) in schemes.iter().enumerate() {
            assert_eq!(signer.participants(), verifier.participants());
            assert_eq!(
                signer.me(),
                Some(Membership::Signer(Participant::from_usize(index)))
            );
        }

        // Three of the four participants sign the same candidate.
        let votes: Vec<_> = schemes
            .iter()
            .take(3)
            .enumerate()
            .map(|(i, s)| {
                let sig = s.finalizer().sign(&id).expect("signer produces signature");
                assert!(signature_verifies(
                    &verifier,
                    Participant::from_usize(i),
                    &id,
                    &sig
                ));
                (Participant::from_usize(i), sig)
            })
            .collect();
        assert!(verifier.finalizer().sign(&id).is_none());

        let inner_cert = verifier
            .finalizer()
            .assemble(votes.clone().into_iter())
            .expect("quorum assembles");

        // Assembling from all n > Q valid signatures also succeeds and verifies.
        let mut all_votes = votes;
        let extra_idx = 3usize;
        all_votes.push((
            Participant::from_usize(extra_idx),
            schemes[extra_idx]
                .finalizer()
                .sign(&id)
                .expect("extra signer signs"),
        ));
        let over_q_inner = verifier
            .finalizer()
            .assemble(all_votes.into_iter())
            .expect("more than Q signatures assemble");
        let over_q_cert = Certificate::finalization(parent_id, over_q_inner);
        assert!(verifier.verify_certificate(
            rng,
            Subject::Finalize {
                proposal: &proposal
            },
            &over_q_cert,
            &Sequential,
        ));
        let cert = Certificate::finalization(parent_id, inner_cert.clone());
        let fin = Finalization::<Verifier<I::Name, Signed<I>>, Sha256Digest> {
            proposal: proposal.clone(),
            certificate: cert.clone(),
        };

        // A proposal at view 0, at the last view, or with a parent at or above its view never
        // verifies, even with a quorum of valid signatures over its candidate id.
        for (view, parent) in [(0, 0), (u64::MAX, 4), (5, 5), (5, 6)] {
            let bad = Proposal::new(
                Round::new(proposal.epoch(), View::new(view)),
                View::new(parent),
                proposal.payload,
            );
            let bad_id = Candidate::new(bad.round, bad.parent, parent_id, bad.payload).id();
            let signatures = schemes.iter().take(3).enumerate().map(|(i, s)| {
                (
                    Participant::from_usize(i),
                    s.finalizer().sign(&bad_id).expect("signer signs"),
                )
            });
            let bad_cert = Certificate::finalization(
                parent_id,
                verifier
                    .finalizer()
                    .assemble(signatures)
                    .expect("quorum assembles"),
            );
            assert!(!verifier.verify_certificate(
                rng,
                Subject::Finalize { proposal: &bad },
                &bad_cert,
                &Sequential,
            ));
        }

        // Finalization verifies through Finalization::verify and Scoped.
        assert!(fin.verify(rng, &verifier, &Sequential));
        let scoped = Scoped::verifier(Arc::new(verifier.clone()));
        assert!(fin.verify(rng, &scoped, &Sequential));
        assert_eq!(
            verifier.verify_certificates(
                rng,
                &[(
                    Subject::Finalize {
                        proposal: &proposal
                    },
                    &cert
                )],
                &Sequential,
            ),
            vec![true]
        );

        // Codec round-trip respects max_certificate_size and codec config.
        let encoded = cert.encode();
        let n = u32::try_from(verifier.participants().len()).unwrap();
        assert!(encoded.len() <= Verifier::<I::Name, Signed<I>>::max_certificate_size(n));
        let decoded = Certificate::<I::Certificate>::decode_cfg(
            encoded,
            &verifier.certificate_codec_config(),
        )
        .expect("signed certificate decodes");
        assert_eq!(decoded, cert);

        // Wrong parent_id fails verification.
        let bad_parent =
            Certificate::finalization(Id::new(Sha256Digest::from([99u8; 32])), inner_cert);
        assert!(!verifier.verify_certificate(
            rng,
            Subject::Finalize {
                proposal: &proposal
            },
            &bad_parent,
            &Sequential,
        ));

        // Different proposal and different epoch both fail verification.
        let other_proposal = Proposal::new(
            proposal.round,
            proposal.parent,
            Sha256Digest::from([8u8; 32]),
        );
        assert!(!verifier.verify_certificate(
            rng,
            Subject::Finalize {
                proposal: &other_proposal,
            },
            &cert,
            &Sequential,
        ));
        let other_epoch_proposal = Proposal::new(
            Round::new(Epoch::new(99), proposal.view()),
            proposal.parent,
            proposal.payload,
        );
        assert!(!verifier.verify_certificate(
            rng,
            Subject::Finalize {
                proposal: &other_epoch_proposal,
            },
            &cert,
            &Sequential,
        ));

        // Non-Finalize subjects fail closed even with a real Finalization certificate.
        assert!(!verifier.verify_certificate(
            rng,
            Subject::Notarize {
                proposal: &proposal
            },
            &cert,
            &Sequential,
        ));
        assert!(!verifier.verify_certificate(
            rng,
            Subject::Nullify::<Sha256Digest> {
                round: proposal.round,
            },
            &cert,
            &Sequential,
        ));

        // Local Receipt fails closed even on Subject::Finalize.
        let receipt = verifier
            .receipt([0, 1, 2].map(Participant::new))
            .expect("receipt builds");
        assert!(!verifier.verify_certificate(
            rng,
            Subject::Finalize {
                proposal: &proposal
            },
            &receipt,
            &Sequential,
        ));
        let finalize = Subject::Finalize {
            proposal: &proposal,
        };
        let notarize = Subject::Notarize {
            proposal: &proposal,
        };
        assert_eq!(
            verifier.verify_certificates(
                rng,
                &[
                    (finalize, &cert),
                    (finalize, &receipt),
                    (notarize, &cert),
                    (finalize, &bad_parent),
                    (finalize, &cert)
                ],
                &Sequential,
            ),
            vec![true, false, false, false, true]
        );
    }

    let mut rng = test_rng();

    let fx_ed = signed_ed25519_fixture(&mut rng, TEST_NS, 4);
    check_inner(&mut rng, fx_ed.schemes, fx_ed.verifier);

    let fx_secp = secp256r1::fixture(&mut rng, TEST_NS, 4);
    check_inner(
        &mut rng,
        fx_secp.schemes.into_iter().map(Verifier::signed).collect(),
        Verifier::signed(fx_secp.verifier),
    );

    let fx_m_pk = bls12381_multisig::fixture::<MinPk, _>(&mut rng, TEST_NS, 4);
    check_inner(
        &mut rng,
        fx_m_pk.schemes.into_iter().map(Verifier::signed).collect(),
        Verifier::signed(fx_m_pk.verifier),
    );

    let fx_m_sig = bls12381_multisig::fixture::<MinSig, _>(&mut rng, TEST_NS, 4);
    check_inner(
        &mut rng,
        fx_m_sig.schemes.into_iter().map(Verifier::signed).collect(),
        Verifier::signed(fx_m_sig.verifier),
    );

    let fx_t_pk = bls12381_threshold::fixture::<MinPk, _>(&mut rng, TEST_NS, 4);
    check_inner(
        &mut rng,
        fx_t_pk.schemes.into_iter().map(Verifier::signed).collect(),
        Verifier::signed(fx_t_pk.verifier),
    );

    let fx_t_sig = bls12381_threshold::fixture::<MinSig, _>(&mut rng, TEST_NS, 4);
    check_inner(
        &mut rng,
        fx_t_sig.schemes.into_iter().map(Verifier::signed).collect(),
        Verifier::signed(fx_t_sig.verifier),
    );

    let fx_ml = ml_dsa::fixture::<MlDsa65, _>(&mut rng, TEST_NS, 4);
    check_inner(
        &mut rng,
        fx_ml.schemes.into_iter().map(Verifier::signed).collect(),
        Verifier::signed(fx_ml.verifier),
    );

    let fx_fn = fn_dsa::fixture::<FnDsa512, _>(&mut rng, TEST_NS, 4);
    check_inner(
        &mut rng,
        fx_fn.schemes.into_iter().map(Verifier::signed).collect(),
        Verifier::signed(fx_fn.verifier),
    );
}

#[test]
fn test_certificate_only_verifier_all_inner_schemes() {
    fn check_light_client<I, V>(
        rng: &mut impl CryptoRng,
        signers: &[Verifier<I::Name, Signed<I>>],
        cert_verifier: FinalizationVerifier<V>,
    ) where
        I: Signer
            + UnboundedCodec
            + for<'a> CryptoVerifier<Subject<'a, Sha256Digest> = FinalizeSubject<'a>, Faults = N3f1>,
        I::Certificate: 'static,
        V: for<'a> CryptoVerifier<
                Subject<'a, Sha256Digest> = FinalizeSubject<'a>,
                Faults = N3f1,
                Certificate = I::Certificate,
            >,
    {
        let proposal = sample_proposal();
        let parent_id = Id::new(Sha256Digest::from([19u8; 32]));
        let cand = Candidate::new(proposal.round, proposal.parent, parent_id, proposal.payload);
        let id = cand.id();
        let votes = signers
            .iter()
            .take(3)
            .enumerate()
            .map(|(i, s)| (Participant::from_usize(i), s.finalizer().sign(&id).unwrap()));
        let inner_cert = signers[0]
            .finalizer()
            .assemble(votes)
            .expect("quorum assembles");
        let cert = Certificate::finalization(parent_id, inner_cert.clone());
        let fin = Finalization::<Verifier<I::Name, Signed<I>>, Sha256Digest> {
            proposal: proposal.clone(),
            certificate: cert.clone(),
        };

        // Light client verifies the finalization directly, via Scoped, and in a batch.
        assert!(fin.verify(rng, &cert_verifier, &Sequential));
        let scoped = Scoped::verifier(Arc::new(cert_verifier.clone()));
        assert!(fin.verify(rng, &scoped, &Sequential));
        assert_eq!(
            cert_verifier.verify_certificates(
                rng,
                &[(
                    Subject::Finalize {
                        proposal: &proposal
                    },
                    &cert
                )],
                &Sequential,
            ),
            vec![true]
        );

        // Codec decode of Certificate::Finalization succeeds with certificate_codec_config().
        let encoded = cert.encode();
        let decoded = Certificate::<I::Certificate>::decode_cfg(
            encoded,
            &cert_verifier.certificate_codec_config(),
        )
        .expect("light client decodes Finalization certificate");
        assert_eq!(decoded, cert);

        // Tampered parent_id, wrong epoch, and Receipt are rejected.
        let bad_parent =
            Certificate::finalization(Id::new(Sha256Digest::from([88u8; 32])), inner_cert);
        assert!(!cert_verifier.verify_certificate(
            rng,
            Subject::Finalize {
                proposal: &proposal
            },
            &bad_parent,
            &Sequential,
        ));
        let wrong_epoch_prop = Proposal::new(
            Round::new(Epoch::new(99), proposal.view()),
            proposal.parent,
            proposal.payload,
        );
        assert!(!cert_verifier.verify_certificate(
            rng,
            Subject::Finalize {
                proposal: &wrong_epoch_prop,
            },
            &cert,
            &Sequential,
        ));
        let receipt = signers[0]
            .receipt([0, 1, 2].map(Participant::new))
            .expect("receipt builds");
        assert!(!cert_verifier.verify_certificate(
            rng,
            Subject::Finalize {
                proposal: &proposal
            },
            &receipt,
            &Sequential,
        ));
    }

    let mut rng = test_rng();

    let fx_ed = ed25519::fixture(&mut rng, TEST_NS, 4);
    let ed_signers: Vec<_> = fx_ed.schemes.into_iter().map(Verifier::signed).collect();
    check_light_client(
        &mut rng,
        &ed_signers,
        FinalizationVerifier::new(fx_ed.verifier),
    );

    let fx_secp = secp256r1::fixture(&mut rng, TEST_NS, 4);
    let secp_signers: Vec<_> = fx_secp.schemes.into_iter().map(Verifier::signed).collect();
    check_light_client(
        &mut rng,
        &secp_signers,
        FinalizationVerifier::new(fx_secp.verifier),
    );

    let fx_mpk = bls12381_multisig::fixture::<MinPk, _>(&mut rng, TEST_NS, 4);
    let mpk_signers: Vec<_> = fx_mpk.schemes.into_iter().map(Verifier::signed).collect();
    check_light_client(
        &mut rng,
        &mpk_signers,
        FinalizationVerifier::new(fx_mpk.verifier),
    );

    let fx_msig = bls12381_multisig::fixture::<MinSig, _>(&mut rng, TEST_NS, 4);
    let msig_signers: Vec<_> = fx_msig.schemes.into_iter().map(Verifier::signed).collect();
    check_light_client(
        &mut rng,
        &msig_signers,
        FinalizationVerifier::new(fx_msig.verifier),
    );

    // A threshold light client needs only the group key.
    let fx_tpk = bls12381_threshold::fixture::<MinPk, _>(&mut rng, TEST_NS, 4);
    let tpk_identity = *fx_tpk.verifier.identity();
    let tpk_signers: Vec<_> = fx_tpk.schemes.into_iter().map(Verifier::signed).collect();
    let tpk_light = bls12381_threshold::CertificateVerifier::<MinPk>::new(TEST_NS, tpk_identity);
    check_light_client(&mut rng, &tpk_signers, FinalizationVerifier::new(tpk_light));

    let fx_tsig = bls12381_threshold::fixture::<MinSig, _>(&mut rng, TEST_NS, 4);
    let tsig_identity = *fx_tsig.verifier.identity();
    let tsig_signers: Vec<_> = fx_tsig.schemes.into_iter().map(Verifier::signed).collect();
    let tsig_light = bls12381_threshold::CertificateVerifier::<MinSig>::new(TEST_NS, tsig_identity);
    check_light_client(
        &mut rng,
        &tsig_signers,
        FinalizationVerifier::new(tsig_light),
    );

    let fx_ml = ml_dsa::fixture::<MlDsa65, _>(&mut rng, TEST_NS, 4);
    let ml_signers: Vec<_> = fx_ml.schemes.into_iter().map(Verifier::signed).collect();
    check_light_client(
        &mut rng,
        &ml_signers,
        FinalizationVerifier::new(fx_ml.verifier),
    );

    let fx_fn = fn_dsa::fixture::<FnDsa512, _>(&mut rng, TEST_NS, 4);
    let fn_signers: Vec<_> = fx_fn.schemes.into_iter().map(Verifier::signed).collect();
    check_light_client(
        &mut rng,
        &fn_signers,
        FinalizationVerifier::new(fx_fn.verifier),
    );
}

#[test]
fn test_finalize_namespace_separation_from_signed_engine_and_other_namespaces() {
    let mut rng = test_rng();
    let base_ns = b"app_ns";
    let other_ns = b"other_app_ns";

    assert_eq!(
        FINALIZE_NAMESPACE_SUFFIX,
        b"_COMMONWARE_CONSENSUS_SIMPLEX_UNSIGNED_FINALIZE_ID"
    );

    // Generate one shared Ed25519 committee and key set.
    let associated =
        commonware_cryptography::ed25519::certificate::mocks::participants(&mut rng, 4);
    let participants = associated.keys().clone();
    let priv_keys: Vec<_> = participants
        .iter()
        .map(|pk| associated.get_value(pk).unwrap().clone())
        .collect();

    let participants = BiMap::from(participants);
    // Use the same keys under both application namespaces.
    let u_schemes_base: Vec<_> = priv_keys
        .iter()
        .map(|sk| {
            Verifier::signed(
                ed25519::Scheme::signer(base_ns, participants.clone(), sk.clone()).unwrap(),
            )
        })
        .collect();
    let u_verifier_base =
        Verifier::signed(ed25519::Scheme::verifier(base_ns, participants.clone()));
    let member = Verifier::signed(
        ed25519::Scheme::member(base_ns, participants.clone(), &priv_keys[1].public_key()).unwrap(),
    );
    assert_eq!(member.me(), Some(Membership::Member(Participant::new(1))));
    assert_eq!(member.participants(), u_verifier_base.participants());
    assert!(member.finalizer().sign(&Id::ZERO).is_none());

    let u_schemes_other: Vec<_> = priv_keys
        .iter()
        .map(|sk| {
            Verifier::signed(
                ed25519::Scheme::signer(other_ns, participants.clone(), sk.clone()).unwrap(),
            )
        })
        .collect();

    // Try signed Simplex with both the base and the extended namespace.
    let signed_ns_extended = union(base_ns, FINALIZE_NAMESPACE_SUFFIX);
    let s_verifier_base =
        crate::simplex::scheme::ed25519::Scheme::verifier(base_ns, participants.clone());
    let s_verifier_ext = crate::simplex::scheme::ed25519::Scheme::verifier(
        &signed_ns_extended,
        participants.clone(),
    );
    let s_schemes_base: Vec<_> = priv_keys
        .iter()
        .map(|sk| {
            crate::simplex::scheme::ed25519::Scheme::signer(
                base_ns,
                participants.clone(),
                sk.clone(),
            )
            .unwrap()
        })
        .collect();

    let proposal = sample_proposal();
    let parent_id = Id::new(Sha256Digest::from([12u8; 32]));
    let cand = Candidate::new(proposal.round, proposal.parent, parent_id, proposal.payload);
    let id = cand.id();

    // Reject votes and certificates from another application namespace.
    let other_votes: Vec<_> = (0..3usize)
        .map(|i| {
            let sig = u_schemes_other[i].finalizer().sign(&id).unwrap();
            assert!(!signature_verifies(
                &u_verifier_base,
                Participant::from_usize(i),
                &id,
                &sig
            ));
            (Participant::from_usize(i), sig)
        })
        .collect();
    let other_inner = u_schemes_other[0]
        .finalizer()
        .assemble(other_votes.into_iter())
        .unwrap();
    let other_cert = Certificate::finalization(parent_id, other_inner);
    assert!(!u_verifier_base.verify_certificate(
        &mut rng,
        Subject::Finalize {
            proposal: &proposal
        },
        &other_cert,
        &Sequential,
    ));

    // A signature on the same ID in signed Simplex's namespace must fail.
    let signed_finalize_ns = crate::simplex::scheme::finalize_namespace(base_ns);
    let cross_raw_votes: Vec<_> = (0..3usize)
        .map(|i| {
            let sig = priv_keys[i].sign(&signed_finalize_ns, id.as_ref()).into();
            assert!(!signature_verifies(
                &u_verifier_base,
                Participant::from_usize(i),
                &id,
                &sig
            ));
            (Participant::from_usize(i), sig)
        })
        .collect();
    let cross_raw_inner = u_verifier_base
        .finalizer()
        .assemble(cross_raw_votes.into_iter())
        .unwrap();
    let cross_raw_cert = Certificate::finalization(parent_id, cross_raw_inner);
    assert!(!u_verifier_base.verify_certificate(
        &mut rng,
        Subject::Finalize {
            proposal: &proposal
        },
        &cross_raw_cert,
        &Sequential,
    ));

    // Each engine rejects the other engine's proofs for the same proposal.
    let s_atts: Vec<_> = s_schemes_base
        .iter()
        .take(3)
        .map(|s| {
            s.sign::<Sha256Digest>(Subject::Finalize {
                proposal: &proposal,
            })
            .unwrap()
        })
        .collect();
    let s_votes_as_raw: Vec<_> = s_atts
        .iter()
        .map(|a| (a.signer, a.signature.clone()))
        .collect();
    for (signer, sig) in &s_votes_as_raw {
        assert!(!signature_verifies(&u_verifier_base, *signer, &id, sig));
    }
    let s_cert = s_verifier_base
        .assemble(non_empty![@s_atts], &Sequential)
        .unwrap();
    let wrapped_s_cert = Certificate::finalization(parent_id, s_cert);
    assert!(!u_verifier_base.verify_certificate(
        &mut rng,
        Subject::Finalize {
            proposal: &proposal
        },
        &wrapped_s_cert,
        &Sequential,
    ));

    let u_votes: Vec<_> = (0..3usize)
        .map(|i| {
            (
                Participant::from_usize(i),
                u_schemes_base[i].finalizer().sign(&id).unwrap(),
            )
        })
        .collect();
    let u_inner = u_verifier_base
        .finalizer()
        .assemble(u_votes.into_iter())
        .unwrap();
    assert!(!s_verifier_base.verify_certificate(
        &mut rng,
        Subject::Finalize {
            proposal: &proposal
        },
        &u_inner,
        &Sequential,
    ));
    assert!(!s_verifier_ext.verify_certificate(
        &mut rng,
        Subject::Finalize {
            proposal: &proposal
        },
        &u_inner,
        &Sequential,
    ));
}

/// Checks that the inner scheme `I` (wrapped in [`Signed`]) and the signed Simplex scheme `S`,
/// built over the same keys, accept neither the other's `Finalize` signatures nor its
/// certificates. `raw` signs a message under a namespace with the key of a participant.
fn check_cross_engine_rejection<I, S>(
    rng: &mut impl CryptoRng,
    u_schemes: &[Verifier<PublicKey, Signed<I>>],
    u_verifier: &Verifier<PublicKey, Signed<I>>,
    s_schemes: &[S],
    s_verifier: &S,
    raw: impl Fn(usize, &[u8], &[u8]) -> I::Signature,
) where
    I: Signer<Name = PublicKey>
        + UnboundedCodec
        + for<'a> CryptoVerifier<Subject<'a, Sha256Digest> = FinalizeSubject<'a>, Faults = N3f1>,
    I::Certificate: 'static,
    S: CertificateVerifier<Sha256Digest, Certificate = I::Certificate>
        + Signer<Signature = I::Signature>,
{
    let proposal = sample_proposal();
    let parent_id = Id::new(Sha256Digest::from([12u8; 32]));
    let cand = Candidate::new(proposal.round, proposal.parent, parent_id, proposal.payload);
    let id = cand.id();
    let finalize = Subject::Finalize {
        proposal: &proposal,
    };

    // Each engine accepts its own certificate, and a raw signature under the signed-finalize
    // namespace verifies here, so both engines use the keys that `raw` signs with.
    let u_votes = u_schemes
        .iter()
        .take(3)
        .enumerate()
        .map(|(i, s)| (Participant::from_usize(i), s.finalizer().sign(&id).unwrap()));
    let u_inner = u_verifier.finalizer().assemble(u_votes).unwrap();
    let u_cert = Certificate::finalization(parent_id, u_inner.clone());
    assert!(u_verifier.verify_certificate(rng, finalize, &u_cert, &Sequential));
    let s_atts: Vec<_> = s_schemes
        .iter()
        .take(3)
        .map(|s| s.sign::<Sha256Digest>(finalize).unwrap())
        .collect();
    let s_cert = s_verifier
        .assemble(non_empty![@s_atts.clone()], &Sequential)
        .unwrap();
    assert!(s_verifier.verify_certificate::<_, Sha256Digest>(rng, finalize, &s_cert, &Sequential));
    let own_ns = union(TEST_NS, FINALIZE_NAMESPACE_SUFFIX);
    assert!(signature_verifies(
        u_verifier,
        Participant::new(0),
        &id,
        &Lazy::new(raw(0, &own_ns, id.as_ref())),
    ));

    // A signed Simplex Finalize signature or certificate does not verify here.
    for att in &s_atts {
        assert!(!signature_verifies(
            u_verifier,
            att.signer,
            &id,
            &att.signature
        ));
    }
    let wrapped = Certificate::finalization(parent_id, s_cert);
    assert!(!u_verifier.verify_certificate(rng, finalize, &wrapped, &Sequential));

    // A raw signature over the same id under signed Simplex's finalize namespace does not
    // verify here.
    let signed_finalize_ns = crate::simplex::scheme::finalize_namespace(TEST_NS);
    for i in 0..3 {
        let sig = Lazy::new(raw(i, &signed_finalize_ns, id.as_ref()));
        assert!(!signature_verifies(
            u_verifier,
            Participant::from_usize(i),
            &id,
            &sig
        ));
    }

    // A signed-finalize certificate does not verify under signed Simplex.
    assert!(!s_verifier.verify_certificate::<_, Sha256Digest>(
        rng,
        finalize,
        &u_inner,
        &Sequential
    ));
}

#[test]
fn test_ml_dsa_and_fn_dsa_finalize_namespace_separation_from_signed_engine() {
    let mut rng = test_rng();
    let identities =
        commonware_cryptography::ed25519::certificate::mocks::participants(&mut rng, 4);

    let keys: Vec<_> = (0..4)
        .map(|_| commonware_cryptography_ml_dsa::PrivateKey::<MlDsa65>::random(&mut rng))
        .collect();
    let signers: BiMap<_, _> = identities
        .keys()
        .clone()
        .into_iter()
        .zip(keys.iter().map(|k| k.public_key()))
        .try_collect()
        .unwrap();
    let u_schemes: Vec<_> = keys
        .iter()
        .map(|k| {
            Verifier::signed(ml_dsa::Scheme::signer(TEST_NS, signers.clone(), k.clone()).unwrap())
        })
        .collect();
    let s_schemes: Vec<_> = keys
        .iter()
        .map(|k| {
            crate::simplex::scheme::ml_dsa::Scheme::signer(TEST_NS, signers.clone(), k.clone())
                .unwrap()
        })
        .collect();
    check_cross_engine_rejection(
        &mut rng,
        &u_schemes,
        &Verifier::signed(ml_dsa::Scheme::verifier(TEST_NS, signers.clone())),
        &s_schemes,
        &crate::simplex::scheme::ml_dsa::Scheme::verifier(TEST_NS, signers),
        |i, ns, msg| keys[i].sign(ns, msg),
    );

    let keys: Vec<_> = (0..4)
        .map(|_| commonware_cryptography_fn_dsa::PrivateKey::<FnDsa512>::random(&mut rng))
        .collect();
    let signers: BiMap<_, _> = identities
        .keys()
        .clone()
        .into_iter()
        .zip(keys.iter().map(|k| k.public_key()))
        .try_collect()
        .unwrap();
    let u_schemes: Vec<_> = keys
        .iter()
        .map(|k| {
            Verifier::signed(fn_dsa::Scheme::signer(TEST_NS, signers.clone(), k.clone()).unwrap())
        })
        .collect();
    let s_schemes: Vec<_> = keys
        .iter()
        .map(|k| {
            crate::simplex::scheme::fn_dsa::Scheme::signer(TEST_NS, signers.clone(), k.clone())
                .unwrap()
        })
        .collect();
    check_cross_engine_rejection(
        &mut rng,
        &u_schemes,
        &Verifier::signed(fn_dsa::Scheme::verifier(TEST_NS, signers.clone())),
        &s_schemes,
        &crate::simplex::scheme::fn_dsa::Scheme::verifier(TEST_NS, signers),
        |i, ns, msg| keys[i].sign(ns, msg),
    );
}

#[test]
fn test_signed_optimistic_assemble_and_handover_check() {
    let mut rng = test_rng();
    let fx = ed25519::fixture(&mut rng, TEST_NS, 4);
    let verifier = Verifier::signed(fx.verifier);
    let schemes: Vec<_> = fx.schemes.into_iter().map(Verifier::signed).collect();
    let proposal = sample_proposal();
    let parent_id = Id::new(Sha256Digest::from([5u8; 32]));
    let cand = Candidate::new(proposal.round, proposal.parent, parent_id, proposal.payload);
    let id = cand.id();
    let signatures: Vec<_> = schemes
        .iter()
        .enumerate()
        .map(|(i, s)| (Participant::from_usize(i), s.finalizer().sign(&id).unwrap()))
        .collect();
    let signatures: Vec<_> = signatures.iter().map(|(p, s)| (*p, s)).collect();
    let mut generator = Signed::<ed25519::Scheme<PublicKey>>::generator(&mut rng);

    // Three valid pending signatures assemble a certificate that a third party accepts.
    let inner = verifier
        .finalizer()
        .optimistic_assemble(&mut generator, &id, &signatures[..3], &[])
        .expect("valid quorum assembles");
    assert!(
        verifier
            .finalizer()
            .verify_handover_certificate(&mut generator, &id, &inner)
    );
    let cert = Certificate::finalization(parent_id, inner.clone());
    assert!(verifier.verify_certificate(
        &mut rng,
        Subject::Finalize {
            proposal: &proposal
        },
        &cert,
        &Sequential,
    ));

    // A quorum of one pending and two verified signatures assembles.
    assert!(
        verifier
            .finalizer()
            .optimistic_assemble(&mut generator, &id, &signatures[2..3], &signatures[..2])
            .is_ok()
    );

    // A signature over another id and a deferred signature of arbitrary bytes each get a
    // verdict of invalid, and the call returns the valid signer as verified.
    let other = Id::new(Sha256Digest::from([6u8; 32]));
    let wrong = schemes[1].finalizer().sign(&other).unwrap();
    let mut garbage = Bytes::from(vec![
        0xFFu8;
        commonware_cryptography::ed25519::Signature::SIZE
    ]);
    let malformed = Lazy::deferred(&mut garbage, ());
    let pending = [
        signatures[0],
        (Participant::new(1), &wrong),
        (Participant::new(2), &malformed),
    ];
    let (verified, invalid) = verifier
        .finalizer()
        .optimistic_assemble(&mut generator, &id, &pending, &[])
        .expect_err("invalid signatures cannot assemble");
    assert_eq!(verified, vec![Participant::new(0)]);
    assert_eq!(invalid, vec![Participant::new(1), Participant::new(2)]);

    // A certificate over another candidate fails the hand-over check.
    assert!(
        !verifier
            .finalizer()
            .verify_handover_certificate(&mut generator, &other, &inner)
    );

    // Through the secp256r1 adapter, a fixed-width signature with zero scalars fails to
    // decode. It gets an invalid verdict, and the two valid signatures verify.
    let fx = secp256r1::fixture(&mut rng, TEST_NS, 4);
    let verifier = Verifier::signed(fx.verifier);
    let secp: Vec<_> = fx.schemes.into_iter().map(Verifier::signed).collect();
    let mut generator = Signed::<secp256r1::Scheme<PublicKey>>::generator(&mut rng);
    let valid: Vec<_> = secp[..2]
        .iter()
        .map(|s| s.finalizer().sign(&id).unwrap())
        .collect();
    let zero = Lazy::deferred(
        &mut Bytes::from(vec![
            0u8;
            <secp256r1::Scheme<PublicKey> as Attester>::Signature::SIZE
        ]),
        (),
    );
    assert!(zero.get().is_none());
    let pending = [
        (Participant::new(0), &valid[0]),
        (Participant::new(1), &valid[1]),
        (Participant::new(2), &zero),
    ];
    let (verified, invalid) = verifier
        .finalizer()
        .optimistic_assemble(&mut generator, &id, &pending, &[])
        .expect_err("an undecodable signature cannot assemble");
    assert_eq!(verified, vec![Participant::new(0), Participant::new(1)]);
    assert_eq!(invalid, vec![Participant::new(2)]);
}

#[test]
fn test_signed_retry_decodes_each_stored_signature_once() {
    let fx = ed25519::fixture(&mut test_rng(), TEST_NS, 4);
    let finalizer = Signed::new(counted::Counted(fx.schemes[0].clone()));
    let id = Id::new(Sha256Digest::from([1u8; 32]));
    let other = Id::new(Sha256Digest::from([2u8; 32]));
    // Each signature arrives as bytes and stays undecoded until a quorum attempt.
    let wire = |i: usize, id: &Id| {
        let attestation = fx.schemes[i]
            .sign::<Sha256Digest>(FinalizeSubject { id })
            .unwrap();
        let bytes = attestation.signature.encode().to_vec();
        Lazy::<counted::Sig>::deferred(&mut Bytes::from(bytes), ())
    };
    let (s0, s1, bad, s3) = (wire(0, &id), wire(1, &id), wire(2, &other), wire(3, &id));
    let p = Participant::new;
    let mut generator = Signed::<counted::Counted>::generator(&mut test_rng());
    let start = counted::decodes();

    // The first attempt decodes both pending signatures. One verifies, one does not.
    let verdicts = finalizer
        .optimistic_assemble(&mut generator, &id, &[(p(1), &s1), (p(2), &bad)], &[])
        .expect_err("two signatures cannot assemble");
    assert_eq!(verdicts, (vec![p(1)], vec![p(2)]));
    assert_eq!(counted::decodes() - start, 2);

    // The retry passes the stored verified signature again and decodes only the new ones.
    assert!(
        finalizer
            .optimistic_assemble(
                &mut generator,
                &id,
                &[(p(0), &s0), (p(3), &s3)],
                &[(p(1), &s1)]
            )
            .is_ok()
    );
    assert_eq!(counted::decodes() - start, 4);
}
