//! Data-availability quorums, payment epochs, and receipts across suites.

use super::*;
use commonware_utils::NZU32;

#[test]
fn fault_models_match_the_codec_quorums() {
    for n in 1..=64u32 {
        let codec = CodecConfig::new(n as usize, 1, PathLimits::new(1, 0)).unwrap();
        let n = NZU32!(n);
        assert_eq!(
            Available::quorum(n) as usize,
            codec.da_quorum(),
            "the DA fault model must match the codec for n = {n}"
        );
        assert_eq!(
            NullifyFaults::quorum(n) as usize,
            codec.nullification_quorum(),
            "the nullification fault model must match the codec for n = {n}"
        );
        assert_eq!(
            N5f1::quorum(n) as usize,
            codec.view_quorum(),
            "the view fault model must match the codec for n = {n}"
        );

        // A DA certificate always has a correct signer holding the block, and a receipt needs
        // more signers than a certificate unless the committee tolerates no faults.
        assert!(
            codec.da_quorum() > codec.max_faults(),
            "a DA certificate must include a correct signer for n = {n}"
        );
        assert!(
            codec.da_quorum() <= codec.view_quorum(),
            "a receipt must need at least a DA quorum for n = {n}"
        );
    }
}

/// Returns the fixture's parameters, with payment chains when `payments` is set.
fn parameters(payments: bool) -> std::sync::Arc<Parameters> {
    let config = keys::test_config(
        SEED,
        NAMESPACE,
        PARTICIPANTS,
        (0..PARTICIPANTS).map(Participant::new).collect(),
        PathLimits::new(2, 2),
    );
    std::sync::Arc::new(
        std::sync::Arc::unwrap_or_clone(config.parameters().clone())
            .with_payments(payments)
            .unwrap(),
    )
}

fn identities() -> (
    Vec<Ed25519PrivateKey>,
    commonware_utils::ordered::Set<Ed25519PublicKey>,
) {
    let mut keys = (0..PARTICIPANTS)
        .map(|index| Ed25519PrivateKey::from_seed(u64::from(index) + 1))
        .collect::<Vec<_>>();
    keys.sort_by_key(|key| key.public_key());
    let set = commonware_utils::ordered::Set::try_from(
        keys.iter().map(|key| key.public_key()).collect::<Vec<_>>(),
    )
    .unwrap();
    (keys, set)
}

#[test]
fn fn_dsa_runs_payment_epochs() {
    let (network, _) = identities();
    let (keys, participants) =
        keys::signing_keys::<FnDsaPrivateKey<FnDsa512>>(&mut test_rng(), &network);
    for payments in [false, true] {
        let parameters = parameters(payments);
        assert!(FnDsa::verifier(&parameters, participants.clone()).is_ok());
        assert!(FnDsa::signer(&parameters, participants.clone(), keys[0].clone()).is_ok());
    }
}

#[test]
fn generic_new_checks_the_committee_and_the_local_signer() {
    let (network, _) = identities();
    let (keys, participants) =
        keys::signing_keys::<FnDsaPrivateKey<FnDsa512>>(&mut test_rng(), &network);
    let namespace = NAMESPACE;
    let available = parameters(false);
    let (ordinary, da, nullify) = (
        fn_dsa::ordinary::Scheme::verifier(namespace, participants.clone()),
        fn_dsa::da::Scheme::verifier(namespace, participants.clone()),
        fn_dsa::nullify::Scheme::verifier(namespace, participants.clone()),
    );
    assert!(Generic::<FnDsa>::from_identities(&available, ordinary, da, nullify).is_ok());

    // Roles over another committee size, or disagreeing on the local signer, are rejected.
    let (_, small) = keys::signing_keys::<FnDsaPrivateKey<FnDsa512>>(
        &mut test_rng(),
        &network[..network.len() - 1],
    );
    assert_eq!(
        Generic::<FnDsa>::from_identities(
            &available,
            fn_dsa::ordinary::Scheme::verifier(namespace, small),
            fn_dsa::da::Scheme::verifier(namespace, participants.clone()),
            fn_dsa::nullify::Scheme::verifier(namespace, participants.clone()),
        )
        .unwrap_err(),
        Error::Participants
    );
    assert_eq!(
        Generic::<FnDsa>::from_identities(
            &available,
            fn_dsa::ordinary::Scheme::signer(namespace, participants.clone(), keys[0].clone())
                .unwrap(),
            fn_dsa::da::Scheme::signer(namespace, participants.clone(), keys[1].clone()).unwrap(),
            fn_dsa::nullify::Scheme::signer(namespace, participants.clone(), keys[0].clone())
                .unwrap(),
        )
        .unwrap_err(),
        Error::Membership
    );
    assert_eq!(
        Generic::<FnDsa>::from_identities(
            &available,
            fn_dsa::ordinary::Scheme::signer(namespace, participants.clone(), keys[0].clone())
                .unwrap(),
            fn_dsa::da::Scheme::verifier(namespace, participants.clone()),
            fn_dsa::nullify::Scheme::signer(namespace, participants, keys[0].clone()).unwrap(),
        )
        .unwrap_err(),
        Error::Membership
    );
}

fn receipts_count_n_minus_f_signers<S: Suite>() {
    let committee = Committee::<S>::builder(SEED, PARTICIPANTS)
        .namespace(NAMESPACE)
        .limits(PathLimits::new(0, 0))
        .payments(true)
        .build();
    let codec = committee.codec();
    let (certificate_quorum, receipt_quorum) = (codec.da_quorum(), codec.view_quorum());
    assert!(certificate_quorum < receipt_quorum);
    assert_eq!(committee.verifier.receipt_quorum(), receipt_quorum);

    let header = committee.transaction_header(ChainId::new(0), digest(b"commitment", 0));
    let votes = committee
        .signers
        .iter()
        .map(|signer| signer.sign_da_vote(header.clone()).unwrap())
        .collect::<Vec<_>>();
    let mut rng = test_rng();
    let verifier = &committee.verifier;

    // A DA certificate counts its signers but is not a receipt.
    let certificate = verifier
        .assemble_da_certificate(&mut rng, &votes[..certificate_quorum], &Sequential)
        .unwrap();
    assert_eq!(
        verifier.da_signers(certificate.certificate()),
        Some(certificate_quorum)
    );
    assert!(!verifier.is_receipt(certificate.certificate()));
    assert!(verifier.verify_da_certificate(&mut rng, &certificate, &Sequential));
    assert!(!verifier.verify_receipt(&mut rng, &certificate, &Sequential));

    // A receipt needs exactly `n - f` votes.
    for count in [certificate_quorum, receipt_quorum - 1, receipt_quorum + 1] {
        assert_eq!(
            verifier
                .assemble_receipt(&mut rng, &votes[..count], &Sequential)
                .unwrap_err(),
            Error::Quorum,
            "a receipt must need exactly n - f votes, not {count}"
        );
    }
    let receipt = verifier
        .assemble_receipt(&mut rng, &votes[..receipt_quorum], &Sequential)
        .unwrap();
    assert_eq!(
        verifier.da_signers(receipt.certificate()),
        Some(receipt_quorum)
    );
    assert!(verifier.is_receipt(receipt.certificate()));
    assert!(verifier.verify_receipt(&mut rng, &receipt, &Sequential));
    assert!(verifier.verify_da_certificate(&mut rng, &receipt, &Sequential));

    // Every signer verifies the receipt, and it does not verify for another header.
    for signer in &committee.signers {
        assert!(signer.verify_receipt(&mut rng, &receipt, &Sequential));
    }
    let other = committee.transaction_header(ChainId::new(0), digest(b"commitment", 1));
    let moved = DaCertificate::<S, Digest>::new(other, receipt.certificate().clone());
    assert!(!verifier.verify_receipt(&mut rng, &moved, &Sequential));

    // A duplicated vote does not count twice.
    let mut duplicated = votes[..receipt_quorum - 1].to_vec();
    duplicated.push(votes[0].clone());
    assert!(
        verifier
            .assemble_receipt(&mut rng, &duplicated, &Sequential)
            .is_err()
    );
}

#[test]
fn attributable_suites_form_receipts_from_n_minus_f_votes() {
    receipts_count_n_minus_f_signers::<Mock>();
    receipts_count_n_minus_f_signers::<MlDsa>();
    receipts_count_n_minus_f_signers::<FnDsa>();
    receipts_count_n_minus_f_signers::<FnDsa<FnDsa1024>>();
}

#[test]
fn receipts_require_payment_lanes_in_the_verifying_epoch() {
    for participants in [2, PARTICIPANTS] {
        let committee = |payments| {
            let mut limits = vec![PathLimits::new(2, 1); participants as usize];
            limits[1] = PathLimits::new(0, 0);
            Committee::<FnDsa>::builder(SEED, participants)
                .namespace(NAMESPACE)
                .chain_limits(limits)
                .payments(payments)
                .build()
        };
        let mixed = committee(true);
        let disabled = committee(false);
        let mut rng = test_rng();
        for chain in [ChainId::new(0), ChainId::new(1)] {
            let header = mixed.transaction_header(chain, digest(b"receipt", 0));
            let votes = mixed
                .signers
                .iter()
                .take(mixed.verifier.receipt_quorum())
                .map(|signer| signer.sign_da_vote(header.clone()).unwrap())
                .collect::<Vec<_>>();

            // Count the same authentic signatures under each lane policy.
            let paying = Committee::<FnDsa>::builder(SEED, participants)
                .namespace(NAMESPACE)
                .limits(PathLimits::new(0, 0))
                .payments(true)
                .build();
            let receipt = paying
                .verifier
                .assemble_receipt(&mut rng, &votes, &Sequential)
                .unwrap();
            for verifier in [&mixed.verifier, &disabled.verifier] {
                let expected = verifier.parameters().payment_chain(chain);
                assert!(verifier.verify_da_certificate(&mut rng, &receipt, &Sequential));
                assert_eq!(
                    verifier.verify_receipt(&mut rng, &receipt, &Sequential),
                    expected
                );
                assert_eq!(
                    verifier
                        .assemble_receipt(&mut rng, &votes, &Sequential)
                        .is_ok(),
                    expected
                );
            }
        }
    }
}
