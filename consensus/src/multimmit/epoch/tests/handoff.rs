use super::*;

#[test]
fn successor_selects_the_exact_quorum_after_transfer() {
    let c = committee::<Old>(8);
    let shorter = close(&c, 2);
    let longer = close(&c, 3);
    assert_eq!(shorter.through(), 1);
    assert_eq!(longer.through(), 2);
    assert_ne!(shorter.id(), longer.id());
    let mut next = committee::<Next>(9);
    next.network_keys.clone_from(&c.network_keys);
    let sources = [Some(ChainId::new(0))];
    let alternatives = [longer.clone(), shorter.clone()];
    assert_eq!(
        next.config
            .clone()
            .open_successor(&sources, &alternatives, |q| q.id() != shorter.id()),
        Err(Error::Missing)
    );
    let preferred = next
        .config
        .clone()
        .open_successor(&sources, &alternatives, |_| true)
        .unwrap();
    assert!(preferred.opening());
    let other = next
        .config
        .clone()
        .open_successor(&sources, &[shorter.clone(), longer], |_| true)
        .unwrap();
    configure(&mut next, other);
    let proof = quorum(&next, leader(&next, 1), &[]);
    configure(&mut next, preferred);
    let selected = Selected::verify::<Sha256, _>(
        &next.config,
        &next.verifier,
        &proof,
        &mut test_rng(),
        &Sequential,
    )
    .unwrap();
    assert_eq!(selected.candidate().id(), shorter.id());
    let active = next.config.adopt(&selected).unwrap();
    assert!(!active.opening());
    assert_eq!(active.start_index(), 1);
    assert_eq!(active.genesis().tips(), shorter.tips());
    assert_eq!(active.clone().adopt(&selected).unwrap(), active);
}

#[test]
fn boundary_reopens_with_the_same_prefix_and_new_keys() {
    deterministic::Runner::default().start(|context| async move {
        let old = committee::<Old>(8);
        let c = close(&old, 3);
        let mut next = committee::<Next>(9);
        next.network_keys.clone_from(&old.network_keys);
        let opening = next
            .config
            .clone()
            .open_successor(&[Some(ChainId::new(0))], std::slice::from_ref(&c), |_| true)
            .unwrap();
        configure(&mut next, opening.clone());
        let witness = quorum(&next, leader(&next, 1), &[]);
        let mut archive = Epochs::<Sha256, _, Sequential>::default();
        archive
            .register(old.config.clone(), old.verifier.clone())
            .unwrap();
        archive
            .register(next.config.clone(), next.verifier.clone())
            .unwrap();
        let mut rng = test_rng();
        let first = archive
            .select(witness.encode(), &mut rng, &Sequential)
            .unwrap();
        let open = |selected| {
            Handoff::open(
                context.child("boundary"),
                "handoff",
                selected,
                OutputIndex::zero(),
            )
        };
        let mut transfer = open(first).await.unwrap();
        assert_eq!(transfer.activate(opening.clone()), Err(Error::Missing));
        let payment = Delivery::Payment {
            index: OutputIndex::new(1),
            block: c.tail()[0],
        };
        assert_eq!(transfer.pending(), Some(payment));
        transfer = transfer.acknowledge(payment).await.unwrap();
        drop(transfer);
        let (stored, witness) = Handoff::<_, D>::proofs(
            context.child("read"),
            "handoff",
            old.config.epoch(),
            1 << 20,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            archive
                .close(stored.clone(), &BTreeMap::new(), &mut rng, &Sequential)
                .unwrap(),
            c
        );
        let selected = archive.select(witness, &mut rng, &Sequential).unwrap();
        let mut transfer = open(selected.clone()).await.unwrap();
        let payment = Delivery::Payment {
            index: OutputIndex::new(2),
            block: c.tail()[1],
        };
        assert_eq!(transfer.pending(), Some(payment));
        transfer = transfer.acknowledge(payment).await.unwrap();
        let end = transfer.pending().unwrap();
        assert_eq!(
            end,
            Delivery::End {
                epoch: c.epoch(),
                through: OutputIndex::new(2),
                proof: c.id()
            }
        );
        drop(transfer);
        let transfer = open(selected).await.unwrap();
        assert_eq!(transfer.pending(), Some(end));
        let transfer = transfer.acknowledge(end).await.unwrap();
        let active = archive.activate(opening.epoch(), &transfer).unwrap();
        assert_eq!(active.start_index(), 2);
        configure(&mut next, active);
        check_payment_reference(&next, &archive, stored.clone());
        let third = finish_empty_epoch(&context, &mut archive, &next).await;
        check_historical_proof(&archive, &c, third, stored);
    });
}

type Archive = Epochs<Sha256, TestRng, Sequential>;

fn check_payment_reference(next: &Committee<Next>, archive: &Archive, stored: Bytes) {
    let active = &next.config;
    let mut rng = test_rng();
    let cut = active.genesis().tips()[0];
    let proof = quorum(next, leader(next, 1), &[]);
    let payment = |parent| {
        crate::multimmit::types::Context::new(active.epoch(), cut.chain(), Height::new(3), parent)
            .unwrap()
            .payment(proof.id::<Sha256>())
            .header(digest(b"successor", 3))
    };
    archive
        .payment_reference(
            &payment(cut.digest()),
            proof.encode(),
            &mut rng,
            &Sequential,
        )
        .unwrap();
    assert!(
        archive
            .payment_reference(
                &payment(digest(b"other cut", 2)),
                proof.encode(),
                &mut rng,
                &Sequential
            )
            .is_err()
    );
    assert!(
        archive
            .payment_reference(&payment(cut.digest()), stored, &mut rng, &Sequential)
            .is_err()
    );
}

async fn finish_empty_epoch(
    context: &deterministic::Context,
    archive: &mut Archive,
    next: &Committee<Next>,
) -> Epoch {
    let mut rng = test_rng();

    let empty = quorum(next, leader(next, 5), &vec![report(None, &[]); 5]);
    let closed = archive
        .close(empty.encode(), &BTreeMap::new(), &mut rng, &Sequential)
        .unwrap();
    assert_eq!(closed.through(), 2);
    assert!(closed.tail().is_empty());
    let mut last = committee::<Old>(10);
    // Disjoint successor. The old payment producer leaves.
    let third = last
        .config
        .clone()
        .open_successor(&[None], std::slice::from_ref(&closed), |_| true)
        .unwrap();
    configure(&mut last, third);
    let third_proof = quorum(&last, leader(&last, 1), &[]);
    archive
        .register(last.config.clone(), last.verifier.clone())
        .unwrap();
    let selected = archive
        .select(third_proof.encode(), &mut rng, &Sequential)
        .unwrap();
    let empty = Handoff::open(
        context.child("empty"),
        "handoff",
        selected,
        OutputIndex::new(2),
    )
    .await
    .unwrap();
    let end = empty.pending().unwrap();
    assert!(matches!(end, Delivery::End { through, .. } if through.get() == 2));
    let third = empty
        .acknowledge(end)
        .await
        .unwrap()
        .activate(last.config)
        .unwrap();
    assert_eq!(third.genesis().tips()[0].height(), Height::zero());
    assert_eq!(third.start_index(), 2);
    third.epoch()
}

fn check_historical_proof(archive: &Archive, c: &Candidate<D>, third: Epoch, stored: Bytes) {
    let mut rng = test_rng();
    let verified = archive
        .verify(c.epoch(), c.id(), stored.clone(), &mut rng, &Sequential)
        .unwrap();
    assert_eq!(verified.bytes(), &stored);
    for n in 0..stored.len() {
        assert!(
            archive
                .verify(c.epoch(), c.id(), stored.slice(..n), &mut rng, &Sequential)
                .is_err()
        );
    }
    let mut forged = stored.to_vec();
    *forged.last_mut().unwrap() ^= 1;
    assert!(
        archive
            .verify(c.epoch(), c.id(), forged.into(), &mut rng, &Sequential)
            .is_err()
    );
    assert!(
        archive
            .verify(third, c.id(), stored, &mut rng, &Sequential)
            .is_err()
    );
}

#[test]
fn the_first_successor_lqc_can_itself_be_a_closing_proof() {
    let old = committee::<Old>(8);
    let predecessor = close(&old, 3);
    let mut next = committee::<Next>(9);
    next.network_keys = old.network_keys;
    let opening = next
        .config
        .clone()
        .open_successor(
            &[Some(ChainId::new(0))],
            std::slice::from_ref(&predecessor),
            |_| true,
        )
        .unwrap();
    configure(&mut next, opening.clone());
    let proof = quorum(&next, leader(&next, 5), &vec![report(None, &[]); 5]);
    // Possession permits voting, but does not authorize payment delivery.
    let mut rng = test_rng();
    assert!(
        Candidate::verify::<Sha256, _>(
            &opening,
            &next.verifier,
            &proof,
            &BTreeMap::new(),
            &mut rng,
            &Sequential
        )
        .is_err()
    );
    let selected =
        Selected::verify::<Sha256, _>(&opening, &next.verifier, &proof, &mut rng, &Sequential)
            .unwrap();
    let active = opening.adopt(&selected).unwrap();
    configure(&mut next, active);
    let closing = Candidate::verify::<Sha256, _>(
        &next.config,
        &next.verifier,
        &proof,
        &BTreeMap::new(),
        &mut rng,
        &Sequential,
    )
    .unwrap();
    assert_eq!(closing.frozen(), predecessor.tips());
    assert_eq!(closing.through(), predecessor.through());
    assert!(closing.tail().is_empty());
}
