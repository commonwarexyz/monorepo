use super::*;

const SIM_NS: &[u8] = b"_COMMONWARE_CONSENSUS_UNSIGNED_SIMPLEX_SIM_SIGNED_FINALIZE";

impl SimFinalizer for SignedEd {
    fn committee(
        rng: &mut ChaCha8Rng,
        n: u32,
    ) -> (Vec<Verifier<PublicKey, Self>>, Verifier<PublicKey, Self>) {
        let fx = signed_ed25519_fixture(rng, SIM_NS, n);
        (fx.schemes, fx.verifier)
    }

    /// With `valid` false, it signs the id of a copy of `c` whose payload is `[0xEE; 32]`.
    fn finalize_sig(
        verifier: &Verifier<PublicKey, Self>,
        c: &Candidate<Sha256Digest>,
        valid: bool,
    ) -> Self::WireSignature {
        if valid {
            return verifier
                .finalizer()
                .sign(&c.id())
                .expect("participant signs");
        }
        let other = Candidate::new(
            c.round,
            c.parent_view,
            c.parent_id,
            Sha256Digest::from([0xEE; 32]),
        );
        verifier
            .finalizer()
            .sign(&other.id())
            .expect("participant signs")
    }

    fn trusted_floor(
        verifiers: &[Verifier<PublicKey, Self>],
        candidate: &Candidate<Sha256Digest>,
    ) -> SimFloor<Self> {
        let quorum = verifiers[0].participants().quorum::<N3f1>() as usize;
        let signatures = verifiers
            .iter()
            .take(quorum)
            .enumerate()
            .map(|(i, verifier)| {
                let signature = verifier
                    .finalizer()
                    .sign(&candidate.id())
                    .expect("a signer signs");
                (Participant::from_usize(i), signature)
            });
        let certificate = verifiers[0]
            .finalizer()
            .assemble(signatures)
            .expect("a quorum assembles");
        Floor::Finalized(Finalization {
            proposal: candidate.proposal(),
            certificate: Certificate::finalization(candidate.parent_id, certificate),
        })
    }
}

/// Safety and recovery under losses, Byzantine traffic and journal crashes.
#[test]
fn sim_signed_lossy_adversarial_many_seeds_and_sizes() {
    assert!(run_lossy_adversarial::<SignedEd>(60) > 0);
}

#[test]
fn sim_signed_certify_false_and_never_answers_lossy() {
    run_certify_false_and_never::<SignedEd>(15);
}

#[test]
fn sim_signed_n7_locked_nodes_leave_view_by_handed_over_certificate() {
    run_returning_node_closes_view::<SignedEd>();
}

#[test]
fn sim_signed_n4_slow_certify_handover_covers_finality() {
    run_slow_certify::<SignedEd>(5);
}

/// A faulty node collects the `Finalize` votes of view 1 (n = 4, signed finalize votes). Honest
/// nodes 0 and 1 lock on c1, which is Q - f honest votes, while honest node 2 sees nothing and
/// nullifies view 1 on its timeout. Either faulty node 3 hands its vote to node 0 alone, so only
/// node 0 decides c1, or node 3 assembles a valid certificate for c1 that no honest node ever
/// receives. The checks after each step require every honest decision to lie on one chain with
/// c1 and with the private certificate, through losses, restarts and the fair suffix.
#[test]
fn sim_signed_n4_collector_only_finalize_stays_on_the_locked_chain() {
    for private_collector in [false, true] {
        for seed in 0..40u64 {
            let mut sim = Sim::<SignedEd>::new(
                210_000 + u64::from(private_collector) * 1000 + seed,
                4,
                1,
                CertifyPolicy::AlwaysTrue,
                ByzantinePolicy::Silent,
            );
            let r1 = Round::new(sim.epoch, View::new(1));
            let leader = sim.nodes[0].state.leader(View::new(1));
            assert_eq!(leader, Participant::new(1), "node 1 leads view 1");
            let payload = sim.next_digest();
            let c1 = Candidate::new(r1, View::zero(), sim.genesis.id(), payload);
            sim.known_candidates.insert(c1.id(), c1.clone());

            // Nodes 0 and 1 lock on c1 while node 2 sees nothing and times out.
            sim.drop_rate = 1.0;
            let ctx = sim.nodes[1].pending_propose.take().unwrap();
            let out = sim.propose(1, &ctx, payload);
            sim.process_outputs(1, out);
            let out = sim.nodes[0].state.vote(leader, Vote::Notarize(c1.clone()));
            sim.process_outputs(0, out);
            if let Some((v, id, parent)) = sim.nodes[0].pending_verify.take() {
                assert!(sim.fetch_for_verify(0, &id, parent));
                let out = sim.nodes[0].state.verified(v, id, true);
                sim.process_outputs(0, out);
            }
            for (target, peers) in [(0usize, [1u32, 3]), (1usize, [0u32, 3])] {
                for p in peers {
                    let out = sim.nodes[target]
                        .state
                        .vote(Participant::new(p), Vote::Notarize(c1.clone()));
                    sim.process_outputs(target, out);
                }
                assert!(
                    sim.nodes[target]
                        .pending_certify
                        .remove(&(r1.view(), payload))
                        .is_some()
                );
                assert!(sim.fetch_for_certify(target, payload));
                let out = sim.nodes[target].state.certified(r1, payload, true);
                sim.process_outputs(target, out);
            }
            sim.fire_timeout(2, TimeoutReason::Certification);
            sim.pool.clear();
            assert!(
                sim.lockers[&(c1.view(), c1.id())].len() >= sim.nodes[0].state.quorum() - sim.f,
                "seed={seed}: Q - f honest nodes must lock on c1"
            );

            let own_sig = |sim: &Sim<SignedEd>, idx: usize| {
                sim.nodes[idx]
                    .state
                    .own_votes(View::new(1))
                    .into_iter()
                    .find_map(|v| match v {
                        Vote::Finalize(_, s) => Some(s),
                        _ => None,
                    })
                    .expect("node cast Finalize")
            };
            let sig0 = own_sig(&sim, 0);
            let sig1 = own_sig(&sim, 1);
            let sig3 = SignedEd::finalize_sig(&sim.verifiers[3], &c1, true);
            if private_collector {
                let inner = sim.verifiers[3]
                    .finalizer()
                    .assemble(
                        [
                            (Participant::new(0), sig0),
                            (Participant::new(1), sig1),
                            (Participant::new(3), sig3),
                        ]
                        .into_iter(),
                    )
                    .expect("the collector assembles a certificate");
                let fin = Finalization {
                    proposal: c1.proposal(),
                    certificate: Certificate::Finalization {
                        parent_id: c1.parent_id,
                        certificate: inner,
                    },
                };
                sim.private_certs.push((c1, fin));
                assert!(sim.nodes.iter().all(|n| n.finalized.is_empty()));
            } else {
                let out = sim.nodes[0]
                    .state
                    .vote(Participant::new(1), Vote::Finalize(c1.clone(), sig1));
                sim.process_outputs(0, out);
                let out = sim.nodes[0]
                    .state
                    .vote(Participant::new(3), Vote::Finalize(c1, sig3));
                sim.process_outputs(0, out);
                assert!(sim.nodes[0].finalized.contains_key(&View::new(1)));
                assert!(!sim.nodes[1].finalized.contains_key(&View::new(1)));
                assert!(!sim.nodes[2].finalized.contains_key(&View::new(1)));
            }
            sim.check_invariants();
            sim.run_adversarial_phase(60, 0.25);
            sim.run_fair_suffix(3);
        }
    }
}

/// Three honest nodes vote within Delta. The leader's application withholds certification,
/// and the faulty node gives its Finalize to the leader alone. A periodic request to the
/// certificate holder is the only way the other honest nodes recover this floor.
#[test]
fn sim_signed_selective_certification_recovers_from_one_holder() {
    const DELTA: u64 = 100;
    const FINALIZE_SENT: u64 = 10;
    const FAST_DELIVERY: u64 = FINALIZE_SENT + DELTA / 10;
    const SLOW_DELIVERY: u64 = FINALIZE_SENT + DELTA * 9 / 10;

    let mut sim = Sim::<SignedEd>::new(
        271_000,
        4,
        1,
        CertifyPolicy::AlwaysTrue,
        ByzantinePolicy::Silent,
    );
    let view = View::new(1);
    let leader = sim.nodes[0].state.leader(view);
    let a = leader.get() as usize;
    let laggards: Vec<_> = (0..3).filter(|&i| i != a).collect();
    let z = Participant::new(3);
    let c = sim.propose_at(a);

    // Propagate Notarize and answer verification, holding all certify responses.
    sim.deliver_selected(|_| true);
    for &idx in &laggards {
        let (v, id, parent) = sim.nodes[idx]
            .pending_verify
            .take()
            .expect("verify leader proposal");
        assert!(sim.fetch_for_verify(idx, &id, parent));
        let out = sim.nodes[idx].state.verified(v, id, true);
        sim.process_outputs(idx, out);
    }
    sim.deliver_selected(|_| true);
    let key = (view, c.payload);
    assert!(sim.nodes[a].pending_certify.contains_key(&key));
    for &idx in &laggards {
        let round = sim.nodes[idx]
            .pending_certify
            .remove(&key)
            .expect("certify at Q1");
        assert!(sim.fetch_for_certify(idx, c.payload));
        let out = sim.nodes[idx].state.certified(round, c.payload, true);
        sim.process_outputs(idx, out);
    }
    let vote = sim.finalize_vote(z, &c, true);
    sim.enqueue(z, a, WireMsg::Single(Statement::from(vote)));

    // Schedule every Finalize on a link within Delta. The last honest-to-leader vote is slow.
    let mut delayed = BTreeMap::<u64, Vec<InFlight<SignedEd>>>::new();
    let slow_sender = Participant::from_usize(laggards[0]);
    for msg in std::mem::take(&mut sim.pool) {
        if matches!(msg.msg, WireMsg::Single(Statement::Finalize(..))) {
            let at = if msg.from == slow_sender && msg.to == a {
                SLOW_DELIVERY
            } else {
                FAST_DELIVERY
            };
            delayed.entry(at).or_default().push(msg);
        } else {
            sim.pool.push(msg);
        }
    }
    let fast = delayed.remove(&FAST_DELIVERY).expect("fast votes");
    let last = delayed.remove(&SLOW_DELIVERY).expect("delayed vote");
    assert_eq!(last.len(), 1);
    assert!(delayed.is_empty());
    const { assert!(SLOW_DELIVERY - FINALIZE_SENT < DELTA) }

    for msg in fast {
        sim.deliver(msg);
    }
    sim.deliver_selected(|_| true);
    assert!(
        sim.nodes
            .iter()
            .all(|n| n.state.highest_finalized() == &sim.genesis)
    );
    assert!(sim.nodes[a].pending_certify.contains_key(&key));

    for msg in last {
        sim.deliver(msg);
    }
    assert_eq!(sim.nodes[a].state.highest_finalized(), &c);
    assert!(
        sim.pool
            .iter()
            .all(|m| !matches!(m.msg, WireMsg::Finalization(_)))
    );
    sim.deliver_selected(|_| true);
    assert!(
        laggards
            .iter()
            .all(|&i| sim.nodes[i].state.highest_finalized() == &sim.genesis)
    );
    assert_eq!(
        sim.lockers[&(view, c.id())],
        laggards.iter().copied().collect()
    );

    // The holder has no reason to send a proof until the requester names it.
    let requester = Participant::from_usize(laggards[0]);
    let targeted = InFlight {
        from: requester,
        to: a,
        msg: WireMsg::Have(Round::new(sim.epoch, View::zero()), Some(leader)),
    };
    assert!(sim.pool.is_empty());

    // Z's false floor is already sampled when A first advertises the certificate.
    for &idx in &laggards {
        sim.deliver(InFlight {
            from: z,
            to: idx,
            msg: WireMsg::Have(Round::new(sim.epoch, View::new(100)), None),
        });
        sim.fire_summary_tick(idx);
    }
    sim.deliver_selected(|_| true);
    sim.fire_summary_tick(a);
    sim.deliver_selected(|_| true);

    // One wrong target and one announcement without a target reach the sole holder.
    for target in [None, Some(z)] {
        sim.deliver(InFlight {
            from: requester,
            to: a,
            msg: WireMsg::Have(Round::new(sim.epoch, View::zero()), target),
        });
    }
    assert!(sim.pool.is_empty());

    // The first scan can name only Z. The next scan starts after Z and reaches A.
    for target in [z, leader] {
        for &idx in &laggards {
            sim.fire_summary_tick(idx);
            let from = Participant::from_usize(idx);
            assert!(sim.pool.iter().any(|m| {
                m.from == from
                    && m.to == a
                    && matches!(m.msg, WireMsg::Have(_, Some(p)) if p == target)
            }));
        }
        sim.deliver_selected(|m| !matches!(m.msg, WireMsg::Finalization(_)));
        assert!(
            laggards
                .iter()
                .all(|&i| sim.nodes[i].state.highest_finalized() == &sim.genesis)
        );
        if target == z {
            assert!(sim.pool.is_empty());
        }
    }

    // A answers each request once, including when the same request reaches it twice.
    sim.deliver(targeted);
    assert_eq!(sim.pool.len(), laggards.len());
    for &idx in &laggards {
        assert_eq!(
            sim.pool
                .iter()
                .filter(|m| {
                    m.from == leader && m.to == idx && matches!(m.msg, WireMsg::Finalization(_))
                })
                .count(),
            1
        );
    }
    sim.deliver_selected(|_| true);
    for &idx in &laggards {
        assert_eq!(sim.nodes[idx].state.highest_finalized(), &c);
        assert!(sim.nodes[idx].journal.iter().any(|r| matches!(
            r,
            Record::Finalized { candidate, signers: Certificate::Finalization { .. } }
                if candidate == &c
        )));
        assert_eq!(sim.nodes[idx].state.current_view(), View::new(2));
        assert!(!sim.nodes[idx].journal.iter().any(|r| matches!(
            r,
            Record::Vote(Vote::Nullify(round)) if round.view() == view
        )));
    }
    sim.run_fair_suffix(1);
}

/// A member returning past the statement window recovers even if its first certificate is lost
/// and every statement to or from it is lost. Three members advance while D is offline. After D
/// returns, A is its only reachable certificate and block holder.
#[test]
fn sim_signed_n4_returning_member_retries_targeted_handover() {
    for seed in 0..5u64 {
        let mut sim = Sim::<SignedEd>::new(
            270_000 + seed,
            4,
            0,
            CertifyPolicy::AlwaysTrue,
            ByzantinePolicy::Silent,
        );
        let (a, b, c, d) = (0usize, 1usize, 2usize, 3usize);
        let d_part = Participant::from_usize(d);
        sim.nodes[d].online = false;
        let beyond_budget = View::new(FUTURE_VIEW_BUDGET as u64 + 1);
        for _ in 0..20 {
            if sim.nodes[a].state.highest_finalized().view() > beyond_budget {
                break;
            }
            sim.run_fair_suffix(2);
        }
        let floor = sim.nodes[a].state.highest_finalized().clone();
        assert!(floor.view() > beyond_budget);
        assert!(sim.blocks[&floor.payload].holders.contains(&a));
        assert!(!sim.blocks[&floor.payload].holders.contains(&d));

        sim.nodes[b].online = false;
        sim.nodes[c].online = false;
        sim.pool.clear();
        sim.nodes[d].online = true;
        let out = sim.nodes[d].restart_from_journal(sim.epoch, Floor::Genesis(sim.genesis.payload));
        sim.process_outputs_inner(d, out, true);

        let mut requests = 0;
        let mut dropped = false;
        let mut installed = false;
        for _ in 0..4 * sim.n {
            sim.fire_all_summary_ticks();
            while !sim.pool.is_empty() {
                let msg = sim.pool.remove(0);
                match &msg.msg {
                    WireMsg::Single(_) | WireMsg::Batch(_) => {
                        assert!(msg.from == d_part || msg.to == d);
                        continue;
                    }
                    WireMsg::Have(_, Some(target))
                        if msg.from == d_part
                            && msg.to == a
                            && *target == Participant::from_usize(a) =>
                    {
                        requests += 1;
                    }
                    WireMsg::Finalization(cert) if msg.to == d => {
                        assert_eq!(msg.from, Participant::from_usize(a));
                        assert_eq!(cert.proposal, floor.proposal());
                        if !dropped {
                            dropped = true;
                            continue;
                        }
                        installed = true;
                    }
                    _ => {}
                }
                sim.deliver(msg);
            }
            if installed {
                break;
            }
            assert_eq!(sim.nodes[d].state.highest_finalized(), &sim.genesis);
        }
        assert!(
            dropped && installed && requests >= 2,
            "seed={seed}, requests={requests}"
        );
        assert_eq!(sim.nodes[d].state.highest_finalized(), &floor);
        assert!(!sim.blocks[&floor.payload].holders.contains(&d));

        // A, B and C notarize a child while D is offline. Hold back their certify responses.
        sim.nodes[d].online = false;
        sim.nodes[b].online = true;
        sim.nodes[c].online = true;
        sim.certify_policy = CertifyPolicy::NeverAbove(floor.view());
        let mut child = None;
        for _ in 0..20 {
            sim.drain_steps(500);
            child = sim.nodes[a].notarized.values().flatten().find_map(|id| {
                let cand = &sim.known_candidates[id];
                (cand.parent_id == floor.id()).then(|| cand.clone())
            });
            if child.is_some() {
                break;
            }
            for idx in [a, b, c] {
                sim.fire_timeout(idx, TimeoutReason::Certification);
            }
        }
        let child = child.expect("A, B and C notarize a child of the floor");
        assert_eq!(sim.nodes[a].state.highest_finalized(), &floor);

        // D receives the child's block and held summaries, but the floor block is offline.
        for idx in [a, b, c] {
            sim.nodes[idx].online = false;
        }
        sim.pool.clear();
        sim.certify_policy = CertifyPolicy::AlwaysTrue;
        sim.nodes[d].online = true;
        for idx in [a, b, c] {
            for batch in sim.nodes[idx].state.build_summary() {
                sim.deliver(InFlight {
                    from: Participant::from_usize(idx),
                    to: d,
                    msg: WireMsg::Batch(batch),
                });
            }
        }
        sim.publish(&child, [d]);
        let key = (child.view(), child.payload);
        assert!(sim.nodes[d].pending_certify.contains_key(&key));
        sim.drain_steps(300);
        assert!(sim.nodes[d].pending_certify.contains_key(&key));
        assert!(!sim.can_certify_payload(d, child.payload));

        sim.nodes[a].online = true;
        sim.answer_node(d);
        assert!(sim.blocks[&floor.payload].holders.contains(&d));
        assert!(sim.nodes[d].journal.iter().any(|r| matches!(
            r,
            Record::Certified { round, payload, success: true }
                if round.view() == child.view() && *payload == child.payload
        )));

        sim.nodes[b].online = true;
        sim.nodes[c].online = true;
        sim.run_fair_suffix(1);
        assert!(sim.nodes[d].state.highest_finalized().view() > floor.view());
    }
}

#[test]
fn sim_signed_n7_fixed_laggard_recovers_at_private_checkpoints() {
    run_fixed_laggard_private_checkpoints::<SignedEd>(3);
}

#[test]
fn sim_signed_n7_alternating_private_checkpoints_recover() {
    run_alternating_private_checkpoints::<SignedEd>(3);
}
