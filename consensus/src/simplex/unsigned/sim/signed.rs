use super::*;

const SIM_NS: &[u8] = b"unsigned_simplex_sim_signed_finalize";

impl SimFinalizer for SignedEd {
    fn committee(
        rng: &mut ChaCha8Rng,
        n: u32,
    ) -> (Vec<Scheme<PublicKey, Self>>, Scheme<PublicKey, Self>) {
        let fx = signed_ed25519_fixture(rng, SIM_NS, n);
        (fx.schemes, fx.verifier)
    }

    /// With `valid` false, it signs the id of a copy of `c` whose payload is `[0xEE; 32]`.
    fn finalize_sig(
        scheme: &Scheme<PublicKey, Self>,
        c: &Candidate<Sha256Digest>,
        valid: bool,
    ) -> Self::WireSignature {
        if valid {
            return scheme.finalizer().sign(&c.id()).expect("participant signs");
        }
        let other = Candidate::new(
            c.round,
            c.parent_view,
            c.parent_id,
            Sha256Digest::from([0xEE; 32]),
        );
        scheme
            .finalizer()
            .sign(&other.id())
            .expect("participant signs")
    }

    fn trusted_floor(
        schemes: &[Scheme<PublicKey, Self>],
        candidate: &Candidate<Sha256Digest>,
    ) -> SimFloor<Self> {
        let quorum = N3f1::quorum(schemes.len()) as usize;
        let signatures = schemes.iter().take(quorum).enumerate().map(|(i, scheme)| {
            let signature = scheme
                .finalizer()
                .sign(&candidate.id())
                .expect("a signer signs");
            (Participant::from_usize(i), signature)
        });
        let certificate = schemes[0]
            .finalizer()
            .assemble(signatures)
            .expect("a quorum assembles");
        Floor::Finalized(Finalization {
            proposal: candidate.proposal(),
            certificate: Certificate::finalization(candidate.parent_id, certificate),
        })
    }
}

/// The general lossy adversarial simulation with signed finalize votes and certificate hand-over.
/// Faulty signatures fail quorum attempts, so honest nodes block their senders.
#[test]
fn sim_signed_lossy_adversarial_many_seeds_and_sizes() {
    assert!(run_lossy_adversarial::<SignedEd>(60) > 0);
}

/// Certify-false and certify-never-answers under lossy links with signed finalize votes.
#[test]
fn sim_signed_certify_false_and_never_answers_lossy() {
    run_certify_false_and_never::<SignedEd>(15);
}

/// Nodes locked in a view leave it by a handed-over certificate under the signed-finalize
/// variant.
#[test]
fn sim_signed_n7_locked_nodes_leave_view_by_handed_over_certificate() {
    run_returning_node_closes_view::<SignedEd>();
}

/// Slow certification with signed finalize votes: A decides on the signatures of B, C and Z
/// before its certify answers and casts no Finalize at its floor. B and C hold two signatures
/// only and get covering certificates from A at the periodic ticks.
#[test]
fn sim_signed_n4_slow_certify_handover_covers_finality() {
    run_slow_certify::<SignedEd>(5);
}

/// The fixed-laggard schedule with signed finalize votes: X alone holds each checkpoint
/// certificate, and the periodic hand-over covers every honest floor.
#[test]
fn sim_signed_n7_fixed_laggard_private_checkpoints_reach_common_certified_finality() {
    run_fixed_laggard_private_checkpoints::<SignedEd>(3);
}

/// The alternating schedule with signed finalize votes: A or D alone holds each checkpoint
/// certificate, and the periodic hand-over covers every honest floor.
#[test]
fn sim_signed_n7_alternating_private_checkpoints_reach_common_certified_finality() {
    run_alternating_private_checkpoints::<SignedEd>(3);
}

/// Recovery of a returning member by periodic hand-over alone (n = 4, signed finalize votes).
///
/// A, B and C finalize more than 16 views while D is offline, so D misses every live decision.
/// The chain pauses with A as the only online holder of its floor certificate and floor block.
/// D returns with no journal. Statements between A and D are lost in both directions, so only
/// Have and certificates reach the peer. A's first answer to D is lost, and D's own Have at the
/// next ticks draws the certificate that D installs. Have(0) repeated within one tick of A then
/// draws no second certificate.
///
/// While D is offline again, A, B and C notarize a child of the floor and the application
/// holds back their certify answers. A, B and C go offline, and D receives their summaries and
/// the child's block. D's certify of the child waits for the floor block, which only A, B and
/// C hold, and answers once A is back. After the chain resumes, D finalizes above the
/// installed floor.
#[test]
fn sim_signed_n4_returning_member_recovers_by_handover_alone() {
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
        while sim.nodes[a].state.highest_finalized().view().get() <= 17 {
            sim.run_fair_suffix(2);
        }
        let floor = sim.nodes[a].state.highest_finalized().clone();
        assert!(sim.blocks[&floor.payload].holders.contains(&a));

        // Pause: B and C stop, and A alone serves its floor certificate and block.
        sim.nodes[b].online = false;
        sim.nodes[c].online = false;
        sim.pool.clear();
        sim.nodes[d].online = true;
        let out = sim.nodes[d].restart_from_journal(sim.epoch, Floor::Genesis(sim.genesis.payload));
        sim.process_outputs_inner(d, out, true);

        // Delivers every queued message, except statements to or from D and, once, a
        // certificate for D. Returns the number of certificates delivered to D.
        let deliver = |sim: &mut Sim<SignedEd>, drop_reply: &mut bool| {
            let mut delivered = 0usize;
            while !sim.pool.is_empty() {
                for pkt in std::mem::take(&mut sim.pool) {
                    if !sim.nodes[pkt.to].online {
                        continue;
                    }
                    let out = match pkt.msg {
                        WireMsg::Single(_) | WireMsg::Batch(_)
                            if pkt.from == d_part || pkt.to == d =>
                        {
                            continue;
                        }
                        WireMsg::Finalization(_) if pkt.to == d && *drop_reply => {
                            *drop_reply = false;
                            continue;
                        }
                        WireMsg::Single(s) => sim.nodes[pkt.to].state.statement(pkt.from, s),
                        WireMsg::Batch(b) => sim.nodes[pkt.to].state.batch(pkt.from, b),
                        WireMsg::Have(r) => sim.nodes[pkt.to].state.have(pkt.from, r),
                        WireMsg::Finalization(f) => {
                            if pkt.to == d {
                                delivered += 1;
                            }
                            sim.nodes[pkt.to].state.finalization(pkt.from, f)
                        }
                    };
                    sim.process_outputs(pkt.to, out);
                }
            }
            delivered
        };

        // First ticks: A answers D's Have(0), and the answer is lost.
        let mut drop_reply = true;
        sim.fire_summary_tick(a);
        sim.fire_summary_tick(d);
        assert_eq!(deliver(&mut sim, &mut drop_reply), 0);
        assert!(!drop_reply, "seed={seed}: A must answer D's first Have");
        assert_eq!(sim.nodes[d].state.highest_finalized().view(), View::zero());

        // At the next ticks, D's own Have draws one certificate, and D installs A's floor.
        sim.fire_summary_tick(a);
        sim.fire_summary_tick(d);
        assert_eq!(deliver(&mut sim, &mut drop_reply), 1);
        assert_eq!(sim.nodes[d].state.highest_finalized(), &floor);
        assert!(!sim.blocks[&floor.payload].holders.contains(&d));

        // Have(0) repeated within A's tick draws nothing.
        for _ in 0..3 {
            sim.enqueue(
                d_part,
                a,
                WireMsg::Have(Round::new(sim.epoch, View::zero())),
            );
        }
        assert_eq!(deliver(&mut sim, &mut drop_reply), 0);

        // While D is offline, A, B and C notarize a child of the floor. Their certify answers
        // wait, so nothing above the floor finalizes.
        sim.nodes[d].online = false;
        sim.nodes[b].online = true;
        sim.nodes[c].online = true;
        sim.certify_policy = CertifyPolicy::NeverAbove(floor.view());
        let child = |sim: &Sim<SignedEd>| {
            sim.nodes[a].notarized.values().flatten().find_map(|id| {
                let cand = &sim.known_candidates[id];
                (cand.parent_id == floor.id()).then(|| cand.clone())
            })
        };
        let mut next = None;
        for _ in 0..20 {
            sim.drain_steps(500);
            next = child(&sim);
            if next.is_some() {
                break;
            }
            for x in [a, b, c] {
                sim.fire_timeout(x, TimeoutReason::Certification);
            }
        }
        let next = next.expect("A, B and C notarize a child of the floor");
        assert_eq!(sim.nodes[a].state.highest_finalized(), &floor);

        // A, B and C go offline. D receives their summaries and the child's block. Its certify
        // of the child cannot answer without the floor block.
        for x in [a, b, c] {
            sim.nodes[x].online = false;
        }
        sim.pool.clear();
        sim.certify_policy = CertifyPolicy::AlwaysTrue;
        sim.nodes[d].online = true;
        for x in [a, b, c] {
            for batch in sim.nodes[x].state.build_summary() {
                let out = sim.nodes[d].state.batch(Participant::from_usize(x), batch);
                sim.process_outputs(d, out);
            }
        }
        sim.publish(&next, [d]);
        let key = (next.view(), next.payload);
        assert!(
            sim.nodes[d].pending_certify.contains_key(&key),
            "seed={seed}: D must request certify of the child"
        );
        sim.drain_steps(300);
        assert!(sim.nodes[d].pending_certify.contains_key(&key));
        assert!(!sim.can_certify_payload(d, next.payload));

        // Once A, a holder of the floor block, is back, D fetches it and certifies the child.
        sim.nodes[a].online = true;
        sim.drain_steps(300);
        assert!(sim.blocks[&floor.payload].holders.contains(&d));
        assert!(sim.nodes[d].journal.iter().any(|r| matches!(
            r,
            Record::Certified { round, payload, success: true }
                if round.view() == next.view() && *payload == next.payload
        )));

        // The chain resumes and D finalizes above the installed floor.
        sim.nodes[b].online = true;
        sim.nodes[c].online = true;
        sim.run_fair_suffix(1);
        assert!(
            sim.nodes[d].state.highest_finalized().view() > floor.view(),
            "seed={seed}: D must finalize above the installed floor"
        );
    }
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
            if let Some((v, id, _)) = sim.nodes[0].pending_verify.take() {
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
            let sig3 = SignedEd::finalize_sig(&sim.all_schemes[3], &c1, true);
            if private_collector {
                let inner = sim.all_schemes[3]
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
