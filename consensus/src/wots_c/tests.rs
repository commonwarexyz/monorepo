mod boundary;
pub(crate) mod cold;

use super::*;
use crate::{
    multimmit::{
        self,
        config::Parameters,
        mocks::{
            MockApplication, RecordingReporter,
            cluster::{BOUNDED_QUOTA, link_all, start_network},
            keys,
        },
        scheme::{Scheme as _, wots_c as multi},
        types::{Activity, Artifact, CertificateId, ChainId, PathLimits, TransactionBlockHeader},
    },
    simplex::{
        self as consensus_simplex,
        elector::RoundRobin,
        marshal::resolver::handler,
        mocks,
        scheme::wots_c::refresh as simplex,
        types::{Nullify, Subject, Vote},
    },
    types::{Epoch, Height, Round, View, ViewDelta},
};
use commonware_codec::{DecodeExt, Encode, FixedSize};
use commonware_cryptography::{
    Sha256, Signer as _,
    certificate::{Attester as _, Bundler as _, Claim, Roster as _, Signers, Term, Verifier as _},
    ed25519,
    sha256::Digest,
};
use commonware_cryptography_wots_c::{
    TreeLayout, WotsCBlake3_256, WotsCBlake3W256, WotsCSha256W256Balanced, WotsCSha256W512,
};
use commonware_macros::{select, test_collect_traces};
use commonware_p2p::{Receiver as _, Recipients, Sender as _};
use commonware_parallel::Sequential;
use commonware_resolver::{Consumer as _, Delivery, Outcome};
use commonware_runtime::{
    Clock as _, Quota, Runner as _, Spawner as _, Supervisor as _,
    buffer::paged::{self, CacheRef},
    deterministic,
    telemetry::traces::collector::TraceStorage,
};
use commonware_utils::{
    NZDuration, NZU32, NZU64, NZUsize, Participant, TestRng, channel::oneshot, non_empty,
    non_empty_vec, ordered::Set, probability,
};
use futures::FutureExt as _;
use std::{
    collections::BTreeSet,
    sync::Arc,
    time::{Duration, SystemTime},
};
use tracing::Level;

type P = ed25519::PublicKey;
type E = TreeLayout<2, 3>;
type S = simplex::Scheme<P, E>;
type M = multi::Scheme<P, E>;
const NS: &[u8] = b"_COMMONWARE_CONSENSUS_REFRESH_TEST";
const EPOCH: Epoch = Epoch::new(7);

fn config(name: &str) -> Config {
    Config {
        partition: name.to_owned(),
        capacity: NZUsize!(32),
        interval: Duration::from_secs(1),
        burst: NZUsize!(32),
        lease: NZUsize!(4),
        control_reserve: 2,
        retry: Duration::from_millis(50),
    }
}

fn runner() -> deterministic::Runner {
    deterministic::Runner::new(
        deterministic::Config::new()
            .with_seed(71)
            .with_timeout(Some(Duration::from_secs(60))),
    )
}

fn id(i: u64) -> P {
    ed25519::PrivateKey::from_seed(i).public_key()
}

fn round(i: u64) -> Round {
    Round::new(EPOCH, View::new(i))
}

#[test]
fn refreshed_signature_and_manifest_sizes() {
    assert_eq!(Signature::<TreeLayout<64, 11>>::SIZE, 484);
    assert_eq!(Signature::<TreeLayout<16384, 9>>::SIZE, 452);
    assert_eq!(
        Signature::<TreeLayout<16384, 9>, WotsCSha256W512>::SIZE,
        420
    );
    assert_eq!(Manifest::<TreeLayout<16384, 9>>::SIZE, 270057);
}

#[test]
fn same_width_variants_cannot_reinterpret_a_registration_or_reopen_a_signer() {
    runner().start(|mut ctx| async move {
        let key = Authority::from_seed(95);
        let initial = Initial::<E>::generate(&mut ctx, &Sequential);
        let registration = initial.registration(&key);
        let encoded = registration.encode();
        assert_eq!(
            Registration::<E>::decode(encoded.clone()).unwrap(),
            registration
        );
        // The encoding names the parameters, not the hash family.
        let swapped = Registration::<E, WotsCSha256W256Balanced>::decode(encoded.clone()).unwrap();
        assert!(Registration::<E, WotsCBlake3W256>::decode(encoded).is_err());

        // Hold the authority, root bytes and geometry fixed. Only the target
        // digit sum differs between W256 and W256Balanced.
        let other = Registration::<E, WotsCBlake3W256> {
            authority: registration.authority.clone(),
            roots: Arc::new(Roots::decode(registration.roots.encode()).unwrap()),
        };
        let roster = vec![(id(1), registration)];
        let catalog = Catalog::new(Protocol::Simplex, NS, EPOCH, roster.clone()).unwrap();
        let wrong = Catalog::new(Protocol::Simplex, NS, EPOCH, vec![(id(1), other)]).unwrap();
        assert_ne!(catalog.commitment(), wrong.commitment());
        let family = Catalog::new(Protocol::Simplex, NS, EPOCH, vec![(id(1), swapped)]).unwrap();
        assert_ne!(catalog.commitment(), family.commitment());
        let cfg = config("suite");
        let (actor, _) = Actor::open(ctx.child("init"), cfg.clone(), catalog, Sequential)
            .await
            .unwrap();
        drop(actor.signer(key.clone(), Some(initial)).await.unwrap());
        let (actor, _) = Actor::open(ctx.child("wrong"), cfg.clone(), wrong, Sequential)
            .await
            .unwrap();
        assert!(matches!(
            actor.signer(key.clone(), None).await,
            Err(Error::Partition)
        ));

        let original = Catalog::new(Protocol::Simplex, NS, EPOCH, roster).unwrap();
        let (actor, _) = Actor::open(ctx.child("original"), cfg.clone(), original, Sequential)
            .await
            .unwrap();
        let (actor, session) = actor.signer(key, None).await.unwrap();
        let vote = Nullify::<S>::sign::<Digest>(&S::signer(session).unwrap(), round(1)).unwrap();
        assert_eq!(vote.attestation.signature.get().unwrap().vote.slot, 4);

        // The other family shares the manifest partition, which now holds a replacement forest.
        let service = actor.start_local();
        ctx.sleep(Duration::from_millis(10)).await;
        service.abort();
        let _ = service.await;
        assert!(matches!(
            Actor::open(ctx.child("family"), cfg, family, Sequential).await,
            Err(Error::Partition)
        ));
    });
}

#[test]
fn missed_announcement_repairs_from_sender_after_two_rollovers() {
    type S = simplex::Scheme<P, E, WotsCSha256W512>;
    runner().start(|mut ctx| async move {
        let a = id(1);
        let b = id(2);
        let outsider = id(3);
        let peers = vec![a.clone(), b.clone(), outsider.clone()];
        let oracle = start_network(&ctx, peers.clone(), 32768).await;
        let (mut spoof, _inbox) = oracle
            .control(outsider.clone())
            .register(1, BOUNDED_QUOTA)
            .await
            .unwrap();
        let control = oracle.control(a.clone());
        let other = oracle.control(b.clone());
        let net = control.register(0, BOUNDED_QUOTA).await.unwrap();
        let reader = other.register(0, BOUNDED_QUOTA).await.unwrap();
        let (mut send, _rx) = control.register(1, BOUNDED_QUOTA).await.unwrap();
        let (_tx, receive) = other.register(1, BOUNDED_QUOTA).await.unwrap();
        let key = Authority::from_seed(1);
        let initial = Initial::<E, WotsCSha256W512>::generate(&mut ctx, &Sequential);
        let roster = vec![(a.clone(), initial.registration(&key))];
        let local = Catalog::new(Protocol::Simplex, NS, EPOCH, roster.clone()).unwrap();
        let remote = Catalog::new(Protocol::Simplex, NS, EPOCH, roster).unwrap();
        let (actor, _) = Actor::open(ctx.child("signer"), config("a"), local, Sequential)
            .await
            .unwrap();
        let (actor, session) = actor.signer(key, Some(initial)).await.unwrap();
        let signer = S::signer(session).unwrap();
        let _run = actor.start(net, control.clone());
        let foreign = Round::new(Epoch::new(8), View::new(1));
        assert!(Nullify::<S>::sign::<Digest>(&signer, foreign).is_none());
        let mut seen = BTreeSet::new();
        let mut votes = Vec::new();
        for i in 1..=36 {
            assert!(signer.signing_ready().await);
            let vote = Nullify::<S>::sign::<Digest>(&signer, round(i)).unwrap();
            let signature = vote.attestation.signature.get().unwrap();
            assert!(seen.insert((signature.forest, signature.vote.slot)));
            assert!(vote.verify::<_, Digest>(&mut ctx, &signer, &Sequential));
            votes.push(vote);
        }
        let vote = votes.pop().unwrap();
        let signature = vote.attestation.signature.get().unwrap();
        let (serial, _) = signer
            .catalog()
            .lookup(Participant::new(0), signature.forest)
            .unwrap();
        assert!(serial >= 2);
        let verifier = S::verifier(remote.clone()).unwrap();
        assert!(!remote.contains(Participant::new(0), signature.forest));
        // Start the reader only after every relevant announcement was lost.
        let (observer, mailbox) =
            Actor::open(ctx.child("reader"), config("b"), remote.clone(), Sequential)
                .await
                .unwrap();
        let _read = observer.start(reader, other);
        // A block can start with an arbitrary decodable proof. Only a
        // request for a proof should ever initiate a pull.
        let check = S::marshal::<Digest>(mailbox.clone());
        let proof = consensus_simplex::types::Finalization::<S, Digest> {
            proposal: consensus_simplex::types::Proposal::new(
                round(2),
                View::new(1),
                Digest([4; 32]),
            ),
            certificate: Certificate::new(
                Signers::new(1, [Participant::new(0)]).unwrap(),
                vec![signature.clone().into()],
            ),
        }
        .encode();
        let block = consensus_simplex::marshal::resolver::handler::Key::Block(Digest([4; 32]));
        let finalized = consensus_simplex::marshal::resolver::handler::Key::Finalized {
            height: Height::new(2),
        };
        let wrong_round =
            consensus_simplex::marshal::resolver::handler::Key::Notarized { round: round(3) };
        assert!(check(&a, &block, &proof).is_none());
        assert!(check(&a, &wrong_round, &proof).is_none());
        assert!(check(&a, &finalized, &proof).is_some());
        let mut gate = S::votes::<Digest, _>(&mailbox, receive);
        let (handler::Receiver { mut deliveries, .. }, consumer) =
            handler::init(ctx.child("marshal"), NZUsize!(4));
        let mut repair = Repair::new(ctx.child("repair"), consumer, check);
        let request = || Delivery {
            key: handler::Key::Notarized { round: round(2) },
            subscribers: non_empty_vec![(
                handler::Annotation::Notarization { round: round(2) },
                tracing::Span::none()
            )],
        };
        // With no link, repair is retryable. A canceled attempt must never
        // reach the synchronous verifier, even after another request succeeds.
        let response = || (a.clone(), proof.clone());
        assert_eq!(
            repair.deliver(request(), response()).await.unwrap(),
            Outcome::Unresolved
        );
        let canceled = repair.deliver(request(), response());
        ctx.sleep(Duration::from_millis(1)).await;
        drop(canceled);
        assert!(deliveries.try_recv().is_err());
        link_all(&oracle, &peers).await;
        ctx.sleep(Duration::from_millis(20)).await;
        let mut verdict = repair.deliver(request(), response());
        let Some(handler::Message::Deliver {
            value, response, ..
        }) = deliveries.recv().await
        else {
            panic!("expected a repaired response");
        };
        assert_eq!(value, proof);
        assert!(remote.contains(Participant::new(0), signature.forest));
        // The inner consumer still owns the verdict on the proof itself.
        response.send(Outcome::Invalid).unwrap();
        // A refetch or cancellation can arrive immediately after this send.
        // The resolver must see the verdict without another scheduling turn.
        assert_eq!(verdict.try_recv().unwrap(), Outcome::Invalid);
        assert!(deliveries.try_recv().is_err());

        // A different cold forest must also resolve on the broadcast path.
        let vote = votes
            .into_iter()
            .find(|vote| {
                !remote.contains(
                    Participant::new(0),
                    vote.attestation.signature.get().unwrap().forest,
                )
            })
            .unwrap();
        let signature = vote.attestation.signature.get().unwrap();
        let encoded = Vote::<S, Digest>::Nullify(vote.clone()).encode();
        // A vote from another sender belongs to the batcher's attribution
        // path immediately, even when the vote references a cold forest.
        spoof.send(Recipients::One(b.clone()), encoded.clone(), true);
        let (source, _) = gate.recv().await.unwrap();
        assert_eq!(source, outsider);
        assert!(!remote.contains(Participant::new(0), signature.forest));

        send.send(Recipients::One(b), encoded.clone(), true);
        let (source, bytes) = gate.recv().await.unwrap();
        assert_eq!(source, a);
        assert_eq!(Vote::<S, Digest>::decode(bytes).unwrap().encode(), encoded);
        assert!(remote.contains(Participant::new(0), signature.forest));
        assert!(vote.verify::<_, Digest>(&mut ctx, &verifier, &Sequential));
        assert!(!verifier.verify_attestation::<_, Digest>(
            &mut ctx,
            Subject::Nullify { round: round(10) },
            &vote.attestation,
            &Sequential
        ));
    });
}

#[test]
fn multirole_lease_burns_cancelled_slots_and_preserves_known_terms() {
    type M = multi::Scheme<P, E, WotsCBlake3_256>;
    runner().start(|mut ctx| async move {
        let name = id(17);
        let oracle = start_network(&ctx, vec![name.clone()], 32768).await;
        let channel = oracle
            .control(name.clone())
            .register(0, BOUNDED_QUOTA)
            .await
            .unwrap();
        let initial = Initial::<E, WotsCBlake3_256>::generate(&mut ctx, &Sequential);
        let key = Authority::from_seed(51);
        let catalog = Catalog::new(
            Protocol::Multimmit,
            NS,
            EPOCH,
            vec![(name, initial.registration(&key))],
        )
        .unwrap();
        let cold = Catalog::new(
            Protocol::Multimmit,
            NS,
            EPOCH,
            vec![(id(17), initial.registration(&key))],
        )
        .unwrap();
        let (actor, _) = Actor::open(ctx.child("manager"), config("multi"), catalog, Sequential)
            .await
            .unwrap();
        let (actor, session) = actor.signer(key, Some(initial)).await.unwrap();
        let parameters = Arc::new(
            Parameters::new(
                EPOCH,
                NS,
                1,
                vec![Participant::new(0)],
                PathLimits::new(2, 0),
            )
            .unwrap(),
        );
        let scheme = M::signer(&parameters, session).unwrap();
        let verifier = M::verifier(&parameters, cold.clone()).unwrap();
        // Equal registration commitments do not imply shared manifest custody.
        let live = M::verifier(&parameters, scheme.ordinary().catalog().clone()).unwrap();
        assert_eq!(
            live.suite_keys_commitment(),
            verifier.suite_keys_commitment()
        );
        assert!(
            multimmit::scheme::Generic::<M>::new(
                &parameters,
                live.ordinary().clone(),
                verifier.da().clone(),
                live.nullify().clone(),
                live.suite_keys_commitment(),
            )
            .is_err()
        );
        let _run = actor.start(channel, oracle.control(id(17)));
        let cancelled = M::reserve(&scheme, 2, false).unwrap().await.unwrap();
        drop(cancelled);
        let handle = M::reserve(&scheme, 2, false).unwrap().await.unwrap();
        // A batch cannot use a direct signer for even one role.
        assert!(
            multimmit::scheme::Generic::<M>::new(
                &parameters,
                handle.ordinary().clone(),
                scheme.da().clone(),
                handle.nullify().clone(),
                scheme.suite_keys_commitment(),
            )
            .is_err()
        );
        let header = TransactionBlockHeader::new(
            EPOCH,
            ChainId::new(0),
            Height::new(1),
            Digest([0; 32]),
            Digest([3; 32]),
        )
        .unwrap();
        let block = handle.sign_transaction_block(header.clone()).unwrap();
        let da = handle.sign_da_vote(header).unwrap();
        assert_eq!(block.attestation().signature.get().unwrap().vote.slot, 2);
        assert_eq!(da.attestation().signature.get().unwrap().vote.slot, 3);
        assert!(handle.sign_novote(round(1)).is_err());
        assert!(!handle.ordinary().signing_ready().await);
        assert!(M::reserve(&handle, 1, true).unwrap().await.is_err());
        let nullify = M::reserve(&scheme, 1, true)
            .unwrap()
            .await
            .unwrap()
            .sign_nullify(round(1))
            .unwrap();
        assert!(scheme.verify_nullify(&mut ctx, &nullify, &Sequential));
        assert!(scheme.verify_da_vote(&mut ctx, &da, &Sequential));
        let mut slots = BTreeSet::new();
        for i in 1..=20 {
            let batch = M::reserve(&scheme, 1, true).unwrap().await.unwrap();
            let vote = batch.sign_novote(round(i)).unwrap();
            let attestation = vote.attestation();
            let sig = attestation.signature.get().unwrap();
            assert!(slots.insert((sig.forest, sig.vote.slot)));
            let terms = [Term {
                signer: attestation.signer,
                subject: crate::multimmit::scheme::OrdinarySubject::novote(round(i)),
                known: Some(attestation),
            }];
            let bundle = scheme.ordinary().bundle(non_empty![attestation]).unwrap();
            let claims = [Claim::Bundle {
                terms: &terms,
                bundle: &bundle,
            }];
            assert_eq!(
                scheme
                    .ordinary()
                    .verify_claims::<_, Digest>(&mut ctx, &claims, &Sequential),
                [true]
            );

            // Without the known vote, a reader needs the forest itself.
            let terms = [Term {
                known: None,
                ..terms[0].clone()
            }];
            let claims = [Claim::Bundle {
                terms: &terms,
                bundle: &bundle,
            }];
            let have = cold.contains(attestation.signer, sig.forest);
            assert_eq!(
                verifier
                    .ordinary()
                    .verify_claims::<_, Digest>(&mut ctx, &claims, &Sequential),
                [have]
            );
            assert_eq!(
                verifier.ordinary().verify_bundle::<_, Digest>(
                    &mut ctx,
                    &terms,
                    &bundle,
                    &Sequential
                ),
                have
            );
            if !have {
                let proof = scheme.ordinary().catalog().manifest(sig.forest).unwrap();
                cold.import(sig.forest, proof.as_ref().clone()).unwrap();
                assert_eq!(
                    verifier
                        .ordinary()
                        .verify_claims::<_, Digest>(&mut ctx, &claims, &Sequential),
                    [true]
                );
            }
            let refs = scheme
                .references::<commonware_cryptography::Sha256>(&Artifact::NoVote(vote))
                .unwrap();
            assert_eq!(refs.iter().len(), 1);
        }
    });
}

#[test]
fn competing_delegations_are_addressed_by_id_and_reject_wrong_context() {
    let mut rng = TestRng::new(42);
    let key = Authority::from_seed(22);
    let initial = Initial::<E>::generate(&mut rng, &Sequential);
    let roster = vec![(id(1), initial.registration(&key))];
    let a = Catalog::new(Protocol::Simplex, NS, EPOCH, roster.clone()).unwrap();
    let b = Catalog::new(Protocol::Simplex, NS, EPOCH, roster.clone()).unwrap();
    let other = Catalog::new(Protocol::Multimmit, NS, EPOCH, roster).unwrap();
    let mut build = || {
        Manifest::sign(
            &key,
            a.context,
            Participant::new(0),
            1,
            Initial::<E>::generate(&mut rng, &Sequential)
                .registration(&key)
                .roots,
        )
    };
    let first = build();
    let second = build();
    assert_ne!(first.id(), second.id());
    assert!(other.import(first.id(), first.clone()).is_err());
    assert!(a.import(first.id(), second.clone()).is_err());
    for (catalog, left, right) in [(&a, &first, &second), (&b, &second, &first)] {
        catalog
            .import(left.id(), Manifest::decode(left.encode()).unwrap())
            .unwrap();
        catalog.import(right.id(), right.clone()).unwrap();
        assert!(catalog.contains(Participant::new(0), left.id()));
        assert!(catalog.contains(Participant::new(0), right.id()));
        assert!(!catalog.contains(Participant::new(1), left.id()));
    }
}

#[test]
fn crash_discards_unpublished_and_unissued_keys_in_the_synced_range() {
    let ((registration, vote), checkpoint) = runner().start_and_recover(|ctx| async move {
        let initial = Initial::<E>::generate(&mut TestRng::new(107), &Sequential);
        let key = Authority::from_seed(95);
        let registration = initial.registration(&key);
        let catalog = Catalog::new(
            Protocol::Simplex,
            NS,
            EPOCH,
            vec![(id(0), registration.clone())],
        )
        .unwrap();
        let (actor, _) = Actor::open(ctx.child("writer"), config("crash"), catalog, Sequential)
            .await
            .unwrap();
        let (_actor, session) = actor.signer(key, Some(initial)).await.unwrap();
        let signer = S::signer(session).unwrap();
        let vote = Nullify::<S>::sign::<Digest>(&signer, round(1)).unwrap();
        assert_eq!(vote.attestation.signature.get().unwrap().vote.slot, 0);
        // Drop the second signature, and never issue the last two prepaid slots.
        drop(Nullify::<S>::sign::<Digest>(&signer, round(2)).unwrap());
        (registration, vote)
    });
    deterministic::Runner::from(checkpoint).start(|mut ctx| async move {
        let catalog =
            Catalog::new(Protocol::Simplex, NS, EPOCH, vec![(id(0), registration)]).unwrap();
        let (actor, _) = Actor::open(ctx.child("reopen"), config("crash"), catalog, Sequential)
            .await
            .unwrap();
        let (actor, session) = actor.signer(Authority::from_seed(95), None).await.unwrap();
        let signer = S::signer(session).unwrap();
        assert!(vote.verify::<_, Digest>(&mut ctx, &signer, &Sequential));
        let fresh = Nullify::<S>::sign::<Digest>(&signer, round(3)).unwrap();
        let signature = fresh.attestation.signature.get().unwrap();
        assert_eq!(signature.vote.slot, 4);

        // Resume built just the first eight-leaf subtree. Exhaust it before
        // starting the worker, then require a wakeup and usable rebuilt paths.
        for slot in 5..8 {
            let vote = Nullify::<S>::sign::<Digest>(&signer, round(slot)).unwrap();
            assert_eq!(
                vote.attestation.signature.get().unwrap().vote.slot,
                slot as u32
            );
        }
        let mut ready = std::pin::pin!(signer.signing_ready());
        assert!(futures::poll!(&mut ready).is_pending());
        actor.start_local();
        assert!(ready.await);
        for slot in 8..13 {
            assert!(signer.signing_ready().await);
            let vote = Nullify::<S>::sign::<Digest>(&signer, round(slot)).unwrap();
            let sig = vote.attestation.signature.get().unwrap();
            assert_eq!(sig.forest, signature.forest);
            assert_eq!(sig.vote.slot, slot as u32);
            assert!(vote.verify::<_, Digest>(&mut ctx, &signer, &Sequential));
        }
    });
}

#[test]
fn reopening_requires_the_original_private_record_and_context() {
    runner().start(|ctx| async move {
        let initial = Initial::<E>::generate(&mut TestRng::new(8), &Sequential);
        let key = Authority::from_seed(95);
        let roster = vec![(id(1), initial.registration(&key))];
        let catalog = Catalog::new(Protocol::Simplex, NS, EPOCH, roster.clone()).unwrap();
        let (actor, _) = Actor::open(ctx.child("empty"), config("bound"), catalog, Sequential)
            .await
            .unwrap();
        assert!(matches!(
            actor.signer(key.clone(), None).await,
            Err(Error::Fenced)
        ));
        let catalog = Catalog::new(Protocol::Simplex, NS, EPOCH, roster.clone()).unwrap();
        let (actor, _) = Actor::open(ctx.child("init"), config("bound"), catalog, Sequential)
            .await
            .unwrap();
        drop(actor.signer(key.clone(), Some(initial)).await.unwrap());
        let wrong = Catalog::new(Protocol::Simplex, NS, Epoch::new(8), roster).unwrap();
        let (actor, _) = Actor::open(ctx.child("reopen"), config("bound"), wrong, Sequential)
            .await
            .unwrap();
        assert!(matches!(
            actor.signer(key, None).await,
            Err(Error::Partition)
        ));
    });
}

struct Committee {
    peers: Vec<P>,
    roster: Vec<(P, Registration<E>)>,
    keys: Vec<(Authority, Initial<E>)>,
}

fn committee(protocol: Protocol, size: u64) -> Committee {
    let mut rng = TestRng::new(57);
    let mut peers: Vec<_> = (1..=size).map(id).collect();
    peers.sort();
    let mut roster = Vec::new();
    let mut keys = Vec::new();
    for (i, name) in peers.iter().enumerate() {
        let key = Authority::from_seed(i as u64 + 100 * protocol as u64);
        let initial = Initial::generate(&mut rng, &Sequential);
        roster.push((name.clone(), initial.registration(&key)));
        keys.push((key, initial));
    }
    Committee {
        peers,
        roster,
        keys,
    }
}

#[test]
fn malformed_certificates_do_not_shift_batch_verdicts() {
    runner().start(|mut ctx| async move {
        let Committee { roster, keys, .. } = committee(Protocol::Simplex, 4);
        let catalog = || Catalog::new(Protocol::Simplex, NS, EPOCH, roster.clone()).unwrap();
        let verifier = S::verifier(catalog()).unwrap();
        let mut attestations = Vec::new();
        for (i, (key, initial)) in keys.into_iter().take(3).enumerate() {
            let (actor, _) = Actor::open(
                ctx.child("issuer").with_attribute("index", i),
                config(&format!("issuer_{i}")),
                catalog(),
                Sequential,
            )
            .await
            .unwrap();
            let (_actor, session) = actor.signer(key, Some(initial)).await.unwrap();
            let signer = S::signer(session).unwrap();
            attestations.push(
                Nullify::<S>::sign::<Digest>(&signer, round(1))
                    .unwrap()
                    .attestation,
            );
        }
        let valid = verifier
            .assemble(non_empty![@attestations.clone().into_iter()], &Sequential)
            .unwrap();
        let signatures = valid.signatures();
        let two = Signers::new(4, [Participant::new(0), Participant::new(1)]).unwrap();
        let short = Certificate::new(valid.signers().clone(), signatures[..2].to_vec());
        let minority = Certificate::new(two, signatures[..2].to_vec());
        // Fail after staging the first two signatures of this certificate.
        let wrong_owner = Certificate::new(
            valid.signers().clone(),
            [0, 1, 0].map(|i| signatures[i].clone()).to_vec(),
        );
        let subject = || Subject::Nullify { round: round(1) };
        let batch = [
            (subject(), &valid),
            (subject(), &short),
            (subject(), &minority),
            (subject(), &wrong_owner),
            (Subject::Nullify { round: round(2) }, &valid),
            (subject(), &valid),
        ];
        let results = verifier.verify_certificates::<_, Digest>(&mut ctx, &batch, &Sequential);
        assert_eq!(results, [true, false, false, false, false, true]);
        for ((subject, cert), result) in batch.into_iter().zip(results) {
            assert_eq!(
                verifier.verify_certificate::<_, Digest>(&mut ctx, subject, cert, &Sequential),
                result
            );
        }
        let mut bad = attestations[1].clone();
        bad.signature = attestations[0].signature.clone();
        let result = verifier.verify_attestations::<_, Digest, _>(
            &mut ctx,
            subject(),
            [attestations[0].clone(), bad, attestations[2].clone()],
            &Sequential,
        );
        assert_eq!(result.invalid, [Participant::new(1)]);
        assert_eq!(
            result.verified,
            [attestations[0].clone(), attestations[2].clone()]
        );
    });
}

#[test_collect_traces("ERROR")]
fn live_multimmit_finalizes_across_refresh_without_announcements(traces: TraceStorage) {
    runner().start(|ctx| async move {
        let Committee {
            peers,
            roster,
            keys,
        } = committee(Protocol::Multimmit, 2);
        let reader = id(3);
        let mut network = peers.clone();
        network.push(reader.clone());
        let oracle = start_network(&ctx, network.clone(), 4 * 1024 * 1024).await;
        let protocol = keys::test_config(
            EPOCH.get(),
            NS,
            2,
            vec![Participant::new(0)],
            PathLimits::new(2, 0),
        );
        let mut engines = Vec::new();
        let mut reports = Vec::new();
        let mut services = Vec::new();
        for (i, (authority, initial)) in keys.into_iter().enumerate() {
            let node = ctx.child("validator").with_attribute("node", i);
            let control = oracle.control(peers[i].clone());
            let planes = multimmit::Planes {
                data: control.register(0, BOUNDED_QUOTA).await.unwrap(),
                consensus: control.register(1, BOUNDED_QUOTA).await.unwrap(),
                certificates: control.register(2, BOUNDED_QUOTA).await.unwrap(),
                resolver: control.register(3, BOUNDED_QUOTA).await.unwrap(),
            };
            let catalog = Catalog::new(Protocol::Multimmit, NS, EPOCH, roster.clone()).unwrap();
            let (service, mail) = Actor::open(
                node.child("refresh"),
                config(&format!("forests_{i}")),
                catalog.clone(),
                Sequential,
            )
            .await
            .unwrap();
            let (service, session) = service.signer(authority, Some(initial)).await.unwrap();
            services.push(service.start(
                control.register(4, BOUNDED_QUOTA).await.unwrap(),
                control.clone(),
            ));
            let scheme = M::signer(protocol.parameters(), session).unwrap();
            let app = MockApplication::new();
            let reporter = RecordingReporter::<M, Digest>::default();
            reports.push((reporter.clone(), catalog));
            let engine_config = || multimmit::Config::<Sha256, _, _, _, _, _, _, _> {
                scheme: scheme.clone(),
                protocol: protocol.clone(),
                tuning: multimmit::config::Tuning {
                    production_interval: Duration::from_millis(100),
                    ..multimmit::config::Tuning::new(Duration::from_millis(500))
                },
                automaton: app.clone(),
                relay: app.clone(),
                reporter: reporter.clone(),
                strategy: Sequential,
                critical_strategy: Sequential,
                blocker: control.clone(),
                partition_prefix: format!("engine_{i}"),
                page_cache: CacheRef::new(paged::page_size(4096), NZUsize!(16)),
                mailbox_size: NZUsize!(128),
            };
            if i == 0 {
                assert!(matches!(
                    multimmit::Engine::open(node.child("ungated"), engine_config()).await,
                    Err(multimmit::OpenError::Config(
                        multimmit::config::Error::Refresh
                    ))
                ));
                let mut reserved = engine_config();
                reserved.scheme = M::reserve(&scheme, 1, false).unwrap().await.unwrap();
                assert!(matches!(
                    multimmit::Engine::open_with_refresh(
                        node.child("reserved"),
                        reserved,
                        mail.clone()
                    )
                    .await,
                    Err(multimmit::OpenError::Config(
                        multimmit::config::Error::Refresh
                    ))
                ));
                let mut other = engine_config();
                let foreign = Catalog::new(Protocol::Multimmit, NS, EPOCH, roster.clone()).unwrap();
                other.scheme = M::verifier(protocol.parameters(), foreign).unwrap();
                assert!(matches!(
                    multimmit::Engine::open_with_refresh(
                        node.child("mismatched"),
                        other,
                        mail.clone()
                    )
                    .await,
                    Err(multimmit::OpenError::Config(
                        multimmit::config::Error::Refresh
                    ))
                ));
            }
            let engine =
                multimmit::Engine::open_with_refresh(node.child("engine"), engine_config(), mail)
                    .await
                    .unwrap();
            engines.push(engine.start(planes));
        }
        for engine in &mut engines {
            engine.ready().await.unwrap();
        }
        // Each node can prepare its first replacement while the network is partitioned.
        ctx.sleep(Duration::from_millis(100)).await;
        link_all(&oracle, &network).await;
        let mut proven = None;
        for (reporter, catalog) in reports {
            let mut offset = 0;
            loop {
                let events = reporter.since(offset);
                offset += events.len();
                if let Some(proof) = events.iter().find_map(|event| match event {
                    Activity::Proven { proof, .. }
                        if proof.lqc().bundle().signatures().iter().all(|signature| {
                            catalog.manifest(signature.get().unwrap().forest).is_some()
                        }) =>
                    {
                        Some(proof)
                    }
                    _ => None,
                }) {
                    proven.get_or_insert((proof.id(), proof.lqc().encode()));
                    break;
                }
                ctx.sleep(Duration::from_millis(20)).await;
            }
        }

        // An archival reader joins with just the roster. A wrong key must
        // reach Marshal for attribution without starting any dependency work.
        let (id, bytes) = proven.unwrap();
        let cold = Catalog::new(Protocol::Multimmit, NS, EPOCH, roster).unwrap();
        let verifier = M::verifier(protocol.parameters(), cold.clone()).unwrap();
        let (actor, mailbox) =
            Actor::open(ctx.child("archive"), config("archive"), cold, Sequential)
                .await
                .unwrap();
        let _archive = actor.start(
            oracle
                .control(reader.clone())
                .register(4, BOUNDED_QUOTA)
                .await
                .unwrap(),
            oracle.control(reader),
        );
        let inspect = verifier.marshal_preflight::<Sha256>(&mailbox).unwrap();
        let wrong = multimmit::marshal::Key::Lqc {
            id: CertificateId::new(Digest([0; 32])),
        };
        let exact = multimmit::marshal::Key::Lqc { id };
        assert!(inspect(&peers[0], &wrong, &bytes).is_none());
        let Some(RepairCheck::Pending(repair)) = inspect(&peers[0], &exact, &bytes) else {
            panic!("a cold exact proof must fetch its manifests");
        };
        assert_eq!(repair.await, RepairStatus::Ready);
        assert!(inspect(&peers[0], &exact, &bytes).is_none());
        assert!(inspect(&peers[0], &wrong, &bytes).is_none());

        // The first engine to need another key stops without reporting a failure.
        for service in &services {
            service.abort();
        }
        let joins = engines.into_iter().map(|engine| engine.join().boxed());
        let _ = futures::future::select_all(joins).await;
        assert!(traces.get_by_level(Level::ERROR).is_empty());
    });
}

#[test]
fn live_simplex_finalizes_across_refresh() {
    run_simplex(SimplexStart::Ready);
}

#[test]
fn simplex_reconsiders_votes_after_advancing_with_an_empty_lease() {
    run_simplex(SimplexStart::Delayed);
}

#[test]
#[should_panic(expected = "refreshable schemes require Engine::new_with_refresh")]
fn simplex_refuses_ungated_refresh_signers() {
    run_simplex(SimplexStart::Ungated);
}

enum SimplexStart {
    Ready,
    Delayed,
    Ungated,
}

fn run_simplex(start: SimplexStart) {
    runner().start(|ctx| async move {
        // With four validators the other three can finalize while one waits for keys.
        // At epoch 7 the round-robin leaders of views 1, 2 and 3 are members 0, 1 and 2.
        const DELAYED_LEADER: usize = 2;
        let delayed = matches!(start, SimplexStart::Delayed);
        let Committee {
            peers,
            roster,
            keys,
        } = committee(Protocol::Simplex, if delayed { 4 } else { 2 });
        let oracle = start_network(&ctx, peers.clone(), 4 * 1024 * 1024).await;
        let relay = Arc::new(mocks::relay::Relay::<Digest, _>::new());
        let mut reporters = Vec::new();
        let mut paused = None;
        for (i, (authority, initial)) in keys.into_iter().enumerate() {
            let node = ctx.child("validator").with_attribute("node", i);
            let control = oracle.control(peers[i].clone());
            let (vs, vr) = control.register(0, BOUNDED_QUOTA).await.unwrap();
            let (cs, cr) = control.register(1, BOUNDED_QUOTA).await.unwrap();
            let (rs, rr) = control.register(2, BOUNDED_QUOTA).await.unwrap();
            let catalog = Catalog::new(Protocol::Simplex, NS, EPOCH, roster.clone()).unwrap();
            let cfg = config(&format!("simplex_keys_{i}"));
            let lease = cfg.lease.get();
            let (actor, mailbox) = Actor::open(node.child("refresh"), cfg, catalog, Sequential)
                .await
                .unwrap();
            let (actor, session) = actor.signer(authority, Some(initial)).await.unwrap();
            let network = control.register(3, BOUNDED_QUOTA).await.unwrap();
            if delayed && i == DELAYED_LEADER {
                drop(session.issuer.reserve(lease, true).await.unwrap());
                assert!(session.issuer.take_one().unwrap().is_none());
                paused = Some((actor, network, control.clone()));
            } else {
                actor.start(network, control.clone());
            }
            let scheme = S::signer(session).unwrap();
            let elector = RoundRobin::<Sha256>::default();
            let reporter = mocks::reporter::Reporter::new(
                node.child("reports"),
                mocks::reporter::Config {
                    participants: scheme.participants().clone(),
                    scheme: S::verifier(mailbox.catalog().clone()).unwrap(),
                    elector: elector.clone(),
                },
            );
            reporters.push(reporter.clone());
            let (application, app) = mocks::application::Application::new(
                node.child("application"),
                mocks::application::Config::<Sha256, _> {
                    relay: relay.clone(),
                    me: peers[i].clone(),
                    propose_latency: (10.0, 1.0),
                    verify_latency: (10.0, 1.0),
                    certify_latency: (10.0, 1.0),
                    should_certify: mocks::application::Certifier::Always,
                },
            );
            application.start();
            let engine_config = || consensus_simplex::Config {
                scheme: scheme.clone(),
                elector: elector.clone(),
                blocker: control.clone(),
                automaton: app.clone(),
                relay: app.clone(),
                reporter: reporter.clone(),
                strategy: Sequential,
                partition: format!("simplex_{i}"),
                mailbox_size: NZUsize!(128),
                epoch: EPOCH,
                floor: consensus_simplex::Floor::Genesis(mocks::application::genesis::<Sha256>(
                    EPOCH,
                )),
                leader_timeout: NZDuration!(Duration::from_secs(1)),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: NZDuration!(Duration::from_secs(2)),
                fetch_timeout: NZDuration!(Duration::from_millis(500)),
                fetch_retry_delay: Duration::from_millis(50),
                view_retention: ViewDelta::new(10),
                skip: consensus_simplex::SkipPolicy::Disabled,
                views_per_section: NZU64!(8),
                replay_buffer: NZUsize!(65536),
                write_buffer: NZUsize!(65536),
                page_cache: CacheRef::new(paged::page_size(4096), NZUsize!(32)),
                forward: consensus_simplex::ForwardPolicy::Disabled,
                track_historical_votes: false,
            };
            if matches!(start, SimplexStart::Ungated) {
                let _engine =
                    consensus_simplex::Engine::new(node.child("ungated"), engine_config());
                return;
            }
            if i == 0 {
                assert!(mocks::wrapped::Scheme::<S>::requires_external_evidence());
                let mut other = engine_config();
                let foreign = Catalog::new(Protocol::Simplex, NS, EPOCH, roster.clone()).unwrap();
                other.scheme = S::verifier(foreign).unwrap();
                assert!(matches!(
                    consensus_simplex::Engine::new_with_refresh(
                        node.child("mismatched"),
                        other,
                        mailbox.clone()
                    ),
                    Err(Error::Config)
                ));
                let mut wrong_epoch = engine_config();
                wrong_epoch.epoch = Epoch::new(EPOCH.get() + 1);
                assert!(matches!(
                    consensus_simplex::Engine::new_with_refresh(
                        node.child("wrong_epoch"),
                        wrong_epoch,
                        mailbox.clone()
                    ),
                    Err(Error::Config)
                ));
            }
            let engine = consensus_simplex::Engine::new_with_refresh(
                node.child("engine"),
                engine_config(),
                mailbox,
            )
            .unwrap();
            engine.start((vs, vr), (cs, cr), (rs, rr));
        }
        link_all(&oracle, &peers).await;
        if let Some((actor, network, control)) = paused {
            let reporter = &reporters[DELAYED_LEADER];
            let leader = &peers[DELAYED_LEADER];
            let view = View::new(3);
            while !reporter.finalizations.lock().contains_key(&View::new(2)) {
                ctx.sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(reporter.leaders.lock().get(&view), Some(leader));
            // Let the application finish its proposal while the lease is empty.
            // No peer can drive the next vote until this leader publishes it.
            ctx.sleep(Duration::from_millis(100)).await;
            assert!(!reporter.notarizes.lock().contains_key(&view));
            let deadline = ctx.current() + Duration::from_millis(500);
            actor.start(network, control);
            while !reporter.finalizations.lock().contains_key(&view) {
                assert!(
                    ctx.current() < deadline,
                    "refill must unblock the original view before timeout"
                );
                ctx.sleep(Duration::from_millis(5)).await;
            }
            assert!(
                reporter.notarizes.lock()[&view]
                    .values()
                    .any(|voters| voters.contains(leader))
            );
            // Reconsidering the older pending views must respect the new finality floor.
            assert!(reporter.finalizes.lock().iter().all(|(v, proposals)| {
                *v >= view || proposals.values().all(|voters| !voters.contains(leader))
            }));
        }
        for reporter in reporters {
            while reporter.finalizations.lock().len() < 12 {
                ctx.sleep(Duration::from_millis(20)).await;
            }
            reporter.assert_no_faults();
            reporter.assert_no_invalid();
        }
    });
}

#[test]
fn data_batch_spans_generations_and_restarts_at_the_synced_frontier() {
    // The low watermark of the longer lease exceeds the two data slots.
    for lease in [4, 12] {
        check_data_batch(lease);
    }
}

fn check_data_batch(lease: usize) {
    let ((roster, used), checkpoint) = runner().start_and_recover(|mut ctx| async move {
        let owner = id(1);
        let key = Authority::from_seed(17);
        let initial = Initial::<E>::generate(&mut ctx, &Sequential);
        let roster = vec![(owner.clone(), initial.registration(&key))];
        let catalog = Catalog::new(Protocol::Multimmit, NS, EPOCH, roster.clone()).unwrap();
        let network = start_network(&ctx, vec![owner.clone()], 32768).await;
        let channel = network
            .control(owner.clone())
            .register(0, BOUNDED_QUOTA)
            .await
            .unwrap();
        let mut limits = config("hot");
        limits.control_reserve = 14;
        limits.lease = NZUsize!(lease);
        let (actor, _) = Actor::open(ctx.child("service"), limits, catalog, Sequential)
            .await
            .unwrap();
        let (actor, session) = actor.signer(key, Some(initial)).await.unwrap();
        let _task = actor.start(channel, network.control(owner));
        let mut used = BTreeSet::new();
        let mut forests = BTreeSet::new();
        // Spend slot zero on control. Even a batch that exceeds the
        // entire data region must take slot one before it rolls over.
        let (first, control) = session
            .issuer
            .reserve(1, true)
            .await
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(control.sign(&[6; 32].into()).slot, 0);
        for _ in 0..2 {
            let batch = session.issuer.reserve(5, false).await.unwrap();
            for (id, key) in batch {
                let slot = key.sign(&[7; 32].into()).slot;
                assert!(slot < 2);
                assert!(used.insert((id, slot)));
                forests.insert(id);
            }
        }
        assert!(used.contains(&(first, 1)));
        assert_eq!(forests.len(), 6);
        (roster, used)
    });
    deterministic::Runner::from(checkpoint).start(|ctx| async move {
        let catalog = Catalog::new(Protocol::Multimmit, NS, EPOCH, roster).unwrap();
        let (actor, _) = Actor::open(ctx.child("reopen"), config("hot"), catalog, Sequential)
            .await
            .unwrap();
        let (_actor, session) = actor.signer(Authority::from_seed(17), None).await.unwrap();
        let (id, key) = session.issuer.take_one().unwrap().unwrap();
        assert!(!used.contains(&(id, key.sign(&[8; 32].into()).slot)));
    });
}

#[test]
fn restarts_skip_slots_but_keep_the_prepared_forest() {
    let key = || Authority::from_seed(23);
    let initial = Initial::<E>::generate(&mut TestRng::new(23), &Sequential);
    let roster = vec![(id(1), initial.registration(&key()))];
    let mut initial = Some(initial);
    let mut checkpoint = None;
    let mut standby = None;
    let mut spent = BTreeSet::new();
    // The epoch has one replacement forest, so a restart must not use it up.
    for (first, count) in [(0, 3), (8, 3), (0, E::SLOTS)] {
        let runner = checkpoint
            .take()
            .map_or_else(runner, deterministic::Runner::from);
        let (roster, initial) = (roster.clone(), initial.take());
        let ((prepared, keys), state) = runner.start_and_recover(|ctx| async move {
            let limit = NZU32!(1);
            let catalog =
                Catalog::with_generations(Protocol::Multimmit, NS, EPOCH, limit, roster).unwrap();
            let open = Actor::open(
                ctx.child("open"),
                config("loop"),
                catalog.clone(),
                Sequential,
            );
            let (actor, _) = open.await.unwrap();
            let (actor, session) = actor.signer(key(), initial).await.unwrap();
            actor.start_local();
            // Three of four prepaid slots pass the low watermark, which syncs
            // another lease. The crash then skips five slots.
            let keys = session.issuer.reserve(count, true).await.unwrap();
            ctx.sleep(Duration::from_secs(1)).await;
            let prepared = catalog.replacements();
            let sign = |(id, key): signing::Key<E, _>| (id, key.sign(&[9; 32].into()).slot);
            (prepared, keys.into_iter().map(sign).collect::<Vec<_>>())
        });
        checkpoint = Some(state);
        assert_eq!(prepared.len(), 1);
        assert_eq!(*standby.get_or_insert(prepared[0]), prepared[0]);
        assert_eq!(keys[0].1, first);
        for key in keys {
            assert!(spent.insert(key));
        }
    }
    let replaced = spent.iter().filter(|(id, _)| Some(*id) == standby);
    assert_eq!(replaced.count(), E::SLOTS);
}

#[test]
fn a_member_cannot_outgrow_its_generations() {
    runner().start(|mut ctx| async move {
        let key = Authority::from_seed(19);
        let initial = Initial::<E>::generate(&mut ctx, &Sequential);
        let roster = vec![(id(1), initial.registration(&key))];
        let open = Catalog::new(Protocol::Multimmit, NS, EPOCH, roster.clone()).unwrap();
        let limit = NZU32!(1);
        let catalog =
            Catalog::with_generations(Protocol::Multimmit, NS, EPOCH, limit, roster).unwrap();
        assert_ne!(open.commitment(), catalog.commitment());
        let excess = Manifest::sign(
            &key,
            catalog.commitment(),
            Participant::new(0),
            2,
            Initial::<E>::generate(&mut ctx, &Sequential)
                .registration(&key)
                .roots,
        );
        let (actor, mailbox) =
            Actor::open(ctx.child("service"), config("capped"), catalog, Sequential)
                .await
                .unwrap();
        let (actor, session) = actor.signer(key, Some(initial)).await.unwrap();
        let service = actor.start_local();
        assert!(matches!(mailbox.install(excess).await, Err(Error::Invalid)));

        // The signer spends its only replacement completely. Later reservations
        // fail, whichever class runs out.
        let data = E::SLOTS - 2;
        let spent = session.issuer.reserve(2 * data, false).await.unwrap();
        assert_eq!(
            spent
                .iter()
                .map(|(id, _)| id)
                .collect::<BTreeSet<_>>()
                .len(),
            2
        );
        for (count, control) in [(1, false), (3, true)] {
            assert!(matches!(
                session.issuer.reserve(count, control).await,
                Err(Error::Exhausted)
            ));
        }
        // An impossible reservation must not burn the two remaining control keys.
        assert_eq!(session.issuer.reserve(2, true).await.unwrap().len(), 2);
        assert!(matches!(
            session.issuer.reserve(1, true).await,
            Err(Error::Exhausted)
        ));
        assert!(service.now_or_never().is_none());
    });
}

#[test]
fn refresh_faults_are_attributed_to_the_signer_or_the_supplier() {
    runner().start(|mut ctx| async move {
        let owner = id(1);
        let reader = id(2);
        let bad = id(3);
        let relay = id(4);
        let peers = vec![owner.clone(), reader.clone(), bad.clone(), relay.clone()];
        let net = start_network(&ctx, peers.clone(), 32768).await;
        let reader_control = net.control(reader.clone());
        let incoming = reader_control.register(0, BOUNDED_QUOTA).await.unwrap();
        let (mut sender, mut requests) = net
            .control(bad.clone())
            .register(0, BOUNDED_QUOTA)
            .await
            .unwrap();
        let (mut origin, _rx) = net
            .control(owner.clone())
            .register(0, BOUNDED_QUOTA)
            .await
            .unwrap();
        let relay_control = net.control(relay.clone());
        let outgoing = relay_control.register(0, BOUNDED_QUOTA).await.unwrap();
        link_all(&net, &peers).await;
        ctx.sleep(Duration::from_millis(10)).await;

        let authority = Authority::from_seed(17);
        let registration = Initial::<E>::generate(&mut ctx, &Sequential).registration(&authority);
        let catalog = || {
            Catalog::new(
                Protocol::Simplex,
                NS,
                EPOCH,
                vec![(owner.clone(), registration.clone())],
            )
            .unwrap()
        };
        let (actor, mail) =
            Actor::open(ctx.child("reader"), config("reader"), catalog(), Sequential)
                .await
                .unwrap();
        let _reader = actor.start(incoming, reader_control);
        let (server, archive) =
            Actor::open(ctx.child("relay"), config("relay"), catalog(), Sequential)
                .await
                .unwrap();
        let _server = server.start(outgoing, relay_control);
        let issuer = Participant::new(0);
        let make = |rng: &mut deterministic::Context| {
            let roots = Initial::<E>::generate(rng, &Sequential)
                .registration(&authority)
                .roots;
            Manifest::sign(&authority, mail.catalog().commitment(), issuer, 1, roots)
        };
        let first = make(&mut ctx);
        let second = make(&mut ctx);
        let mut forged = first.clone();
        forged.signature = second.signature.clone();

        // A delayed manifest with a different suite and epoch has a different
        // size. Inspect its catalog context before applying today's bounds.
        let stale_roots = Initial::<E, WotsCBlake3_256>::generate(&mut ctx, &Sequential)
            .registration(&authority)
            .roots;
        let stale = Manifest::sign(&authority, Digest([13; 32]), issuer, 1, stale_roots);
        origin.send(
            Recipients::One(reader.clone()),
            (actor::ANNOUNCE, stale).encode(),
            false,
        );

        // Neither an unsolicited reply nor an unanswered GET proves a fault.
        sender.send(
            Recipients::One(reader.clone()),
            (actor::FOUND, forged.clone()).encode(),
            false,
        );
        assert!(matches!(
            mail.ensure(relay.clone(), issuer, first.id()).await,
            Err(Error::Missing(_))
        ));
        assert!(net.blocked().await.unwrap().is_empty());

        let (result, ()) = futures::join!(mail.ensure(bad.clone(), issuer, first.id()), async {
            let (source, _) = requests.recv().await.unwrap();
            assert_eq!(source, reader);
            sender.send(
                Recipients::One(source),
                (actor::FOUND, forged).encode(),
                false,
            );
        });
        assert!(matches!(result, Err(Error::Missing(_))));
        assert_eq!(
            net.blocked().await.unwrap(),
            vec![(reader.clone(), bad.clone())]
        );
        assert!(!mail.catalog().contains(issuer, first.id()));

        net.unblock(reader.clone(), bad.clone()).await.unwrap();
        sender.send(Recipients::One(reader.clone()), vec![actor::FOUND], false);
        ctx.sleep(Duration::from_millis(10)).await;
        assert_eq!(net.blocked().await.unwrap(), vec![(reader.clone(), bad)]);

        // A bad announcement is checked on demand. The honest supplier can
        // still complete that same request after the owner is disconnected.
        let mut preview = first.clone();
        preview.signature = second.signature.clone();
        origin.send(
            Recipients::One(reader.clone()),
            (actor::ANNOUNCE, preview).encode(),
            false,
        );
        ctx.sleep(Duration::from_millis(10)).await;
        archive.install(first.clone()).await.unwrap();
        mail.ensure(relay.clone(), issuer, first.id())
            .await
            .unwrap();
        assert!(
            net.blocked()
                .await
                .unwrap()
                .contains(&(reader.clone(), owner.clone()))
        );

        net.unblock(reader.clone(), owner.clone()).await.unwrap();
        archive.install(second.clone()).await.unwrap();
        mail.ensure(relay.clone(), issuer, second.id())
            .await
            .unwrap();
        let blocked = net.blocked().await.unwrap();
        assert!(blocked.contains(&(reader.clone(), owner)));
        assert!(!blocked.contains(&(reader, relay)));
        assert!(mail.catalog().contains(issuer, first.id()));
        assert!(mail.catalog().contains(issuer, second.id()));
    });
}

#[test]
fn withholding_suppliers_cannot_crowd_out_member_repairs() {
    runner().start(|mut ctx| async move {
        let [owner, reader, first, second] = [id(1), id(2), id(3), id(4)];
        let peers = vec![owner.clone(), reader.clone(), first.clone(), second.clone()];
        let network = start_network(&ctx, peers.clone(), 32768).await;
        let key = Authority::from_seed(11);
        let initial = Initial::<E>::generate(&mut ctx, &Sequential);
        let roster = vec![(owner.clone(), initial.registration(&key))];
        let catalog = || Catalog::new(Protocol::Simplex, NS, EPOCH, roster.clone()).unwrap();
        let mut cfg = config("receiver");
        cfg.capacity = NZUsize!(4);
        let retry = cfg.retry;
        let (actor, mailbox) = Actor::open(ctx.child("receiver"), cfg, catalog(), Sequential)
            .await
            .unwrap();
        let control = network.control(reader.clone());
        actor.start(
            control.register(0, BOUNDED_QUOTA).await.unwrap(),
            control.clone(),
        );
        let (_, rx) = control
            .register(1, Quota::per_second(NZU32!(1)))
            .await
            .unwrap();
        let issuer = Participant::new(0);
        let mut gate = mailbox.gate(rx, move |_, bytes| {
            let mut refs = References::default();
            refs.insert(issuer, ForestId::decode(bytes).unwrap())?;
            Ok(refs)
        });
        assert_eq!(gate.capacity().get(), 4);
        let (server, archive) =
            Actor::open(ctx.child("server"), config("server"), catalog(), Sequential)
                .await
                .unwrap();
        let control = network.control(owner.clone());
        server.start(
            control.register(0, BOUNDED_QUOTA).await.unwrap(),
            control.clone(),
        );
        let (mut honest, _rx) = control.register(1, BOUNDED_QUOTA).await.unwrap();
        let mut silent = Vec::new();
        for peer in [first.clone(), second] {
            let control = network.control(peer);
            let (_, requests) = control.register(0, BOUNDED_QUOTA).await.unwrap();
            let (sender, _) = control.register(1, BOUNDED_QUOTA).await.unwrap();
            silent.push((sender, requests));
        }
        link_all(&network, &peers).await;

        // Two withholding suppliers fill the four shared slots. Each tries
        // to exceed its own share. Observe the actual GETs before proceeding.
        for (i, (sender, _)) in silent.iter_mut().enumerate() {
            for j in 0..3 {
                sender.send(
                    Recipients::One(reader.clone()),
                    Digest([(3 * i + j) as u8; 32]).encode(),
                    true,
                );
            }
        }
        select! {
            result = gate.recv() => panic!("unexpected delivery: {result:?}"),
            _ = ctx.sleep(retry / 2) => {},
        }
        for (_, requests) in &mut silent {
            for _ in 0..2 {
                assert_eq!(requests.recv().now_or_never().unwrap().unwrap().0, reader);
            }
            assert!(requests.recv().now_or_never().is_none());
        }
        assert!(matches!(
            mailbox.ensure(first, issuer, Digest([9; 32])).await,
            Err(Error::Busy)
        ));

        // The member must make progress repeatedly before any waiter times out.
        let start = ctx.current();
        for serial in 1..=3 {
            let roots = Initial::<E>::generate(&mut ctx, &Sequential)
                .registration(&key)
                .roots;
            let manifest =
                Manifest::sign(&key, mailbox.catalog().commitment(), issuer, serial, roots);
            let wanted = manifest.id();
            archive.install(manifest).await.unwrap();
            honest.send(Recipients::One(reader.clone()), wanted.encode(), true);
            let (from, bytes) = gate.recv().await.unwrap();
            assert_eq!(from, owner);
            assert_eq!(ForestId::decode(bytes).unwrap(), wanted);
            assert!(mailbox.catalog().contains(issuer, wanted));
        }
        assert!(ctx.current() < start + 2 * retry);
        assert!(network.blocked().await.unwrap().is_empty());
    });
}

#[test]
fn member_repairs_wait_behind_a_full_inbox() {
    runner().start(|mut ctx| async move {
        let [owner, reader, silent] = [id(1), id(2), id(3)];
        let peers = vec![owner.clone(), reader.clone(), silent.clone()];
        let network = start_network(&ctx, peers.clone(), 32768).await;
        let key = Authority::from_seed(11);
        let mut forest = || Initial::<E>::generate(&mut ctx, &Sequential).registration(&key);
        let roster = vec![(owner.clone(), forest())];
        let catalog = || Catalog::new(Protocol::Simplex, NS, EPOCH, roster.clone()).unwrap();
        let issuer = Participant::new(0);
        let manifest = Manifest::sign(&key, catalog().commitment(), issuer, 1, forest().roots);
        let wanted = manifest.id();
        let (server, archive) =
            Actor::open(ctx.child("server"), config("server"), catalog(), Sequential)
                .await
                .unwrap();
        let control = network.control(owner.clone());
        server.start(control.register(0, BOUNDED_QUOTA).await.unwrap(), control);
        archive.install(manifest).await.unwrap();
        let mut limits = config("reader");
        limits.capacity = NZUsize!(1);
        let (actor, mailbox) = Actor::open(ctx.child("reader"), limits, catalog(), Sequential)
            .await
            .unwrap();
        link_all(&network, &peers).await;

        // The actor grants the member its reserved slot. The inbox ahead of
        // the actor must not refuse the request first.
        let mut withheld = Box::pin(mailbox.ensure(silent, issuer, Digest([9; 32])));
        let mut repair = Box::pin(mailbox.ensure(owner, issuer, wanted));
        assert!((&mut withheld).now_or_never().is_none());
        assert!((&mut repair).now_or_never().is_none());
        let control = network.control(reader);
        actor.start(control.register(0, BOUNDED_QUOTA).await.unwrap(), control);
        repair.await.unwrap();
        assert!(mailbox.catalog().contains(issuer, wanted));
    });
}

#[test]
fn archive_admission_replenishes_after_competing_requests() {
    runner().start(|mut ctx| async move {
        let a = id(1);
        let b = id(2);
        let relay = id(3);
        let peers = vec![a.clone(), b.clone(), relay.clone()];
        let net = start_network(&ctx, peers.clone(), 32768).await;
        let authority = Authority::from_seed(12);
        let initial = Initial::<E>::generate(&mut ctx, &Sequential);
        let roster = vec![
            (a.clone(), initial.registration(&authority)),
            (
                relay.clone(),
                Initial::<E>::generate(&mut ctx, &Sequential)
                    .registration(&Authority::from_seed(13)),
            ),
        ];
        let issuer = Participant::from_usize(usize::from(a > relay));
        let archive = Catalog::new(Protocol::Simplex, NS, EPOCH, roster.clone()).unwrap();
        let (forwarder, copies) =
            Actor::open(ctx.child("relay"), config("relay"), archive, Sequential)
                .await
                .unwrap();
        let _relay = forwarder.start(
            net.control(relay.clone())
                .register(0, BOUNDED_QUOTA)
                .await
                .unwrap(),
            net.control(relay.clone()),
        );
        let source = Catalog::new(Protocol::Simplex, NS, EPOCH, roster.clone()).unwrap();
        let destination = Catalog::new(Protocol::Simplex, NS, EPOCH, roster).unwrap();
        let (server, origin) = Actor::open(ctx.child("server"), config("out"), source, Sequential)
            .await
            .unwrap();
        let mut one = config("in");
        one.burst = NZUsize!(2);
        one.capacity = NZUsize!(2);
        let (reader, sink) = Actor::open(ctx.child("reader"), one, destination.clone(), Sequential)
            .await
            .unwrap();
        let channel = net
            .control(a.clone())
            .register(0, BOUNDED_QUOTA)
            .await
            .unwrap();
        let mut announcements = channel.0.clone();
        let _server = server.start(channel, net.control(a.clone()));
        let _reader = reader.start(
            net.control(b.clone())
                .register(0, BOUNDED_QUOTA)
                .await
                .unwrap(),
            net.control(b.clone()),
        );
        link_all(&net, &peers).await;
        ctx.sleep(Duration::from_millis(10)).await;
        let mut ids = Vec::new();
        for i in 0..5 {
            let roots = Initial::<E>::generate(&mut ctx, &Sequential)
                .registration(&authority)
                .roots;
            let manifest =
                Manifest::sign(&authority, destination.commitment(), issuer, i + 1, roots);
            ids.push(manifest.id());
            if i == 2 {
                // The issuer announces the real ID with a signature over different roots.
                let mut invalid = manifest.clone();
                invalid.signature = origin.catalog().manifest(ids[0]).unwrap().signature.clone();
                announcements.send(
                    Recipients::One(b.clone()),
                    (actor::ANNOUNCE, invalid).encode(),
                    false,
                );
            }
            copies.install(manifest.clone()).await.unwrap();
            origin.install(manifest).await.unwrap();
        }
        // Occupy the shared slots. A member can still repair a whole
        // parallel batch and spend its entire discovery budget.
        let start = ctx.current();
        let (first, second, ()) = futures::join!(
            sink.ensure(b.clone(), issuer, Digest([7; 32])),
            sink.ensure(b, issuer, Digest([8; 32])),
            async {
                ctx.sleep(Duration::from_millis(5)).await;
                futures::try_join!(
                    sink.ensure(a.clone(), issuer, ids[0]),
                    sink.ensure(a.clone(), issuer, ids[1]),
                )
                .unwrap();
            }
        );
        assert!(first.is_err() && second.is_err());
        // A bad preview must not spend either of the relay's two discoveries.
        sink.ensure(relay.clone(), issuer, ids[2]).await.unwrap();
        sink.ensure(relay, issuer, ids[3]).await.unwrap();
        assert!(ctx.current() < start + Duration::from_millis(500));
        // The original source must wait, but the caller need not resubmit.
        sink.ensure(a, issuer, ids[4]).await.unwrap();
        assert!(ctx.current() >= start + Duration::from_millis(900));
        for id in ids {
            assert!(destination.contains(issuer, id));
        }
    });
}

#[test]
fn local_backpressure_does_not_spend_get_attempts() {
    let config = config("send");
    let peer = id(1);
    let members = Set::try_from([peer.clone()]).unwrap();
    let forest = Digest([2; 32]);
    let mut now = SystemTime::UNIX_EPOCH;
    let mut requests = requests::Requests::<P, E, DefaultVariant>::new(1, now);
    let (tx, mut rx) = oneshot::channel();
    requests.queue(peer.clone(), Participant::new(0), forest, tx, now);

    // A refused first send cannot solicit a reply. A refused retry must
    // still allow a delayed reply to a previously accepted GET.
    for (accepted, solicited) in [
        (false, false),
        (true, true),
        (false, true),
        (true, true),
        (true, true),
    ] {
        let mut called = false;
        requests.retry(now, &config, &members, |_, _| {
            called = true;
            accepted
        });
        assert!(called);
        assert_eq!(requests.expects(&peer, forest), solicited);
        now += config.retry;
    }
    requests.retry(now, &config, &members, |_, _| panic!("fourth GET"));
    assert!(matches!(rx.try_recv(), Ok(Err(Error::Missing(id))) if id == forest));
    assert!(requests.deadline().is_none());

    let (tx, mut rx) = oneshot::channel();
    requests.queue(peer, Participant::new(0), forest, tx, now);
    for _ in 0..3 {
        requests.retry(now, &config, &members, |_, _| false);
        now += config.retry;
    }
    assert!(matches!(rx.try_recv(), Ok(Err(Error::Busy))));
    assert!(requests.deadline().is_none());
}

#[test]
fn queued_archive_precedes_a_fresh_retry_from_an_earlier_peer() {
    runner().start(|mut ctx| async move {
        let owner = id(1);
        let reader = id(2);
        let [slow, archive] = if id(3) < id(4) {
            [id(3), id(4)]
        } else {
            [id(4), id(3)]
        };
        let peers = vec![reader.clone(), slow.clone(), archive.clone()];
        let network = start_network(&ctx, peers.clone(), 32768).await;
        let authority = Authority::from_seed(9);
        let initial = Initial::<E>::generate(&mut ctx, &Sequential);
        let roster = vec![(owner, initial.registration(&authority))];
        let catalog = || Catalog::new(Protocol::Simplex, NS, EPOCH, roster.clone()).unwrap();
        let issuer = Participant::new(0);
        let manifest = Manifest::sign(
            &authority,
            catalog().commitment(),
            issuer,
            1,
            Initial::<E>::generate(&mut ctx, &Sequential)
                .registration(&authority)
                .roots,
        );
        let wanted = manifest.id();
        let mut cfg = config("reader");
        cfg.burst = NZUsize!(1);
        cfg.capacity = NZUsize!(2);
        let (client, inbox) = Actor::open(ctx.child("reader"), cfg, catalog(), Sequential)
            .await
            .unwrap();
        let (server, copies) = Actor::open(
            ctx.child("archive"),
            config("archive"),
            catalog(),
            Sequential,
        )
        .await
        .unwrap();
        let _client = client.start(
            network
                .control(reader.clone())
                .register(0, BOUNDED_QUOTA)
                .await
                .unwrap(),
            network.control(reader),
        );
        let _server = server.start(
            network
                .control(archive.clone())
                .register(0, BOUNDED_QUOTA)
                .await
                .unwrap(),
            network.control(archive.clone()),
        );
        let _silent = network
            .control(slow.clone())
            .register(0, BOUNDED_QUOTA)
            .await
            .unwrap();
        link_all(&network, &peers).await;
        copies.install(manifest).await.unwrap();
        ctx.sleep(Duration::from_millis(10)).await;
        let start = ctx.current();
        // The silent archive consumes the first window, then re-enters the queue
        // behind the honest archive before the next window opens.
        let ((), served_at) = futures::join!(
            async {
                for _ in 0..2 {
                    assert!(matches!(
                        inbox.ensure(slow.clone(), issuer, Digest([7; 32])).await,
                        Err(Error::Missing(_))
                    ));
                }
            },
            async {
                ctx.sleep(Duration::from_millis(10)).await;
                inbox.ensure(archive, issuer, wanted).await.unwrap();
                ctx.current()
            }
        );
        assert!(served_at < start + Duration::from_millis(1500));
    });
}

#[test]
fn a_response_settles_the_owner_of_a_misattributed_forest() {
    runner().start(|mut ctx| async move {
        let owner = id(1);
        let other = id(2);
        let peers = vec![owner.clone(), other.clone()];
        let network = start_network(&ctx, peers.clone(), 32768).await;
        let authority = Authority::from_seed(1);
        let roster = vec![
            (
                owner.clone(),
                Initial::<E>::generate(&mut ctx, &Sequential).registration(&authority),
            ),
            (
                other.clone(),
                Initial::<E>::generate(&mut ctx, &Sequential)
                    .registration(&Authority::from_seed(2)),
            ),
        ];
        let catalog = || Catalog::new(Protocol::Multimmit, NS, EPOCH, roster.clone()).unwrap();
        let remote = catalog();
        let issuer = Participant::from_usize(remote.members.position(&owner).unwrap());
        let wrong = Participant::new(1 - issuer.get());
        let (server, copies) =
            Actor::open(ctx.child("server"), config("server"), catalog(), Sequential)
                .await
                .unwrap();
        let (client, inbox) = Actor::open(
            ctx.child("client"),
            config("client"),
            remote.clone(),
            Sequential,
        )
        .await
        .unwrap();
        let a = network.control(owner.clone());
        let b = network.control(other.clone());
        let _server = server.start(a.register(0, BOUNDED_QUOTA).await.unwrap(), a.clone());
        let _client = client.start(b.register(0, BOUNDED_QUOTA).await.unwrap(), b.clone());
        link_all(&network, &peers).await;

        // A solicited response authenticates its actual owner even when the
        // first reference to this cold ID names another member.
        let next = Manifest::sign(
            &authority,
            remote.commitment(),
            issuer,
            1,
            Initial::<E>::generate(&mut ctx, &Sequential)
                .registration(&authority)
                .roots,
        );
        let id = next.id();
        copies.install(next).await.unwrap();
        assert!(matches!(
            inbox.ensure(owner, wrong, id).await,
            Err(Error::Invalid)
        ));
        assert!(remote.contains(issuer, id));
    });
}

#[test]
fn paired_repairs_require_both_halves_and_preserve_proven_faults() {
    runner().start(|_| async move {
        use RepairStatus::{Invalid, Ready, Unavailable};
        let half = |status| {
            Some(RepairCheck::Pending(
                Box::pin(std::future::ready(status)) as Pending
            ))
        };
        for (first, second, expected) in [
            (Ready, Ready, Ready),
            (Ready, Unavailable, Unavailable),
            (Invalid, Unavailable, Invalid),
        ] {
            for (left, right) in [(first, second), (second, first)] {
                let Some(RepairCheck::Pending(repair)) = join(half(left), half(right)) else {
                    panic!("both halves require repair");
                };
                assert_eq!(repair.await, expected);
            }
        }
    });
}

#[test]
fn known_wrong_owner_never_triggers_discovery() {
    runner().start(|mut ctx| async move {
        let key = Authority::from_seed(12);
        let roster = vec![
            (
                id(1),
                Initial::<E>::generate(&mut ctx, &Sequential).registration(&key),
            ),
            (
                id(2),
                Initial::<E>::generate(&mut ctx, &Sequential)
                    .registration(&Authority::from_seed(13)),
            ),
        ];
        let catalog = Catalog::new(Protocol::Simplex, NS, EPOCH, roster).unwrap();
        let owner = Participant::from_usize(usize::from(id(1) > id(2)));
        let other = Participant::new(1 - owner.get());
        let replacement = Manifest::sign(
            &key,
            catalog.commitment(),
            owner,
            1,
            Initial::<E>::generate(&mut ctx, &Sequential)
                .registration(&key)
                .roots,
        );
        let initial = catalog.initial[usize::from(owner)];
        let (actor, inbox) =
            Actor::open(ctx.child("reader"), config("reader"), catalog, Sequential)
                .await
                .unwrap();
        let _actor = actor.start_local();
        let renewed = replacement.id();
        inbox.install(replacement).await.unwrap();
        for forest in [initial, renewed] {
            let mut refs = References::default();
            refs.insert(other, forest).unwrap();
            assert!(matches!(
                inbox.preflight(&id(3), refs),
                Some(RepairCheck::Invalid)
            ));
            assert!(matches!(
                inbox.ensure(id(3), other, forest).await,
                Err(Error::Invalid)
            ));
            assert!(inbox.ensure(id(3), owner, forest).await.is_ok());
        }
        let mut unknown = References::default();
        unknown.insert(owner, Digest([7; 32])).unwrap();
        // A forest has one issuer, so naming two for it needs no manifest to judge.
        assert!(matches!(
            unknown.clone().insert(other, Digest([7; 32])),
            Err(Error::Invalid)
        ));
        // A single certificate has a single verdict. Its invalid signer
        // cannot hide behind a second signer withholding a manifest.
        let mut mixed = unknown.clone();
        mixed.insert(other, initial).unwrap();
        assert!(matches!(
            inbox.preflight(&id(3), mixed),
            Some(RepairCheck::Invalid)
        ));
        assert!(matches!(
            inbox.preflight(&id(3), unknown.clone()),
            Some(RepairCheck::Pending(_))
        ));
        let mut wrong = References::default();
        wrong.insert(other, renewed).unwrap();
        let check = |refs: &References| inbox.preflight(&id(3), refs.clone());
        for (left, right) in [(&wrong, &unknown), (&unknown, &wrong)] {
            // No future is polled and no discovery credit can be spent.
            assert!(matches!(
                join(check(left), check(right)),
                Some(RepairCheck::Invalid)
            ));
        }
    });
}

#[test]
fn provisional_registration_survives_crash_but_cannot_reset_a_signer() {
    let (registration, checkpoint) = runner().start_and_recover(|ctx| async move {
        let key = Authority::from_seed(427);
        Registration::<E>::provision(ctx, &config("pre"), &key, Sequential)
            .await
            .unwrap()
    });
    deterministic::Runner::from(checkpoint).start(|ctx| async move {
        let key = Authority::from_seed(427);
        let cfg = config("pre");
        assert!(
            Registration::<E, WotsCBlake3W256>::provision(
                ctx.child("wrong"),
                &cfg,
                &key,
                Sequential
            )
            .await
            .is_err()
        );
        let repeated = Registration::<E>::provision(ctx.child("load"), &cfg, &key, Sequential)
            .await
            .unwrap();
        assert_eq!(repeated, registration);
        let catalog =
            Catalog::new(Protocol::Simplex, NS, EPOCH, vec![(id(1), registration)]).unwrap();
        // The registered secret never leaves its partition, so another prefix
        // cannot start a second lease over the same keys.
        let other = config("other");
        let (actor, _) = Actor::open(ctx.child("other"), other, catalog.clone(), Sequential)
            .await
            .unwrap();
        assert!(matches!(
            actor.signer(key.clone(), None).await,
            Err(Error::Fenced)
        ));
        let catalog = Catalog::new(
            Protocol::Simplex,
            NS,
            EPOCH,
            vec![(id(1), catalog.keys[0].clone())],
        )
        .unwrap();
        let (actor, _) = Actor::open(ctx.child("writer"), cfg.clone(), catalog, Sequential)
            .await
            .unwrap();
        let (actor, session) = actor.signer(key.clone(), None).await.unwrap();
        let signer = S::signer(session).unwrap();
        assert!(Nullify::<S>::sign::<Digest>(&signer, round(1)).is_some());
        drop(actor);
        assert!(matches!(
            Registration::<E>::provision(ctx.child("reset"), &cfg, &key, Sequential).await,
            Err(Error::Fenced)
        ));
    });
}

#[test]
fn closing_writer_wakes_pending_signers() {
    runner().start(|mut ctx| async move {
        let authority = Authority::from_seed(91);
        let initial = Initial::<E>::generate(&mut ctx, &Sequential);
        let roster = vec![(id(1), initial.registration(&authority))];
        let catalog = Catalog::new(Protocol::Multimmit, NS, EPOCH, roster).unwrap();
        let limits = config("close");
        let lease = limits.lease.get();
        let (actor, _) = Actor::open(ctx.child("writer"), limits, catalog, Sequential)
            .await
            .unwrap();
        let (actor, session) = actor.signer(authority, Some(initial)).await.unwrap();

        // Leave the writer unstarted so it cannot extend the first lease.
        let mut batch = std::pin::pin!(session.issuer.reserve(lease + 1, false));
        assert!(futures::poll!(&mut batch).is_pending());
        let mut ready = std::pin::pin!(session.issuer.ready());
        assert!(futures::poll!(&mut ready).is_pending());
        drop(actor);
        assert!(matches!(batch.await, Err(Error::Closed)));
        assert!(!ready.await);
    });
}

/// Starts a service, leaves a signer waiting for more keys than it can grant, and ends the
/// service with `end`. Returns what the signer and the supervisor observe.
fn end_service(end: fn(&deterministic::Context)) -> (Error, Result<(), commonware_runtime::Error>) {
    let config = deterministic::Config::new()
        .with_timeout(Some(Duration::from_secs(10)))
        .with_catch_panics(true);
    deterministic::Runner::new(config).start(|mut ctx| async move {
        let authority = Authority::from_seed(91);
        let initial = Initial::<E>::generate(&mut ctx, &Sequential);
        let roster = vec![(id(1), initial.registration(&authority))];
        let catalog = Catalog::new(Protocol::Multimmit, NS, EPOCH, roster).unwrap();
        let (actor, _) = Actor::open(
            ctx.child("service"),
            self::config("end"),
            catalog,
            Sequential,
        )
        .await
        .unwrap();
        let (actor, session) = actor.signer(authority, Some(initial)).await.unwrap();
        let service = actor.start_local();
        let mut keys = std::pin::pin!(session.issuer.reserve(E::SLOTS, false));
        assert!(futures::poll!(&mut keys).is_pending());
        end(&ctx);
        let Err(error) = keys.await else {
            panic!("the service cannot grant every key");
        };
        (error, service.await)
    })
}

#[test]
fn signers_distinguish_a_stopped_service_from_a_failed_one() {
    let (signer, service) = end_service(|ctx| {
        let ctx = ctx.child("stop");
        ctx.child("task")
            .spawn(move |_| async move { ctx.stop(0, None).await });
    });
    assert!(matches!(signer, Error::Closed));
    assert!(service.is_ok());

    let (signer, service) = end_service(|ctx| ctx.storage().set_sync_rate(Some(probability!(1.0))));
    assert!(matches!(signer, Error::Fenced));
    assert!(matches!(service, Err(commonware_runtime::Error::Exited)));
}

#[test]
fn start_local_serves_installed_manifests_and_rejects_missing() {
    runner().start(|mut ctx| async move {
        let a = id(1);
        let authority = Authority::from_seed(88);
        let initial = Initial::<E>::generate(&mut ctx, &Sequential);
        let roster = vec![(a.clone(), initial.registration(&authority))];
        let catalog = Catalog::new(Protocol::Simplex, NS, EPOCH, roster).unwrap();
        let (actor, mailbox) = Actor::open(
            ctx.child("local"),
            config("local"),
            Arc::clone(&catalog),
            Sequential,
        )
        .await
        .unwrap();
        let _handle = actor.start_local();

        let missing = Digest([5; 32]);
        assert!(matches!(
            mailbox.ensure(a.clone(), Participant::new(0), missing).await,
            Err(Error::Missing(id)) if id == missing
        ));

        let roots = Initial::<E>::generate(&mut ctx, &Sequential)
            .registration(&authority)
            .roots;
        let manifest = Manifest::sign(
            &authority,
            catalog.commitment(),
            Participant::new(0),
            1,
            roots,
        );
        let id = manifest.id();
        mailbox.install(manifest).await.unwrap();
        mailbox.ensure(a, Participant::new(0), id).await.unwrap();
        assert!(catalog.contains(Participant::new(0), id));
    });
}

#[test]
fn prepare_worker_panic_fences_signers_instead_of_closing() {
    #[derive(Clone, Debug)]
    struct PanickingStrategy;

    impl commonware_parallel::Strategy for PanickingStrategy {
        fn spawn<F, T>(
            &self,
            _len: usize,
            _f: F,
        ) -> impl core::future::Future<Output = T> + Send + 'static + use<F, T>
        where
            F: FnOnce(Self) -> T + Send + 'static,
            T: Send + 'static,
        {
            async move { panic!("injected prepare panic") }
        }

        fn try_spawn<F, R, E>(
            &self,
            _len: usize,
            _f: F,
        ) -> impl core::future::Future<Output = Result<R, E>> + Send + 'static + use<F, R, E>
        where
            F: FnOnce(Self) -> Result<R, E> + Send + 'static,
            R: Send + 'static,
            E: Send + 'static,
        {
            async move { panic!("injected prepare panic") }
        }

        fn fork(&self) -> Self {
            Self
        }

        fn run<R, SEQ, PAR>(&self, _len: usize, _serial: SEQ, _parallel: PAR) -> R
        where
            R: Send,
            SEQ: FnOnce() -> R + Send,
            PAR: FnOnce() -> R + Send,
        {
            panic!("injected prepare panic")
        }

        fn try_run<R, E, SEQ, PAR>(&self, _len: usize, _serial: SEQ, _parallel: PAR) -> Result<R, E>
        where
            R: Send,
            E: Send,
            SEQ: FnOnce() -> Result<R, E> + Send,
            PAR: FnOnce() -> Result<R, E> + Send,
        {
            panic!("injected prepare panic")
        }

        fn fold_init<I, INIT, T, R, ID, F, RD>(
            &self,
            _iter: I,
            _init: INIT,
            _identity: ID,
            _fold_op: F,
            _reduce_op: RD,
        ) -> R
        where
            I: IntoIterator<Item: Send>,
            INIT: Fn() -> T + Send + Sync,
            T: Send,
            R: Send,
            ID: Fn() -> R + Send + Sync,
            F: Fn(R, &mut T, I::Item) -> R + Send + Sync,
            RD: Fn(R, R) -> R + Send + Sync,
        {
            panic!("injected prepare panic")
        }

        fn try_fold<I, R, E, ID, F, RD>(
            &self,
            _iter: I,
            _identity: ID,
            _fold_op: F,
            _reduce_op: RD,
        ) -> Result<R, E>
        where
            I: IntoIterator<Item: Send>,
            R: Send,
            E: Send,
            ID: Fn() -> R + Send + Sync,
            F: Fn(R, I::Item) -> Result<R, E> + Send + Sync,
            RD: Fn(R, R) -> R + Send + Sync,
        {
            panic!("injected prepare panic")
        }

        fn join<A, B, RA, RB>(&self, _a: A, _b: B) -> (RA, RB)
        where
            A: FnOnce() -> RA + Send,
            B: FnOnce() -> RB + Send,
            RA: Send,
            RB: Send,
        {
            panic!("injected prepare panic")
        }

        fn sort_by<T, C>(&self, _slice: &mut [T], _compare: C)
        where
            T: Send,
            C: Fn(&T, &T) -> core::cmp::Ordering + Send + Sync,
        {
            panic!("injected prepare panic")
        }
    }

    let config = deterministic::Config::new()
        .with_timeout(Some(Duration::from_secs(10)))
        .with_catch_panics(true);
    deterministic::Runner::new(config).start(|mut ctx| async move {
        let authority = Authority::from_seed(92);
        let initial = Initial::<E>::generate(&mut ctx, &Sequential);
        let roster = vec![(id(1), initial.registration(&authority))];
        let catalog = Catalog::new(Protocol::Multimmit, NS, EPOCH, roster).unwrap();
        let (actor, _) = Actor::open(
            ctx.child("service"),
            self::config("worker_panic"),
            catalog,
            PanickingStrategy,
        )
        .await
        .unwrap();
        let (actor, session) = actor.signer(authority, Some(initial)).await.unwrap();
        let service = actor.start_local();
        let Err(err) = session.issuer.reserve(E::SLOTS, false).await else {
            panic!("panicking prepare worker must fail reservation");
        };
        assert!(matches!(err, Error::Fenced));
        assert!(matches!(
            service.await,
            Err(commonware_runtime::Error::Exited)
        ));
    });
}

#[test]
fn lacks_evidence_and_preflights_reject_subquorum_or_short_bitmap_certificates() {
    runner().start(|mut ctx| async move {
        let peers: Vec<_> = (1..=4).map(id).collect();
        let mut roster = Vec::new();
        let mut initial_signer = None;
        for (i, peer) in peers.iter().enumerate() {
            let key = Authority::from_seed(100 + i as u64);
            let initial = Initial::<E>::generate(&mut ctx, &Sequential);
            roster.push((peer.clone(), initial.registration(&key)));
            if i == 0 {
                initial_signer = Some((key, initial));
            }
        }
        let catalog = Catalog::new(Protocol::Simplex, NS, EPOCH, roster).unwrap();
        let verifier = S::verifier(Arc::clone(&catalog)).unwrap();
        let (actor, mailbox) = Actor::open(
            ctx.child("actor"),
            config("shape"),
            Arc::clone(&catalog),
            Sequential,
        )
        .await
        .unwrap();
        let (key, initial) = initial_signer.unwrap();
        let (actor, session) = actor.signer(key, Some(initial)).await.unwrap();
        let _service = actor.start_local();
        let signer = S::signer(session).unwrap();
        let proposal = consensus_simplex::types::Proposal::new(
            Round::new(EPOCH, View::new(1)),
            View::zero(),
            Digest([7; 32]),
        );
        let mut sig = commonware_cryptography::certificate::Signer::sign(
            &signer,
            Subject::Notarize {
                proposal: &proposal,
            },
        )
        .unwrap()
        .signature
        .get()
        .unwrap()
        .clone();
        // Point at an unknown forest so missing-evidence checks are exercised.
        sig.forest = Digest([99; 32]);

        // 1-of-4 is below N3f1 quorum (3) even with a full-width bitmap.
        let subquorum = Certificate::new(
            Signers::new(4, [Participant::new(0)]).unwrap(),
            vec![sig.clone().into()],
        );
        assert!(!verifier.lacks_evidence(&subquorum));
        assert_eq!(
            crate::repair::refusal(&verifier, &subquorum),
            Outcome::Invalid
        );

        // Short 3-bit bitmap carrying 3 signatures still fails exact committee width (4).
        let short_bitmap = Certificate::new(
            Signers::new(
                3,
                [
                    Participant::new(0),
                    Participant::new(1),
                    Participant::new(2),
                ],
            )
            .unwrap(),
            vec![sig.clone().into(), sig.clone().into(), sig.into()],
        );
        assert!(!verifier.lacks_evidence(&short_bitmap));
        assert_eq!(
            crate::repair::refusal(&verifier, &short_bitmap),
            Outcome::Invalid
        );

        let marshal_check = S::marshal::<Digest>(mailbox.clone());
        let key = handler::Key::Notarized {
            round: proposal.round,
        };
        for bad in [subquorum, short_bitmap] {
            let bytes = consensus_simplex::types::Finalization::<S, Digest> {
                proposal: proposal.clone(),
                certificate: bad,
            }
            .encode();
            assert!(marshal_check(&peers[0], &key, &bytes).is_none());
        }
    });
}

#[test]
fn repair_with_timeout_returns_unresolved_without_waiting_for_slow_repair() {
    runner().start(|ctx| async move {
        let (handler::Receiver { mut deliveries, .. }, consumer) =
            handler::init(ctx.child("marshal"), NZUsize!(4));
        let check: Preflight<P, handler::Key<Digest>> =
            Box::new(|_, _, _| Some(RepairCheck::Pending(Box::pin(std::future::pending()))));
        let mut repair = Repair::new(ctx.child("repair"), consumer, check)
            .with_timeout(Duration::from_millis(50));
        let delivery = Delivery {
            key: handler::Key::Notarized {
                round: Round::new(EPOCH, View::new(1)),
            },
            subscribers: non_empty_vec![(
                handler::Annotation::Notarization {
                    round: Round::new(EPOCH, View::new(1)),
                },
                tracing::Span::none()
            )],
        };
        let start = ctx.current();
        let outcome = repair
            .deliver(delivery, (id(1), bytes::Bytes::from_static(b"cold")))
            .await
            .unwrap();
        assert_eq!(outcome, Outcome::Unresolved);
        assert!(ctx.current().duration_since(start).unwrap() >= Duration::from_millis(50));
        assert!(deliveries.try_recv().is_err());
    });
}
