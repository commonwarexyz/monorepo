//! Cold recovery of a Marshal boundary signed after both committees rotated.

use super::*;
use crate::{
    Epochable as _,
    multimmit::{
        config::Protocol as EpochProtocol,
        epoch::{
            Candidate, Error as TransitionError, PriorParticipation, Selected,
            fixtures::{leader_for, quorum_for, vote_body_for},
        },
        marshal::{
            OutputIndex,
            boundary::{Archive, Client, Request},
            handoff::Handoff,
        },
        scheme::Generic,
        types::{ClosingReport, DigestedLeader, Lqc, PaymentReport, ReportBase},
    },
};
use commonware_cryptography_wots_c::{Variant, WotsCBlake3W16};
use commonware_p2p::simulated::Oracle;
use commonware_resolver::p2p;
use commonware_runtime::deterministic::Context;
use commonware_utils::sequence::U64;

const ARCHIVE: u64 = 1;
const READER: u64 = 2;

type Suite<V> = multi::Scheme<P, E, V>;

struct Proof<V: Variant> {
    lqc: Lqc<Suite<V>, Digest>,
    /// Another L-QC under the same forest.
    rival: Lqc<Suite<V>, Digest>,
    verifier: Generic<Suite<V>>,
    reader: Mailbox<P, E, V>,
    /// A catalog without a service, and the manifest it lacks.
    offline: Arc<Catalog<P, E, V>>,
    manifest: Manifest<E, V>,
}

pub(super) fn protocol<V: Variant>(epoch: u64, payments: bool) -> EpochProtocol<Digest> {
    let base = keys::test_config(
        epoch,
        NS,
        1,
        vec![Participant::new(0)],
        PathLimits::new(0, 0),
    );
    let parameters = base
        .parameters()
        .as_ref()
        .clone()
        .with_payments(payments)
        .unwrap()
        .with_closing_view::<Suite<V>, Digest>(NZU64!(5))
        .unwrap();
    EpochProtocol::from_parameters(Arc::new(parameters), base.genesis().clone()).unwrap()
}

/// Start an independent signer so the archive and reader only see public material.
async fn issuer<V: Variant>(
    mut ctx: Context,
    protocol: &EpochProtocol<Digest>,
) -> (Generic<Suite<V>>, Registration<E, V>) {
    let epoch = protocol.epoch().get();
    let authority = Authority::from_seed(epoch);
    let initial = Initial::<E, V>::generate(&mut ctx, &Sequential);
    let registration = initial.registration(&authority);
    let catalog = Catalog::new(
        Protocol::Multimmit,
        NS,
        protocol.epoch(),
        vec![(id(epoch), registration.clone())],
    )
    .unwrap();
    let (actor, _) = Actor::open(
        ctx.child("issuer"),
        config(&format!("issuer_{epoch}")),
        catalog,
        Sequential,
    )
    .await
    .unwrap();
    let (actor, session) = actor.signer(authority, Some(initial)).await.unwrap();
    actor.start_local();
    (
        Suite::<V>::signer(protocol.parameters(), session).unwrap(),
        registration,
    )
}

#[test]
fn invalid_closing_reports_do_not_trigger_manifest_repair() {
    runner().start(|mut ctx| async move {
        let protocol = protocol::<DefaultVariant>(8, true);
        let (signer, _) = issuer::<DefaultVariant>(ctx.child("primary"), &protocol).await;
        let reserved = M::reserve(&signer, 3, true).unwrap().await.unwrap();
        let leader = leader_for::<M>(&protocol, 5);
        let body = vote_body_for(
            protocol.codec_config(),
            DigestedLeader::new::<Sha256>(&leader),
            None,
        );
        let base = ReportBase::Inherited(protocol.genesis().tips()[0]);
        let report = PaymentReport::new(base, vec![], 0).unwrap();
        let bytes = ClosingReport::<M, Digest>::new(vec![report]).encode();
        let valid = reserved
            .sign_vote(body.clone().with_reports(bytes.clone()))
            .unwrap();
        assert!(signer.references::<Sha256>(&Artifact::Vote(valid)).is_ok());

        let mut trailing = bytes.to_vec();
        trailing.push(0);
        let invalid = reserved
            .sign_vote(body.clone().with_reports(trailing.into()))
            .unwrap();
        assert!(matches!(
            signer.references::<Sha256>(&Artifact::Vote(invalid)),
            Err(Error::Invalid)
        ));

        // A certified closing-report base whose header names the wrong epoch must be rejected
        // structurally even when its suffix is empty and its forest is missing.
        let other = self::protocol::<DefaultVariant>(9, false);
        let (other_signer, _) = issuer::<DefaultVariant>(ctx.child("other"), &other).await;
        let other_reserved = M::reserve(&other_signer, 1, false).unwrap().await.unwrap();
        let genesis = protocol.genesis().tips()[0];
        let wrong_header = crate::multimmit::types::TransactionBlockHeader::new(
            other.epoch(),
            genesis.chain(),
            genesis.height().next(),
            genesis.digest(),
            Digest([7; 32]),
        )
        .unwrap();
        let da_vote = other_reserved.sign_da_vote(wrong_header).unwrap();
        let da_cert = other_signer
            .assemble_da_certificate(&mut ctx, &[da_vote], &Sequential)
            .unwrap();
        let bad_report = PaymentReport::new(ReportBase::Certified(da_cert), vec![], 0).unwrap();
        let bad_bytes = ClosingReport::<M, Digest>::new(vec![bad_report]).encode();
        let bad_vote = Artifact::Vote(reserved.sign_vote(body.with_reports(bad_bytes)).unwrap());
        assert!(matches!(
            signer.references::<Sha256>(&bad_vote),
            Err(Error::Invalid)
        ));
        assert!(!signer.lacks_evidence::<Sha256>(|| bad_vote));
    });
}

/// Only the archive has the replacement manifest. The reader knows the roster.
async fn proof<V: Variant>(
    ctx: Context,
    oracle: &Oracle<P, Context>,
    protocol: &EpochProtocol<Digest>,
    view: u64,
) -> Proof<V> {
    let epoch = protocol.epoch().get();
    let (signer, registration) = issuer::<V>(ctx.child("signing"), protocol).await;
    let public = signer.ordinary().catalog();
    // Consume the initial forest so neither half can verify against the roster alone.
    drop(
        Suite::<V>::reserve(&signer, E::SLOTS, true)
            .unwrap()
            .await
            .unwrap(),
    );
    let reserved = Suite::<V>::reserve(&signer, 2, true)
        .unwrap()
        .await
        .unwrap();
    let verifier = Suite::<V>::verifier(protocol.parameters(), public.clone()).unwrap();
    let reports = protocol
        .codec_config()
        .closing(View::new(view))
        .then(|| ClosingReport::<Suite<V>, Digest>::new(vec![]).encode());
    let [lqc, rival] = [view, view + 1].map(|view| {
        quorum_for(
            std::slice::from_ref(&reserved),
            &verifier,
            leader_for(protocol, view),
            reports.as_slice(),
        )
    });
    let refs = verifier
        .references::<Sha256>(&Artifact::Lqc(lqc.clone()))
        .unwrap();
    let manifests = public.export(&refs).unwrap();
    let [manifest] = manifests.as_slice() else {
        panic!("expected one replacement forest")
    };

    let catalog = || {
        let roster = vec![(id(epoch), registration.clone())];
        Catalog::new(Protocol::Multimmit, NS, protocol.epoch(), roster).unwrap()
    };
    let endpoint = |name: &'static str, peer: P| {
        let local = catalog();
        let context = ctx.child(name);
        async move {
            let (actor, mailbox) = Actor::open(
                context,
                config(&format!("{name}_{epoch}")),
                local,
                Sequential,
            )
            .await
            .unwrap();
            let control = oracle.control(peer);
            let channel = control.register(epoch, BOUNDED_QUOTA).await.unwrap();
            actor.start(channel, control);
            mailbox
        }
    };
    let archive = endpoint("archive", id(ARCHIVE)).await;
    archive.install(manifest.as_ref().clone()).await.unwrap();
    let reader = endpoint("reader", id(READER)).await;
    assert!(!reader.catalog().contains(manifest.issuer(), manifest.id()));
    Proof {
        lqc,
        rival,
        verifier,
        reader,
        offline: catalog(),
        manifest: manifest.as_ref().clone(),
    }
}

#[test]
fn boundary_resolver_repairs_both_epochs_from_the_archive() {
    runner().start(|mut ctx| async move {
        let peers = [id(ARCHIVE), id(READER)];
        let oracle = start_network(&ctx, peers.to_vec(), 32768).await;
        link_all(&oracle, &peers).await;

        let old = protocol::<DefaultVariant>(8, false);
        let closing = proof::<DefaultVariant>(ctx.child("closing"), &oracle, &old, 5).await;
        let candidate = Candidate::verify::<Sha256, _>(
            &old,
            &closing.verifier,
            &closing.lqc,
            &mut ctx,
            &Sequential,
        )
        .unwrap()
        .finish()
        .unwrap();
        let next = protocol::<WotsCBlake3W16>(9, false);
        let opening = next
            .clone()
            .open_successor(
                &[None],
                PriorParticipation::fresh(1),
                std::slice::from_ref(&candidate),
                |_| true,
            )
            .unwrap();
        // Different signature widths require the successor's own codec and catalog.
        let witness = proof::<WotsCBlake3W16>(ctx.child("witness"), &oracle, &opening, 1).await;
        let selected = Selected::verify::<Sha256, _>(
            &opening,
            &witness.verifier,
            &witness.lqc,
            &mut ctx,
            &Sequential,
        )
        .unwrap();
        let handoff = Handoff::open::<Sha256, _, _>(
            ctx.child("handoff"),
            "server",
            selected,
            OutputIndex::new(candidate.through()),
            |_| async { unreachable!() },
        )
        .await
        .unwrap();
        let archive = Archive::new(NZUsize!(1));
        assert!(archive.publish(&handoff));

        let current = M::verifier(old.parameters(), closing.reader.catalog().clone()).unwrap();
        let successor =
            Suite::<WotsCBlake3W16>::verifier(next.parameters(), witness.reader.catalog().clone())
                .unwrap();
        let request = Request::<Sha256, _, _>::new(&old, &current, &successor).unwrap();
        let check = request.preflight(&closing.reader, &witness.reader).unwrap();
        // The successor names one close. Another one cannot spend a fetch.
        let pair = |close: &Lqc<M, Digest>| (close.encode(), witness.lqc.encode()).encode();
        let key = U64::new(8);
        assert!(matches!(
            check(&peers[0], &key, &pair(&closing.rival)),
            Some(RepairCheck::Invalid)
        ));
        assert!(matches!(
            check(&peers[0], &key, &pair(&closing.lqc)),
            Some(RepairCheck::Pending(_))
        ));
        // A cold forest is no evidence against the supplier.
        assert!(matches!(
            request.verify(
                closing.lqc.encode(),
                witness.lqc.encode(),
                &mut ctx,
                &Sequential
            ),
            Err(TransitionError::Missing)
        ));

        let endpoint = |peer: P, producer: Archive, preflight| {
            let context = ctx.child("resolver").with_attribute("peer", peer.clone());
            let oracle = &oracle;
            async move {
                let control = oracle.control(peer.clone());
                let channel = control.register(0, BOUNDED_QUOTA).await.unwrap();
                let (client, consumer) = Client::new();
                let (_, resolver) = crate::repair::start(
                    context,
                    p2p::Config {
                        peer_provider: oracle.manager(),
                        blocker: control,
                        consumer,
                        producer,
                        mailbox_size: NZUsize!(8),
                        me: Some(peer),
                        fetch_timeout: NZDuration!(Duration::from_millis(100)),
                        fetch_retry_delay: Duration::from_millis(50),
                        priority_requests: false,
                        priority_responses: false,
                    },
                    channel,
                    preflight,
                );
                (client, resolver)
            }
        };
        let _server = endpoint(peers[0].clone(), archive, None).await;
        let (mut client, mut resolver) =
            endpoint(peers[1].clone(), Archive::new(NZUsize!(1)), Some(check)).await;
        client
            .acquire(&mut ctx, "reader", &mut resolver, &request, &Sequential)
            .await
            .unwrap();
        assert!(
            closing
                .reader
                .catalog()
                .manifest(closing.manifest.id())
                .is_some()
        );
        assert!(
            witness
                .reader
                .catalog()
                .manifest(witness.manifest.id())
                .is_some()
        );
        assert!(oracle.blocked().await.unwrap().is_empty());

        // A cold closing proof must not hide a provably invalid witness.
        let current = M::verifier(old.parameters(), closing.offline.clone()).unwrap();
        let warm_next =
            Suite::<WotsCBlake3W16>::verifier(next.parameters(), witness.reader.catalog().clone())
                .unwrap();
        let wrong_witness = Request::<Sha256, _, _>::new(&old, &current, &warm_next).unwrap();
        let mut forged = witness.lqc.encode().to_vec();
        let last = forged.len() - 1;
        forged[last] ^= 0x01;
        assert_eq!(
            wrong_witness
                .verify(closing.lqc.encode(), forged.into(), &mut ctx, &Sequential)
                .map(|_| ()),
            Err(TransitionError::Proof)
        );

        // Each side's forest arrives right after the verifier misses it.
        let successor =
            Suite::<WotsCBlake3W16>::verifier(next.parameters(), witness.offline.clone()).unwrap();
        let request = Request::<Sha256, _, _>::new(&old, &current, &successor).unwrap();
        let mut verify = || {
            let (close, witness) = (closing.lqc.encode(), witness.lqc.encode());
            request
                .verify(close, witness, &mut ctx, &Sequential)
                .map(|_| ())
        };

        *closing.offline.late.lock() = Some(closing.manifest.clone());
        assert_eq!(verify(), Err(TransitionError::Missing));
        *witness.offline.late.lock() = Some(witness.manifest.clone());
        assert_eq!(verify(), Err(TransitionError::Missing));
        assert_eq!(verify(), Ok(()));
    });
}
