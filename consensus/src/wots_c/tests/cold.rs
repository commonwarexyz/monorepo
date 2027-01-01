//! A signer and a late reader on a simulated network. Only the signer has
//! seen the active manifest when the resolver starts.

use super::*;
use commonware_p2p::simulated::Oracle;
use commonware_runtime::deterministic::Context;

pub(crate) type Simplex = S;
pub(crate) type Multimmit = M;
pub(crate) const SLOTS: usize = E::SLOTS;
pub(crate) const EPOCH: Epoch = super::EPOCH;

pub(crate) struct Peers {
    pub(crate) network: Oracle<P, Context>,
    pub(crate) source: P,
    pub(crate) observer: P,
    pub(crate) session: Session<P, E>,
    pub(crate) reader: Mailbox<P, E>,
    /// Another reader's catalog, with neither service nor manifests.
    pub(crate) offline: Arc<Catalog<P, E>>,
}

pub(crate) async fn setup(mut ctx: Context, protocol: Protocol) -> Peers {
    let source = id(1);
    let observer = id(2);
    let peers = vec![source.clone(), observer.clone()];
    let network = start_network(&ctx, peers.clone(), 1024 * 1024).await;
    let authority = Authority::from_seed(3);
    let initial = Initial::<E>::generate(&mut ctx, &Sequential);
    let roster = vec![(source.clone(), initial.registration(&authority))];
    let catalog = || Catalog::new(protocol, NS, EPOCH, roster.clone()).unwrap();
    let (actor, _) = Actor::open(ctx.child("issuer"), config("issuer"), catalog(), Sequential)
        .await
        .unwrap();
    let (actor, session) = actor.signer(authority, Some(initial)).await.unwrap();
    let control = network.control(source.clone());
    actor.start(control.register(0, BOUNDED_QUOTA).await.unwrap(), control);
    // Spend more than the data region before the reader even registers.
    drop(session.issuer.reserve(E::SLOTS, false).await.unwrap());

    let (actor, reader) = Actor::open(ctx.child("reader"), config("reader"), catalog(), Sequential)
        .await
        .unwrap();
    let control = network.control(observer.clone());
    actor.start(control.register(0, BOUNDED_QUOTA).await.unwrap(), control);
    link_all(&network, &peers).await;
    Peers {
        network,
        source,
        observer,
        session,
        reader,
        offline: catalog(),
    }
}

pub(crate) struct Payment {
    pub(crate) protocol: multimmit::config::Protocol<Digest>,
    pub(crate) signer: multimmit::scheme::Generic<M>,
    pub(crate) verifier: multimmit::scheme::Generic<M>,
    pub(crate) certificate: multimmit::types::DaCertificate<M, Digest>,
    pub(crate) network: Oracle<P, Context>,
    pub(crate) source: P,
    pub(crate) observer: P,
    pub(crate) reader: Mailbox<P, E>,
    pub(crate) offline: Arc<Catalog<P, E>>,
}

pub(crate) async fn payment(mut ctx: Context) -> Payment {
    let Peers {
        network,
        source,
        observer,
        session,
        reader,
        offline,
    } = setup(ctx.child("network"), Protocol::Multimmit).await;
    let protocol = super::boundary::protocol::<DefaultVariant>(EPOCH.get(), true);
    let signer = M::signer(protocol.parameters(), session).unwrap();
    let verifier = M::verifier(protocol.parameters(), reader.catalog().clone()).unwrap();
    let genesis = protocol.genesis();
    let tip = genesis.tips()[0];
    let header = multimmit::types::Context::new(EPOCH, tip.chain(), Height::new(1), tip.digest())
        .unwrap()
        .payment(genesis.lqc())
        .header(Digest([7; 32]));
    let reserved = M::reserve(&signer, 1, false).unwrap().await.unwrap();
    let vote = reserved.sign_da_vote(header).unwrap();
    let certificate = signer
        .assemble_da_certificate(&mut ctx, &[vote], &Sequential)
        .unwrap();
    assert!(signer.verify_receipt(&mut ctx, &certificate, &Sequential));
    assert!(!verifier.verify_receipt(&mut ctx, &certificate, &Sequential));
    Payment {
        protocol,
        signer,
        verifier,
        certificate,
        network,
        source,
        observer,
        reader,
        offline,
    }
}
