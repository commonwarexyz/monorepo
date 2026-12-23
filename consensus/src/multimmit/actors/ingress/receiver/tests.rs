//! Compare production framing and ingress IDs with the ordinary owned codecs.

use super::{IngressOutcome, prepare};
use crate::{
    Epochable as _,
    multimmit::{
        actors::ingress::{IngressLimits, lanes::Lanes},
        mocks::{Committee, FnDsa, MlDsa, Mock, keys::test_config},
        scheme::{Generic, Scheme, wots_c},
        types::{
            Anchor, Artifact, BlockRef, CertificateId, ChainId, ChainProposal, DigestedLeader,
            Extension, LeaderBlock, PathLimits, Position, TransactionBlockHeader, ViewMessage,
            VoteBody,
        },
        wire::{
            CertificateMessage, ConsensusMessage, DataMessage, Envelope, EnvelopeConfig, Frame,
            Plane,
        },
    },
    types::{Height, Participant, Round, View},
    wots_c::{Actor, Authority, Catalog, Config, Initial, Protocol},
};
use commonware_codec::{Decode as _, Encode as _};
use commonware_cryptography::{Sha256, Signer as _, ed25519, sha256::Digest};
use commonware_cryptography_fn_dsa::FnDsa1024;
use commonware_cryptography_ml_dsa::{MlDsa44, MlDsa87};
use commonware_cryptography_wots_c::TreeLayout;
use commonware_parallel::Sequential;
use commonware_runtime::{IoBuf, Runner as _, Supervisor as _, deterministic};
use commonware_utils::{NZUsize, test_rng};
use std::time::{Duration, SystemTime};

// Use a multibyte epoch so assuming a fixed envelope prefix fails.
const EPOCH: u64 = 16_384;

fn check<S: Scheme>(scheme: &Generic<S>, frame: Frame<Digest>, artifacts: &[Artifact<S, Digest>]) {
    let config = EnvelopeConfig {
        epoch: scheme.parameters().epoch(),
        payload: scheme.codec_config(),
        max_frame_bytes: frame.bytes.len(),
    };
    let canonical = match frame.plane {
        Plane::Data => Envelope::<DataMessage<S, Digest>>::decode_cfg(frame.bytes.clone(), &config)
            .unwrap()
            .encode(),
        Plane::Consensus => {
            Envelope::<ConsensusMessage<S, Digest>>::decode_cfg(frame.bytes.clone(), &config)
                .unwrap()
                .encode()
        }
        Plane::Certificate => {
            Envelope::<CertificateMessage<S, Digest>>::decode_cfg(frame.bytes.clone(), &config)
                .unwrap()
                .encode()
        }
    };
    assert_eq!(canonical, frame.bytes);
    let peer = scheme.participants()[0].clone();
    let IngressOutcome::Ready { lane, peer, group } = prepare::<Sha256, S, _>(
        frame.plane,
        peer,
        IoBuf::from(frame.bytes),
        &config,
        SystemTime::UNIX_EPOCH,
    ) else {
        panic!("ingress rejected a canonical frame");
    };
    let mut lanes = Lanes::new(scheme.codec_config(), IngressLimits::TEST);
    lanes.push_group(lane, peer, group).unwrap();
    let selected = lanes.flush(2).unwrap().selected;
    assert_eq!(selected.len(), artifacts.len());
    for (entry, expected) in selected.iter().zip(artifacts) {
        assert_eq!(entry.artifact.artifact, *expected);
        assert_eq!(entry.artifact.id, expected.id::<Sha256>());
    }
}

/// A one-member committee can construct every proof using the same signer.
fn every_frame<S: Scheme>(scheme: &Generic<S>) {
    let mut rng = test_rng();
    let codec = scheme.codec_config();
    let epoch = scheme.parameters().epoch();
    let chain = ChainId::new(0);
    let header = TransactionBlockHeader::new(
        epoch,
        chain,
        Height::new(1),
        Digest([1; 32]),
        Digest([2; 32]),
    )
    .unwrap();
    let block = scheme.sign_transaction_block(header.clone()).unwrap();
    let da = scheme.sign_da_vote(header).unwrap();
    let certificate = scheme
        .assemble_da_certificate(&mut rng, std::slice::from_ref(&da), &Sequential)
        .unwrap();
    let proposal = |view, parent| {
        let tip = BlockRef::new(chain, Height::zero(), Digest([1; 32]));
        let path = ChainProposal::new(chain, Anchor::Tip(tip), Vec::new(), codec.pipeline_depth())
            .unwrap();
        let leader = LeaderBlock::new(
            Round::new(epoch, View::new(view)),
            parent,
            Digest([3; 32]),
            vec![path],
            codec,
        )
        .unwrap();
        scheme.sign_leader_block(leader).unwrap()
    };
    let first = proposal(1, CertificateId::new(Digest([4; 32])));
    let body = VoteBody::for_leader(
        DigestedLeader::new::<Sha256>(first.block()),
        vec![Position::new(0)],
        vec![Extension::empty()],
        codec,
    )
    .unwrap();
    let vote = scheme.sign_vote(body).unwrap();
    let parent = scheme
        .assemble_vqc::<_, Sha256, _>(
            &mut rng,
            first.block().clone(),
            &[ViewMessage::Vote(vote.clone())],
            &Sequential,
        )
        .unwrap();
    let lqc = scheme
        .assemble_lqc::<_, Sha256, _>(
            &mut rng,
            first.block().clone(),
            std::slice::from_ref(&vote),
            &Sequential,
        )
        .unwrap();
    let next = proposal(2, parent.id::<Sha256>());
    let timeout = Round::new(epoch, View::new(3));
    let novote = scheme.sign_novote(timeout).unwrap();
    let nullify = scheme.sign_nullify(timeout).unwrap();
    let nullification = scheme
        .assemble_nullification(&mut rng, std::slice::from_ref(&nullify), &Sequential)
        .unwrap();

    check(
        scheme,
        Frame::proposal(epoch, &first, None),
        &[Artifact::LeaderBlock(first)],
    );
    check(
        scheme,
        Frame::proposal(epoch, &next, Some(&parent)),
        &[Artifact::LeaderBlock(next), Artifact::Vqc(parent.clone())],
    );
    for artifact in [
        Artifact::TransactionBlock(block),
        Artifact::DaVote(da),
        Artifact::DaCertificate(certificate),
        Artifact::Vote(vote),
        Artifact::NoVote(novote),
        Artifact::Nullify(nullify),
        Artifact::Nullification(nullification),
        Artifact::Vqc(parent),
        Artifact::Lqc(lqc),
    ] {
        let frame = Frame::artifact::<Sha256, _>(epoch, &artifact).unwrap();
        check(scheme, frame, &[artifact]);
    }
}

#[test]
fn canonical_frames_and_ingress_ids() {
    every_frame(&Committee::<Mock>::builder(EPOCH, 1).build().signers[0]);
    every_frame(&Committee::<FnDsa>::builder(EPOCH, 1).build().signers[0]);
    every_frame(
        &Committee::<FnDsa<FnDsa1024>>::builder(EPOCH, 1)
            .build()
            .signers[0],
    );
    every_frame(
        &Committee::<MlDsa<MlDsa44>>::builder(EPOCH, 1)
            .build()
            .signers[0],
    );
    every_frame(&Committee::<MlDsa>::builder(EPOCH, 1).build().signers[0]);
    every_frame(
        &Committee::<MlDsa<MlDsa87>>::builder(EPOCH, 1)
            .build()
            .signers[0],
    );
}

#[test]
fn canonical_frames_and_ingress_ids_with_refresh() {
    type Suite = wots_c::Scheme<ed25519::PublicKey, TreeLayout<2, 3>>;
    deterministic::Runner::default().start(|mut ctx| async move {
        let namespace = b"_COMMONWARE_CONSENSUS_MULTIMMIT_FRAME_TEST";
        let protocol = test_config(
            EPOCH,
            namespace,
            1,
            vec![Participant::new(0)],
            PathLimits::new(2, 0),
        );
        let authority = Authority::from_seed(1);
        let initial = Initial::<TreeLayout<2, 3>>::generate(&mut ctx, &Sequential);
        let roster = vec![(
            ed25519::PrivateKey::from_seed(1).public_key(),
            initial.registration(&authority),
        )];
        let catalog =
            Catalog::new(Protocol::Multimmit, namespace, protocol.epoch(), roster).unwrap();
        let config = Config {
            partition: "frames".into(),
            capacity: NZUsize!(2),
            burst: NZUsize!(1),
            interval: Duration::from_secs(1),
            retry: Duration::from_millis(50),
            lease: NZUsize!(8),
            control_reserve: 2,
        };
        let (actor, _) = Actor::open(ctx.child("refresh"), config, catalog, Sequential)
            .await
            .unwrap();
        let (actor, session) = actor.signer(authority, Some(initial)).await.unwrap();
        let _writer = actor.start_local();
        let scheme = Suite::signer(protocol.parameters(), session).unwrap();
        let signer = Suite::reserve(&scheme, 7, true).unwrap().await.unwrap();
        every_frame(&signer);
    });
}
