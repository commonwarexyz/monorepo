use super::{EPOCH, EXACT, PublicKey, archive, digest, proof, runner};
use bytes::Bytes;
use commonware_codec::Encode;
use commonware_consensus::{
    aggregation::{
        History,
        driver::{Error, Exchange, Outbound, Packet},
        scheme::bls12381_threshold,
    },
    types::Height,
};
use commonware_cryptography::bls12381::primitives::variant::MinSig;
use commonware_parallel::Sequential;
use commonware_runtime::Runner as _;
use commonware_utils::{NZU8, NZUsize};
use futures::{StreamExt as _, stream};
use std::{future::ready, num::NonZeroU8};

#[derive(Default)]
struct Replies {
    sent: Vec<Bytes>,
    blocked: Vec<PublicKey>,
}

impl Outbound for &mut Replies {
    type Name = PublicKey;

    const PROOFS_PER_REPLY: NonZeroU8 = NZU8!(2);

    async fn broadcast(&mut self, _: Bytes) {
        unreachable!()
    }

    async fn request(&mut self, _: PublicKey, _: Bytes) -> bool {
        true
    }

    async fn reply(&mut self, _: PublicKey, encode: impl FnOnce() -> Bytes + Send) -> bool {
        self.sent.push(encode());
        true
    }

    async fn block(&mut self, peer: PublicKey) {
        self.blocked.push(peer);
    }
}

#[test]
fn only_a_durable_prefix_can_extend_a_reply() {
    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let peer = committee.participants[0].clone();
        let history = || {
            History::new(
                EPOCH,
                Height::new(1)..=Height::new(5),
                NZUsize!(5),
                &committee.verifier,
            )
        };
        let stored = [1, 2, 4, 5].map(|h| proof(&committee, h)).to_vec();
        let server = archive(&context, 0).await.commit(stored).await;
        let mut replies = Replies::default();
        let packets = [1, 2, 4, 5].into_iter().flat_map(|h| {
            [
                Packet::Request(peer.clone(), (EPOCH, Height::new(h)).encode()),
                Packet::Retry,
            ]
        });
        let result = Exchange {
            packets: stream::iter(packets.chain([Packet::Closed])),
            outbound: &mut replies,
            strategy: Sequential,
        }
        .drive(
            &mut context,
            &mut history(),
            server,
            |_| ready(None),
            stream::pending(),
            |_| false,
        )
        .await;
        assert!(matches!(result, Err(Error::Closed)));
        assert!(replies.blocked.is_empty());
        let encoded = |heights: &[u64]| {
            heights
                .iter()
                .map(|&h| proof(&committee, h))
                .collect::<Vec<_>>()
                .encode()
        };
        assert_eq!(
            replies.sent,
            [
                encoded(&[1, 2]),
                encoded(&[2]),
                encoded(&[4]),
                encoded(&[5])
            ]
        );

        let client = archive(&context, 1).await;
        let mut forged = proof(&committee, 3);
        forged.item.digest = digest(99);
        let bad = committee.participants[1].clone();
        let packets = [
            // Discard an out-of-window proof without penalizing the sender.
            Packet::Proof(peer.clone(), encoded(&[6])),
            Packet::Proof(bad.clone(), encoded(&[])),
            Packet::Proof(bad.clone(), encoded(&[1, 2, 3])),
            Packet::Proof(bad.clone(), vec![proof(&committee, 4), forged].encode()),
            // Height 4 is already present. The second proof still matters.
            Packet::Proof(peer.clone(), encoded(&[4, 5])),
            Packet::Proof(peer, replies.sent[0].clone()),
        ];
        let mut sink = Replies::default();
        let mut client_history = history();
        Exchange {
            packets: stream::iter(packets).chain(stream::pending()),
            outbound: &mut sink,
            strategy: Sequential,
        }
        .drive(
            &mut context,
            &mut client_history,
            client,
            |_| ready(None),
            stream::pending(),
            |window| {
                let pending = window
                    .pending()
                    .map(|p| p.item.height.get())
                    .collect::<Vec<_>>();
                if pending.contains(&1) {
                    assert!(pending.contains(&2));
                }
                window.first() == Some(Height::new(3))
            },
        )
        .await
        .unwrap();
        assert_eq!(sink.blocked, [bad.clone(), bad.clone(), bad]);
        assert!(client_history.missing().eq([Height::new(3)]));
    });
}
