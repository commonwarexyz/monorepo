use super::{Archive, Driver, EPOCH, EXACT, Proof, Scheme, connect, digest, network, runner};
use commonware_codec::Encode as _;
use commonware_consensus::{
    aggregation::{History, driver, scheme::bls12381_threshold},
    types::Height,
};
use commonware_cryptography::{bls12381::primitives::variant::MinSig, sha256::Digest};
use commonware_p2p::{Recipients, Sender as _};
use commonware_runtime::Runner as _;
use commonware_utils::{NZUsize, channel::ring, sequence::U64};
use std::{
    convert::Infallible,
    sync::atomic::{AtomicBool, Ordering},
};

struct NotifyingArchive<'a> {
    archive: Archive,
    available: &'a AtomicBool,
    notices: ring::Sender<Height>,
}

impl driver::Archive<Scheme, Digest> for NotifyingArchive<'_> {
    type Error = Infallible;

    fn get(&self, height: Height) -> Option<&Proof> {
        self.archive.get(&U64::new(height.get()))
    }

    async fn commit(mut self, proofs: Vec<Proof>) -> Result<Self, Self::Error> {
        let height = proofs[0].item.height;
        self.archive = self.archive.commit(proofs).await;
        // Execution finishes after the proof is durable but before the driver
        // can retire the height and stop.
        self.available.store(true, Ordering::Release);
        assert!(self.notices.send_lossy(height));
        Ok(self)
    }
}

#[test]
fn conflicting_execution_during_the_final_commit_prevents_completion() {
    runner().start(|mut context| async move {
        let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
        let peers = &committee.participants[..2];
        let oracle = network(&context, peers).await;
        connect(&oracle, &peers[..1], &peers[1..]).await;
        let mut peer = Driver::open(&context, &oracle, peers, 0).await;
        let mut client = Driver::open(&context, &oracle, peers, 1).await;
        let height = Height::new(1);
        let proof = super::proof(&committee, 1);

        peer.driver
            .proofs
            .0
            .send(Recipients::One(peers[1].clone()), proof.encode(), false);

        let available = AtomicBool::new(false);
        let (sender, notices) = ring::channel(NZUsize!(1));
        let archive = NotifyingArchive {
            archive: client.archive,
            available: &available,
            notices: sender,
        };
        let mut history = History::new(EPOCH, height..=height, NZUsize!(1), &committee.verifier);
        let result = client
            .driver
            .drive(
                &mut history,
                archive,
                |_| available.load(Ordering::Acquire).then(|| digest(2)),
                notices,
                History::complete,
            )
            .await;
        assert!(available.load(Ordering::Acquire));
        assert!(matches!(result, Err(driver::Error::Diverged(h)) if h == height));
    });
}
