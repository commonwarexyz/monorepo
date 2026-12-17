use super::{Archive, Peers, Proof, PublicKey, QUOTA, Scheme, archive};
use commonware_consensus::{
    aggregation::{History, driver},
    types::Height,
};
use commonware_cryptography::sha256::Digest;
use commonware_p2p::simulated::{Control, Receiver, Sender};
use commonware_parallel::Sequential;
use commonware_runtime::{Supervisor as _, deterministic::Context};
use commonware_utils::{NZDuration, sequence::U64};
use futures::stream;
use std::{convert::Infallible, time::Duration};

type Window = History<Scheme, Digest>;

impl driver::Archive<Scheme, Digest> for Archive {
    type Error = Infallible;

    async fn get(&self, height: Height) -> Result<Option<Proof>, Self::Error> {
        Ok(self.get(&U64::new(height.get())).cloned())
    }

    async fn commit(self, proofs: Vec<Proof>) -> Result<Self, Self::Error> {
        Ok(self.commit(proofs).await)
    }
}

type NetworkDriver = driver::Driver<
    Context,
    Sender<PublicKey, Context>,
    Receiver<PublicKey>,
    Control<PublicKey, Context>,
    Sequential,
>;

pub(super) struct Driver {
    pub(super) driver: NetworkDriver,
    pub(super) archive: Archive,
}

impl Driver {
    pub(super) async fn open(
        context: &Context,
        oracle: &Peers,
        peers: &[PublicKey],
        index: usize,
    ) -> Self {
        let context = context.child("node").with_attribute("index", index);
        let control = oracle.control(peers[index].clone());
        let archive = archive(&context, index).await;
        let driver = driver::Driver {
            context,
            votes: control.register(0, QUOTA).await.unwrap(),
            requests: control.register(1, QUOTA).await.unwrap(),
            proofs: control.register(2, QUOTA).await.unwrap(),
            budget: None,
            replicas: Default::default(),
            blocker: control,
            retry: NZDuration!(Duration::from_millis(20)),
            strategy: Sequential,
        };
        Self { driver, archive }
    }

    pub(super) async fn drive(
        mut self,
        window: &mut Window,
        local: impl Fn(Height) -> Option<Digest> + Send,
        stop: impl Fn(&Window) -> bool + Send,
    ) -> Self {
        self.archive = self
            .driver
            .drive(window, self.archive, local, stream::pending(), stop)
            .await
            .unwrap();
        self
    }
}
