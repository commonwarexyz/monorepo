//! Client-driven validators. Only the transaction route sits behind the HTTPS relay.
//!
//! ```text
//!     Exoware RPC --------> 127.0.0.1:8546/v1/validators
//!          |
//!     HTTPS relay --------> 127.0.0.1:8547/v1/transactions
//!                                      |
//!                              local validator pool
//! ```

use alloy_primitives::Address;
use commonware_evm::{FinalizedBlock, NodeHandle, OutboxEvent, rules::Submission, submission};
use commonware_parallel::Rayon;
use commonware_runtime::tokio::Context;
use commonware_utils::channel::mpsc;
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, future::IntoFuture as _, net::Ipv4Addr};
use tokio::net::TcpListener;
use tracing::info;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub admin: Address,
    pub funded: Vec<Address>,
    /// Entries follow validator numbers, including empty slots.
    pub relays: Vec<Option<(String, u16)>>,
}

impl Service {
    pub fn validate(&self, validators: usize) {
        assert_eq!(self.relays.len(), validators, "one slot per validator");
        assert_eq!(
            self.funded.iter().collect::<HashSet<_>>().len(),
            self.funded.len(),
            "duplicate funded address"
        );
        for i in 0..validators {
            self.endpoint(i);
        }
    }

    pub fn endpoint(&self, index: usize) -> Option<Submission> {
        self.relays[index].as_ref().map(|(host, port)| {
            Submission::new(host, *port).expect("relay IP or DNS name and a nonzero port")
        })
    }
}

/// Keep discovery on a separate socket so a relay cannot forward it by accident.
pub async fn run(
    ctx: Context,
    node: NodeHandle<Context, Rayon>,
    admission: Rayon,
    mut blocks: mpsc::UnboundedReceiver<OutboxEvent>,
    mut renew: impl FnMut(&FinalizedBlock),
) {
    let discovery = TcpListener::bind((Ipv4Addr::LOCALHOST, 8546))
        .await
        .expect("discovery listener");
    let relay = TcpListener::bind((Ipv4Addr::LOCALHOST, 8547))
        .await
        .expect("relay listener");
    let (transactions, mut worker) = submission::relay(ctx, &node, admission);
    let roster = axum::serve(discovery, submission::discovery(&node)).into_future();
    let submit = axum::serve(relay, transactions).into_future();
    info!(genesis = %node.state().genesis_hash(), "serving validator routes");

    // Keep publishing next-epoch voting keys even when there are no clients.
    let follow = async move {
        while let Some(OutboxEvent::Block(block)) = blocks.recv().await {
            renew(&block);
            info!(height = block.number(), hash = %block.hash, transactions = block.transactions.len(),
                root = %block.header.transactions_root, gas = block.header.gas_used, "applied");
        }
    };

    commonware_macros::select! {
        result = roster => panic!("discovery listener stopped: {result:?}"),
        result = submit => panic!("relay listener stopped: {result:?}"),
        _ = &mut worker => panic!("admission worker stopped"),
        _ = follow => panic!("finalized block stream interrupted"),
    }
}
