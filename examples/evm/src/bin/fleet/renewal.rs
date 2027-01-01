//! Each validator publishes one signed record. No fee wallet is needed.
//!
//! ```text
//! validator       sign roots(e + 1) --> 0x7a, nonce = e + 1
//!                                           |
//! leader        registry admission <--------+
//!                         |
//! validators       execute 0x0200 --> finalize checkpoint
//! ```

use super::config::{LEADER, Settings};
use alloy_primitives::{Bytes, hex};
use commonware_codec::{Copying, DecodeExt as _};
use commonware_consensus::types::{Epoch, Epocher as _, Height};
use commonware_cryptography::{Secret, Signer as _};
use commonware_cryptography_wots_c::consensus::EpochConfig;
use commonware_evm::{
    FinalizedBlock, Forks, NodeHandle,
    consensus::wots::{self, Identity, IdentityKey},
    rules::{AaAuthMode, DEFAULT_CHAIN_ID, TxAaNative, staking::voting},
};
use commonware_p2p::{Receiver, Recipients, Sender};
use commonware_parallel::{Rayon, Sequential};
use commonware_runtime::{Spawner as _, Supervisor as _, tokio::Context};
use commonware_utils::channel::watch;
use tracing::{info, warn};

struct Validator {
    index: u16,
    identity: IdentityKey,
    votes: Secret<[u8; 32]>,
}

impl Validator {
    fn transaction<E: EpochConfig>(&self, epoch: u64, gas_limit: u64) -> Bytes {
        // Only public roots and the validator's authorization leave this machine.
        let name = self.identity.public_key();
        let roots = wots::roots::<E>(
            &self.votes,
            DEFAULT_CHAIN_ID,
            &name,
            Epoch::new(epoch),
            &Sequential,
        );
        let record = voting::sign(&self.identity, DEFAULT_CHAIN_ID, epoch, roots);
        voting::transaction(DEFAULT_CHAIN_ID, gas_limit, self.index, &name, &record).encode_2718()
    }
}

/// Deliver one signed transaction per validator per epoch to the stable leader.
/// The ordinary pool and execution rules check both local and remote transactions.
pub fn start<E: EpochConfig>(
    ctx: Context,
    settings: &Settings,
    index: usize,
    node: NodeHandle<Context, Rayon>,
    (mut tx, mut rx): (impl Sender<Name = Identity>, impl Receiver<Name = Identity>),
    forks: Forks,
) -> impl FnMut(&FinalizedBlock) {
    let me = &settings.peers[index];
    let local = Validator {
        index: index.try_into().expect("validator index"),
        identity: IdentityKey::decode(Copying(&hex::decode(&settings.key).unwrap()))
            .expect("identity"),
        votes: settings.votes(),
    };
    assert_eq!(local.identity.public_key(), me.identity());

    // A peer can send only its own registration here. The registry still
    // verifies the signature and pending membership through normal admission.
    if index == LEADER {
        let admission = node.clone();
        ctx.child("ingress").spawn(move |_| async move {
            while let Ok((name, raw)) = rx.recv().await {
                let Ok(call) = TxAaNative::decode_2718(raw.as_ref()) else {
                    continue;
                };
                if call.auth_mode != AaAuthMode::VoteKeys as u8
                    || call.sender != voting::sender(&name)
                {
                    continue;
                }
                submit(&admission, Bytes::copy_from_slice(raw.as_ref())).await;
            }
        });
    }

    // Building a full voting tree can occupy the proposal workers past
    // the leader timeout. Use one dedicated thread for the next epoch.
    // Skip stale requests and keep the SLH-DSA fallback for a missed epoch.
    let leader = settings.peers[LEADER].identity();
    let (updates, mut pending) = watch::channel((0, 0));
    ctx.child("publish").dedicated().spawn(move |_| async move {
        while pending.changed().await.is_ok() {
            let (epoch, gas_limit) = *pending.borrow_and_update();
            let raw = local.transaction::<E>(epoch, gas_limit);
            if pending.has_changed().unwrap_or(true) {
                continue;
            }
            info!(index, epoch, bytes = raw.len(), "publishing vote keys");
            if index == LEADER {
                submit(&node, raw).await;
            } else if tx
                .send(Recipients::One(leader.clone()), raw.0, true)
                .is_empty()
            {
                warn!(index, epoch, "leader unavailable for vote registration");
            }
        }
    });

    // The child executes the registration. Its epoch determines the target.
    //
    //   applied       child      register for
    //   e, last   ->  e + 1  ->  e + 2
    //   e, other  ->  e      ->  e + 1
    let mut requested = 0;
    move |block| {
        let epoch = forks
            .containing(Height::new(block.number() + 1))
            .expect("epoch")
            .epoch()
            .get();
        let target = epoch + 1;
        if target != requested {
            requested = target;
            let rules = forks
                .resolve(epoch, block.next_fork)
                .expect("installed fork");
            updates
                .send((target, rules.block_gas_limit))
                .expect("renewal worker");
        }
    }
}

async fn submit(node: &NodeHandle<Context, Rayon>, raw: Bytes) {
    if let Err(error) = node.submit_raw_tx(raw).await {
        warn!(%error,"vote registration was not admitted");
    }
}
