//! Per-epoch WOTS+C committees for the local demo.
//!
//! Each node can derive every tree from public inputs. Use this only for a demo.
//! A deployed network must keep seeds private and authenticate each validator's roots.
//!
//! The voter's journal is the only record of spent one-time keys. A validator that loses it
//! must not sign again in that epoch, even with private seeds. The rebuilt tree looks unused, so
//! the validator could sign two messages with one key.

use crate::{
    keys::{SlhPrivateKey, SlhPublicKey},
    types::{Digest, PublicKey},
};
use commonware_consensus::{
    simplex::scheme::wots_c::fallback::{self, Policy, Registration},
    types::Epoch,
};
use commonware_cryptography::{
    Blake3, Hasher as _, Signer as _,
    certificate::{Provider, Scoped, UnboundedCodec as _},
};
use commonware_cryptography_wots_c::{
    LABEL_LEN, TreeLayout, WotsCBlake3W256Balanced, consensus::EpochTree,
};
use commonware_utils::{
    TryFromIterator as _,
    ordered::{BiMap, Map},
    sync::Mutex,
};
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{
    collections::BTreeMap,
    sync::{Arc, OnceLock},
};

const NAMESPACE: &[u8] = b"_COMMONWARE_EXAMPLES_UPGRADE_WOTS_C_BLAKE3_SLH_DSA_SHA2_128F";

// Two one-time keys per view. After view 64, SLH-DSA lets the epoch finish
// even if repeated timeouts have advanced the view without producing blocks.
type Layout = TreeLayout<4, 5>;
type Tree = EpochTree<WotsCBlake3W256Balanced, Layout>;

/// Simplex signs with WOTS+C under the roots registered for this epoch.
pub type Scheme = fallback::Scheme<PublicKey, WotsCBlake3W256Balanced, Layout, SlhPrivateKey>;

/// Recent epochs whose committees stay built. Rebuilding one derives every validator's trees.
const RECENT_EPOCHS: usize = 16;

// Share the pending build as well as the finished committee.
type Entry = Arc<OnceLock<Arc<Scheme>>>;

/// Supplies the current engine and marshal with the same committee. Historical
/// verification uses the same finalized boundary, validator name and epoch.
#[derive(Clone)]
pub struct Committees(Arc<State>);

struct State {
    boundary: OnceLock<Digest>,
    roster: BiMap<PublicKey, SlhPublicKey>,
    local: Option<(PublicKey, SlhPrivateKey)>,
    cache: Mutex<BTreeMap<Epoch, Entry>>,
    #[cfg(test)]
    builds: AtomicUsize,
}

impl Committees {
    pub(crate) fn new(
        roster: BiMap<PublicKey, SlhPublicKey>,
        name: PublicKey,
        key: SlhPrivateKey,
    ) -> Self {
        let local = (roster.get_value(&name) == Some(&key.public_key())).then_some((name, key));
        Self(Arc::new(State {
            boundary: OnceLock::new(),
            roster,
            local,
            cache: Mutex::new(BTreeMap::new()),
            #[cfg(test)]
            builds: AtomicUsize::new(0),
        }))
    }

    /// Bind the signing trees to the last finalized standard block. Both live
    /// handoff and restart read this block before opening the coding archives.
    ///
    /// # Panics
    ///
    /// Panics if the boundary has already been set.
    pub fn set_boundary(&self, digest: Digest) {
        self.0
            .boundary
            .set(digest)
            .expect("the coding handoff runs once");
    }

    /// The orchestrator starts one voter per epoch. Only that voter signs, and it
    /// recovers its spent slots from the epoch's journal before releasing a vote.
    pub(crate) fn scheme(&self, epoch: Epoch) -> Option<Arc<Scheme>> {
        let state = &self.0;
        let boundary = state.boundary.get()?;

        // Keep the recent epochs and one older lookup. Evict before insertion so
        // repeated reads of the older epoch hit.
        //
        //   With two recent epochs, a lookup for 15 leaves the newest two in place.
        //   [18, 19, 20] -> [19, 20] -> [15, 19, 20]
        let entry = {
            let mut cache = state.cache.lock();
            if cache.len() > RECENT_EPOCHS && !cache.contains_key(&epoch) {
                cache.pop_first();
            }
            cache.entry(epoch).or_default().clone()
        };

        // Only readers of this epoch wait for its trees.
        Some(entry.get_or_init(|| self.build(epoch, boundary)).clone())
    }

    fn build(&self, epoch: Epoch, boundary: &Digest) -> Arc<Scheme> {
        // Register a distinct tree per validator alongside its SLH-DSA fallback key.
        // Keep only the local signing tree.
        let state = &self.0;
        let mut local = None;
        let participants =
            Map::try_from_iter(state.roster.keys().iter().zip(state.roster.values()).map(
                |(name, fallback)| {
                    let seed = Blake3::hash(&[
                        NAMESPACE,
                        boundary.as_ref(),
                        name.as_ref(),
                        &epoch.get().to_be_bytes(),
                    ]);
                    let mut label = [0; LABEL_LEN];
                    label.copy_from_slice(&Blake3::hash(&[seed.as_ref()])[..LABEL_LEN]);
                    let tree = Tree::build(seed.0, label);
                    #[cfg(test)]
                    state.builds.fetch_add(1, Ordering::Relaxed);
                    let roots = tree.roots();
                    if let Some((me, key)) = &state.local
                        && me == name
                    {
                        local = Some((tree, key.clone()));
                    }
                    (
                        name.clone(),
                        Registration {
                            wots: Some(roots),
                            fallback: fallback.clone(),
                        },
                    )
                },
            ))
            .expect("validator identities must be distinct");

        // Observers verify votes under the same registrations without a signing key.
        let scheme = match local {
            Some((tree, key)) => Scheme::signer(
                NAMESPACE,
                epoch,
                Policy::Assigned,
                participants,
                Some(tree),
                key,
            ),
            None => Scheme::verifier(NAMESPACE, epoch, Policy::Assigned, participants),
        }
        .expect("the signing tree and SLH-DSA key must name the same validator");

        Arc::new(scheme)
    }
}

impl Provider for Committees {
    type Scope = Epoch;
    type Verifier = Scheme;

    fn scoped(&self, epoch: Epoch) -> Option<Scoped<Scheme>> {
        self.scheme(epoch).map(Scoped::full)
    }

    fn certificate_codec_config_unbounded(&self) -> usize {
        Scheme::certificate_codec_config_unbounded()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::{MAILBOX_SIZE, MESSAGE_RATE, Plan, SHARDS_CHANNEL},
        keys::{Keys, Network},
        types::{CodingBlock, CodingCommitment, CodingContext, Committee, EncodedCodingBlock},
    };
    use commonware_codec::Encode as _;
    use commonware_consensus::{
        simplex::{marshal::coding::shards, types::Subject},
        types::{Epocher as _, Round, View},
    };
    use commonware_cryptography::{
        Committable as _, Digest as _, Digested, Digestible as _,
        certificate::{Attester as _, Roster as _, StatefulSigner as _, indexed},
    };
    use commonware_p2p::{Recipients, Sender as _, simulated};
    use commonware_parallel::Sequential;
    use commonware_runtime::{Runner as _, Supervisor as _, deterministic};
    use commonware_utils::{NZU64, NZUsize, probability, test_rng};
    use std::time::Duration;

    const FIRST: Epoch = Epoch::new(18);

    fn network() -> Network {
        Network::from_seeds(Plan::new(NZU64!(40), [2, 6, 10, 14, 18]), 4, 1, |i| {
            ([127, 0, 0, 1], 3000 + i as u16).into()
        })
    }

    #[test]
    fn observer_reuses_the_previous_committee() {
        // The observer can verify votes but has no shard assignment or signing key.
        let network = network();
        let observer = network.schemes(&Keys::from_seed(4)).wots_c;
        observer.set_boundary(Digest::EMPTY);
        let builds = [FIRST, FIRST.next(), FIRST, FIRST].map(|epoch| {
            let scheme = observer.verifier(epoch).unwrap();
            assert!(scheme.me().is_none());
            observer.0.builds.load(Ordering::Relaxed)
        });
        assert_eq!(builds, [4, 8, 8, 8]);

        // Verify an old vote with the committee selected for its epoch.
        let validator = network.schemes(&Keys::from_seed(0)).wots_c;
        validator.set_boundary(Digest::EMPTY);
        let subject = Subject::<CodingCommitment>::Nullify {
            round: Round::new(FIRST, View::new(1)),
        };
        let vote = validator
            .scheme(FIRST)
            .unwrap()
            .sign_after(subject, 0)
            .unwrap();
        let verifier = observer.verifier(FIRST).unwrap();
        assert!(verifier.sign_after(subject, 0).is_none());
        assert!(verifier.verify_attestation(&mut test_rng(), subject, &vote, &Sequential));
    }

    #[test]
    fn historical_reads_keep_the_recent_window() {
        // Advance beyond the window and release the first committee.
        let committees = network().schemes(&Keys::from_seed(0)).wots_c;
        committees.set_boundary(Digest::EMPTY);
        let first = Arc::downgrade(&committees.scheme(FIRST).unwrap());
        let mut epoch = FIRST.next();
        for _ in 0..RECENT_EPOCHS {
            committees.scheme(epoch).unwrap();
            epoch = epoch.next();
        }
        let active = committees.scheme(epoch).unwrap();
        assert!(first.upgrade().is_none());

        // Repeated backfill reads share one rebuild without evicting a recent epoch.
        let rebuilt = committees.verifier(FIRST).unwrap();
        assert!(Arc::ptr_eq(&rebuilt, &committees.verifier(FIRST).unwrap()));
        assert!(Arc::ptr_eq(&active, &committees.scheme(epoch).unwrap()));
        let cache = committees.0.cache.lock();
        assert_eq!(cache.len(), RECENT_EPOCHS + 1);
        assert!(!cache.contains_key(&FIRST.next()));
    }

    #[test]
    fn late_assigned_shard_reuses_the_previous_committee() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            // Register the first WOTS+C epoch in the validator's provider.
            let network = network();
            let me = network.validators[0].identity.name.clone();
            let schemes = network.schemes(&Keys::from_seed(0));
            let committees = &schemes.wots_c;
            committees.set_boundary(Digest::EMPTY);
            let schedule = indexed::Index::new();
            schedule.set(FIRST, Committee::WotsC);
            let previous = committees.scheme(FIRST).unwrap();
            let peers = previous.participants();
            let assigned = peers.position(&me).unwrap();

            // Connect the shard engine to four simulated validators.
            let (net, oracle) = simulated::Network::new_with_peers(
                context.child("network"),
                simulated::Config {
                    max_size: 4096,
                    max_peers_per_set: NZUsize!(4),
                    tracked_peer_sets: NZUsize!(1),
                    disconnect_on_block: true,
                },
                peers.iter().cloned(),
            )
            .await;
            net.start();
            let control = oracle.control(me.clone());
            let channel = control
                .register(SHARDS_CHANNEL, MESSAGE_RATE)
                .await
                .unwrap();
            let (engine, mailbox) = shards::Engine::new(
                context.child("shards"),
                shards::Config {
                    verifier_provider: schemes.provider(schedule.clone()),
                    blocker: control,
                    block_codec_config: (),
                    strategy: Sequential,
                    mailbox_size: MAILBOX_SIZE,
                    peer_buffer_size: NZUsize!(16),
                    records: NZUsize!(16),
                    peer_provider: oracle.manager(),
                },
            );
            engine.start(channel);

            // Start gathering the first block of the epoch.
            let round = Round::new(FIRST, View::new(1));
            let height = network.plan.epocher().first(FIRST).unwrap();
            let parent = network
                .coding_anchor(Digest::EMPTY, height.previous().unwrap(), 0)
                .await;
            let leader = (assigned + 3) % 4;
            let block = CodingBlock::new(
                CodingContext {
                    round,
                    leader: peers[leader].clone(),
                    parent: (View::zero(), parent.commitment()),
                },
                parent.digest(),
                height,
                250,
            );
            let inner = Digested::compute(block, &Sequential).await;
            let block = EncodedCodingBlock::encode(inner, parent.config(), &Sequential).await;
            let commitment = block.commitment();
            mailbox.gather(commitment, round);
            let mut verified = mailbox.subscribe_assigned_shard_verified(commitment);

            // Each remote peer sends one shard over its own link.
            let send = async |from: usize, index: usize| {
                let peer = peers[from].clone();
                let (mut sender, _) = oracle
                    .control(peer.clone())
                    .register(SHARDS_CHANNEL, MESSAGE_RATE)
                    .await
                    .unwrap();
                oracle
                    .add_link(
                        peer,
                        me.clone(),
                        simulated::Link {
                            latency: Duration::from_millis(1),
                            jitter: Duration::ZERO,
                            success_rate: probability!(1.0),
                        },
                    )
                    .await
                    .unwrap();
                let shard = block.shard(index as u16).unwrap();
                assert_eq!(
                    sender.send(Recipients::One(me.clone()), shard.encode(), false),
                    std::slice::from_ref(&me)
                );
            };

            // Two gossip shards reconstruct the block without satisfying the assignment.
            for offset in [1, 2] {
                let index = (assigned + offset) % 4;
                send(index, index).await;
            }
            mailbox.subscribe(commitment).await.unwrap();
            assert!(futures::poll!(&mut verified).is_pending());
            assert_eq!(committees.0.builds.load(Ordering::Relaxed), 4);

            // Enter epoch 19 and spend a signing slot before the epoch 18 shard arrives.
            let current = FIRST.next();
            schedule.set(current, Committee::WotsC);
            let active = committees.scheme(current).unwrap();
            let subject = Subject::<CodingCommitment>::Nullify {
                round: Round::new(current, View::new(1)),
            };
            assert!(active.sign_after(subject, 0).is_some());
            assert_eq!(committees.0.builds.load(Ordering::Relaxed), 8);

            // The late shard must verify at our old index without rebuilding either committee.
            send(leader, assigned).await;
            verified.await.unwrap();
            assert_eq!(committees.0.builds.load(Ordering::Relaxed), 8);
            let resumed = committees.scheme(current).unwrap();
            assert!(Arc::ptr_eq(&active, &resumed));
            assert!(resumed.sign_after(subject, 0).is_none());
        });
    }
}
