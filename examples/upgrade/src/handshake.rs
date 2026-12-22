//! Observe the suites each node authenticates during a handshake.

use crate::{
    keys::{Entries, Handshake, Network, SakeStream, SlhPublicKey, Suite, WotsStream},
    types::{Era, PublicKey},
};
use commonware_runtime::{Buf as _, Clock, Sink, Stream};
use commonware_stream::{Admission, Upgrader};
use commonware_utils::{TryFromIterator as _, ordered::BiMap, sync::Mutex};
use rand_core::CryptoRng;
use std::{
    collections::{BTreeMap, HashMap},
    future::Future,
    sync::Arc,
};
use tracing::info;

mod stream;
use stream::{Error, Receiver, SAKE, Sender, Tagged, WOTS_C};

#[cfg(test)]
mod traffic;

#[cfg(test)]
use traffic::ObservedReceiver;
#[cfg(not(test))]
type ObservedReceiver<R> = R;

/// The latest handshake between two nodes: the node that completed it, its peer, and the suite
/// of the peer it ran under.
pub type Connection = (PublicKey, PublicKey, Suite);

/// Which end of a handshake a node was.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// The node dialed its peer.
    Dialer,
    /// The node answered a dial of its peer.
    Listener,
}

/// A handshake one node completed.
///
/// ```text
///   local (own key)  <------- handshake ------->  peer (peer key)
///   own:  era of the suite the local node authenticated under
///   peer: era of the suite the peer authenticated under
/// ```
///
/// Both ends run one registry entry, so the two eras differ only between [Era::FnDsa] and
/// [Era::Rekeyed], which share an entry: a listener answers under whichever key it holds that
/// was dialed. An era is `None` when the suite is not one the network gives the node.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Completed {
    /// Node that completed the handshake.
    pub local: PublicKey,

    /// Its peer.
    pub peer: PublicKey,

    /// Whether the local node dialed or listened.
    pub role: Role,

    /// Era of the suite the local node authenticated under.
    pub own: Option<Era>,

    /// Era of the suite the peer authenticated under.
    pub era: Option<Era>,
}

/// The handshakes nodes complete. Clones share it, so several nodes can write to it.
#[derive(Clone, Default)]
pub struct Connections(Arc<Mutex<Handshakes>>);

/// State shared by the clones of [Connections].
#[derive(Default)]
struct Handshakes {
    /// Suite of the latest handshake of each node with each peer.
    latest: BTreeMap<(PublicKey, PublicKey), Suite>,

    /// Number of handshakes completed, by what [Completed] tells of each.
    counts: HashMap<Completed, u64>,

    /// Tracks which open receivers have read an authenticated record.
    #[cfg(test)]
    traffic: traffic::Traffic,
}

impl Connections {
    /// Returns the latest handshake of each node with each peer.
    pub fn latest(&self) -> Vec<Connection> {
        self.0
            .lock()
            .latest
            .iter()
            .map(|((local, peer), suite)| (local.clone(), peer.clone(), suite.clone()))
            .collect()
    }

    /// Returns the number of handshakes completed so far that `matches` selects.
    pub fn count(&self, matches: impl Fn(&Completed) -> bool) -> u64 {
        self.0
            .lock()
            .counts
            .iter()
            .filter(|(completed, _)| matches(completed))
            .map(|(_, count)| count)
            .sum()
    }

    /// Records a completed handshake.
    fn record(&self, completed: Completed, suite: Suite) {
        let Completed {
            peer,
            role,
            own,
            era,
            ..
        } = &completed;
        info!(%peer, ?role, handshake = ?era, own = ?own, "handshake completed");
        let mut handshakes = self.0.lock();
        handshakes
            .latest
            .insert((completed.local.clone(), completed.peer.clone()), suite);
        *handshakes.counts.entry(completed).or_default() += 1;
    }
}

/// Suite of one node in each era.
type Suites = BTreeMap<PublicKey, [(Suite, Era); Era::ALL.len()]>;

/// Records each completed [Handshake] before lookup decides whether to install the link.
///
/// Each side records the suite of its peer.
///
/// ```text
///   A dials B     A records (A, B, Dialer, suite of B)
///                 B records (B, A, Listener, suite of A)
/// ```
#[derive(Clone)]
pub struct Observed {
    inner: Handshake,
    identities: Option<Arc<BiMap<PublicKey, SlhPublicKey>>>,
    suites: Arc<Suites>,
    connections: Connections,
}

impl Observed {
    /// Records handshakes completed by `inner` in `connections`.
    ///
    /// # Panics
    ///
    /// With WOTS+C enabled, each node must have a distinct SLH-DSA identity and the
    /// local key must match the registered identity.
    pub fn new(inner: Handshake, network: &Network, connections: Connections) -> Self {
        // Each authenticated SLH-DSA key names exactly one stable lookup peer.
        let identities = network.plan.start(Era::WotsC).map(|_| {
            let keys = BiMap::try_from_iter(
                network
                    .peers()
                    .map(|peer| (peer.identity.name.clone(), peer.identity.slh_dsa.clone())),
            )
            .expect("every peer must have a distinct name and SLH-DSA key");
            assert_eq!(
                keys.get_value(&inner.sake.name()),
                Some(&inner.wots_c.name())
            );
            Arc::new(keys)
        });

        // Translate authenticated suites back to the eras shown in the log.
        let entries = Entries::new(&inner);
        let suites = network
            .peers()
            .map(|peer| {
                (
                    peer.identity.name.clone(),
                    Era::ALL.map(|era| (entries.suite(&peer.identity, era), era)),
                )
            })
            .collect();
        Self {
            inner,
            identities,
            suites: Arc::new(suites),
            connections,
        }
    }

    #[cfg(test)]
    pub(crate) fn era(&self, peer: &PublicKey, suite: &Suite) -> Option<Era> {
        Self::lookup_era(&self.suites, peer, suite)
    }

    /// Returns the era in which the network gives `peer` the suite `suite`.
    fn lookup_era(suites: &Suites, peer: &PublicKey, suite: &Suite) -> Option<Era> {
        suites
            .get(peer)?
            .iter()
            .find_map(|(candidate, era)| (candidate == suite).then_some(*era))
    }

    /// Records a handshake the local node completed with `peer` in `role`, under its `own`
    /// suite and the suite `suite` of the peer.
    fn record<R>(
        &self,
        peer: PublicKey,
        role: Role,
        own: &Suite,
        suite: Suite,
        receiver: R,
    ) -> ObservedReceiver<R> {
        let local = self.inner.sake.name();
        let completed = Completed {
            own: Self::lookup_era(&self.suites, &local, own),
            era: Self::lookup_era(&self.suites, &peer, &suite),
            local,
            peer,
            role,
        };
        #[cfg(test)]
        let receiver = self.connections.observe(receiver, &completed, own, &suite);
        self.connections.record(completed, suite);
        receiver
    }
}

impl Upgrader for Observed {
    const MAX_SIZE: u32 = if SakeStream::MAX_SIZE < WotsStream::MAX_SIZE {
        SakeStream::MAX_SIZE
    } else {
        WotsStream::MAX_SIZE
    };

    type Name = PublicKey;
    type Suite = Suite;
    type Error = Error;
    type Sender<I: Stream, O: Sink> = Sender<O>;
    type Receiver<I: Stream, O: Sink> = ObservedReceiver<Receiver<I>>;

    fn name(&self) -> PublicKey {
        self.inner.sake.name()
    }

    fn pairs(own: &Suite, peer: &Suite) -> bool {
        match (own, peer) {
            (Suite::Sake(own), Suite::Sake(peer)) => SakeStream::pairs(own, peer),
            (Suite::WotsC(_), Suite::WotsC(_)) => true,
            _ => false,
        }
    }

    async fn dial<C, I, O>(
        self,
        context: C,
        namespace: &[u8],
        max_message_size: u32,
        peer: PublicKey,
        suite: Suite,
        own: Option<Suite>,
        stream: I,
        sink: O,
    ) -> Result<(Suite, Self::Sender<I, O>, Self::Receiver<I, O>), Self::Error>
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
    {
        // Only networks scheduled to switch protocols need a selector.
        let (own, sender, receiver) = match &suite {
            Suite::Sake(remote) => {
                let local = match own {
                    Some(Suite::Sake(key)) => Some(key),
                    Some(Suite::WotsC(_)) => return Err(Error::Rejected),
                    None => None,
                };
                let sink = Tagged {
                    sink,
                    tag: self.identities.as_ref().map(|_| &[SAKE]),
                };
                let (own, tx, rx) = self
                    .inner
                    .sake
                    .clone()
                    .dial(
                        context,
                        namespace,
                        max_message_size,
                        peer.clone(),
                        remote.clone(),
                        local,
                        stream,
                        sink,
                    )
                    .await?;
                (Suite::Sake(own), Sender::Cups(tx), Receiver::Cups(rx))
            }
            Suite::WotsC(key) => {
                let identities = self.identities.as_ref().ok_or(Error::Rejected)?;
                let local = Suite::WotsC(self.inner.wots_c.name());
                if identities.get_value(&peer) != Some(key) || own.is_some_and(|own| own != local) {
                    return Err(Error::Rejected);
                }
                let sink = Tagged {
                    sink,
                    tag: Some(&[WOTS_C]),
                };
                let ((), tx, rx) = self
                    .inner
                    .wots_c
                    .clone()
                    .dial(
                        context,
                        namespace,
                        max_message_size,
                        key.clone(),
                        (),
                        None,
                        stream,
                        sink,
                    )
                    .await?;
                (local, Sender::WotsC(tx), Receiver::WotsC(rx, peer.clone()))
            }
        };

        // Only a successful handshake establishes the peer's identity.
        let receiver = self.record(peer, Role::Dialer, &own, suite, receiver);
        Ok((own, sender, receiver))
    }

    async fn listen<C, I, O, B, F>(
        self,
        context: C,
        namespace: &[u8],
        max_message_size: u32,
        bouncer: B,
        mut stream: I,
        sink: O,
    ) -> Result<
        (
            PublicKey,
            Suite,
            Suite,
            Self::Sender<I, O>,
            Self::Receiver<I, O>,
        ),
        Self::Error,
    >
    where
        C: Clock + CryptoRng,
        I: Stream,
        O: Sink,
        B: FnOnce(PublicKey) -> F + Send,
        F: Future<Output = Admission<Suite>> + Send,
    {
        // The selector only routes the call. The selected upgrader checks admission
        // against the peer sets and authenticates both endpoints.
        let protocol = if self.identities.is_some() {
            stream.recv(1).await?.get_u8()
        } else {
            SAKE
        };
        let sink = Tagged { sink, tag: None };
        let (peer, suite, own, sender, receiver) = match protocol {
            SAKE => {
                let admit = |peer| async move {
                    let pairs =
                        bouncer(peer)
                            .await
                            .pairs
                            .into_iter()
                            .filter_map(|pair| match pair {
                                (Suite::Sake(peer), Some(Suite::Sake(own))) => {
                                    Some((peer, Some(own)))
                                }
                                (Suite::Sake(peer), None) => Some((peer, None)),
                                _ => None,
                            });
                    Admission::new(pairs.collect())
                };
                let (peer, remote, local, tx, rx) = self
                    .inner
                    .sake
                    .clone()
                    .listen(context, namespace, max_message_size, admit, stream, sink)
                    .await?;
                (
                    peer,
                    Suite::Sake(remote),
                    Suite::Sake(local),
                    Sender::Cups(tx),
                    Receiver::Cups(rx),
                )
            }
            WOTS_C => {
                let identities = self.identities.as_ref().ok_or(Error::Rejected)?;
                let local = Suite::WotsC(self.inner.wots_c.name());
                let own = &local;
                let admit = |key: SlhPublicKey| async move {
                    let Some(peer) = identities.get_key(&key) else {
                        return Admission::from(vec![]);
                    };
                    let remote = Suite::WotsC(key);
                    let allowed = bouncer(peer.clone())
                        .await
                        .pairs
                        .iter()
                        .any(|(suite, local)| {
                            suite == &remote
                                && local.as_ref().is_none_or(|selected| selected == own)
                        });
                    Admission::from(if allowed { vec![()] } else { vec![] })
                };
                let (key, (), (), tx, rx) = self
                    .inner
                    .wots_c
                    .clone()
                    .listen(context, namespace, max_message_size, admit, stream, sink)
                    .await?;
                let peer = identities.get_key(&key).ok_or(Error::Rejected)?.clone();
                let rx = Receiver::WotsC(rx, peer.clone());
                (peer, Suite::WotsC(key), local, Sender::WotsC(tx), rx)
            }
            _ => return Err(Error::Rejected),
        };

        // A handshake can complete before lookup installs the connection.
        let receiver = self.record(peer.clone(), Role::Listener, &own, suite.clone(), receiver);
        Ok((peer, suite, own, sender, receiver))
    }
}
