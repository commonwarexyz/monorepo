use crate::simplex::marshal::resolver::handler;
use commonware_actor::{Feedback, mailbox};
use commonware_cryptography::{Digest, ed25519::PublicKey};
use commonware_resolver::{Fetch, Resolver as ResolverTrait, TargetedResolver};
use commonware_runtime::Metrics;
use commonware_utils::{NZUsize, sync::Mutex, vec::NonEmptyVec};
use std::{collections::HashMap, sync::Arc};

#[derive(Clone)]
pub struct Resolver<K, V> {
    data: Arc<Mutex<HashMap<K, V>>>,
}

impl<K: Eq + std::hash::Hash, V> Default for Resolver<K, V> {
    fn default() -> Self {
        Self {
            data: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl<K: Eq + std::hash::Hash, V: Clone> Resolver<K, V> {
    pub fn get(&self, key: K) -> V {
        self.data.lock().get(&key).unwrap().clone()
    }

    pub fn put(&self, key: K, value: V) {
        self.data.lock().insert(key, value);
    }
}

/// A fetch recorded by [`RecordingResolver`].
pub type FetchRecord<C> = Fetch<handler::Key<C>, handler::Annotation>;

/// A targeted fetch recorded by [`RecordingResolver`], with the peers it names.
pub type TargetedFetch<C> = (FetchRecord<C>, NonEmptyVec<PublicKey>);

/// A resolver for marshal that records every request and answers none. It keeps the requests that
/// no retain predicate has removed. It holds the sender of marshal's handler channel, so a test
/// delivers a response by enqueueing it.
#[derive(Clone)]
pub struct RecordingResolver<C: Digest> {
    fetches: Arc<Mutex<Vec<FetchRecord<C>>>>,
    targeted: Arc<Mutex<Vec<TargetedFetch<C>>>>,
    active: Arc<Mutex<Vec<FetchRecord<C>>>>,
    sender: mailbox::Sender<handler::Message<C>>,
}

impl<C: Digest> RecordingResolver<C> {
    /// Returns the receiver to start marshal with and the resolver that feeds it.
    pub fn holding(metrics: impl Metrics) -> (handler::Receiver<C>, Self) {
        let (sender, receiver) = mailbox::new(metrics, NZUsize!(100));
        (
            handler::Receiver::new(receiver),
            Self {
                fetches: Arc::default(),
                targeted: Arc::default(),
                active: Arc::default(),
                sender,
            },
        )
    }

    /// Returns the untargeted fetches in request order.
    pub fn fetches(&self) -> Vec<FetchRecord<C>> {
        self.fetches.lock().clone()
    }

    /// Returns the targeted fetches in request order.
    pub fn targeted(&self) -> Vec<TargetedFetch<C>> {
        self.targeted.lock().clone()
    }

    /// Returns the untargeted and targeted fetches that no retain predicate has removed, in
    /// request order. A delivery removes none.
    pub fn active(&self) -> Vec<FetchRecord<C>> {
        self.active.lock().clone()
    }

    /// Returns whether marshal has issued no targeted fetch.
    pub fn targeted_is_empty(&self) -> bool {
        self.targeted.lock().is_empty()
    }

    /// Hands marshal a resolver message, as the resolver engine does for a peer's response.
    pub(crate) fn enqueue(&self, message: handler::Message<C>) -> Feedback {
        self.sender.enqueue(message)
    }
}

impl<C: Digest> ResolverTrait for RecordingResolver<C> {
    type Key = handler::Key<C>;
    type Subscriber = handler::Annotation;

    fn fetch<F>(&mut self, fetch: F) -> Feedback
    where
        F: Into<Fetch<Self::Key, Self::Subscriber>> + Send,
    {
        let fetch = fetch.into();
        self.active.lock().push(fetch.clone());
        self.fetches.lock().push(fetch);
        Feedback::Ok
    }

    fn fetch_all<F>(&mut self, fetches: impl IntoIterator<Item = F>) -> Feedback
    where
        F: Into<Fetch<Self::Key, Self::Subscriber>> + Send,
    {
        for fetch in fetches {
            self.fetch(fetch);
        }
        Feedback::Ok
    }

    fn retain(
        &mut self,
        predicate: impl Fn(&Self::Key, &Self::Subscriber) -> bool + Send + 'static,
    ) -> Feedback {
        self.active
            .lock()
            .retain(|fetch| predicate(&fetch.key, &fetch.subscriber));
        Feedback::Ok
    }
}

impl<C: Digest> TargetedResolver for RecordingResolver<C> {
    type PublicKey = PublicKey;

    fn fetch_targeted(
        &mut self,
        fetch: impl Into<Fetch<Self::Key, Self::Subscriber>> + Send,
        targets: NonEmptyVec<Self::PublicKey>,
    ) -> Feedback {
        let fetch = fetch.into();
        self.active.lock().push(fetch.clone());
        self.targeted.lock().push((fetch, targets));
        Feedback::Ok
    }

    fn fetch_all_targeted<F>(
        &mut self,
        fetches: impl IntoIterator<Item = (F, NonEmptyVec<Self::PublicKey>)>,
    ) -> Feedback
    where
        F: Into<Fetch<Self::Key, Self::Subscriber>> + Send,
    {
        for (fetch, targets) in fetches {
            self.fetch_targeted(fetch, targets);
        }
        Feedback::Ok
    }
}
