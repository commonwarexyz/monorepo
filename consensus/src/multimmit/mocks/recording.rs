//! Relay and reporter doubles that record every call for later assertions.

use crate::{
    Relay, Reporter,
    multimmit::{
        scheme::{Generic, Scheme},
        types::{Activity, Artifact},
    },
};
use commonware_actor::Feedback;
use commonware_cryptography::{Digest, Hasher};
use commonware_parallel::Sequential;
use commonware_utils::{Array, sync::Mutex, test_rng};
use std::{collections::VecDeque, marker::PhantomData, sync::Arc};

struct RelayState<D: Digest> {
    scripted: VecDeque<Feedback>,
    fallback: Feedback,
    broadcasts: Vec<(D, Feedback)>,
}

/// Configurable block relay that records every canonical digest and returned response.
pub struct RecordingRelay<D: Digest, P: Array> {
    state: Arc<Mutex<RelayState<D>>>,
    _marker: PhantomData<fn() -> P>,
}

impl<D: Digest, P: Array> Clone for RecordingRelay<D, P> {
    fn clone(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
            _marker: PhantomData,
        }
    }
}

impl<D: Digest, P: Array> RecordingRelay<D, P> {
    /// Creates a relay that always returns `feedback`.
    pub fn with_feedback(feedback: Feedback) -> Self {
        Self::scripted([], feedback)
    }

    /// Creates a relay that returns `scripted` responses, then `fallback`.
    pub fn scripted(scripted: impl IntoIterator<Item = Feedback>, fallback: Feedback) -> Self {
        Self {
            state: Arc::new(Mutex::new(RelayState {
                scripted: scripted.into_iter().collect(),
                fallback,
                broadcasts: Vec::new(),
            })),
            _marker: PhantomData,
        }
    }

    /// Returns the canonical digests and responses observed so far, in call order.
    pub fn broadcasts(&self) -> Vec<(D, Feedback)> {
        self.state.lock().broadcasts.clone()
    }
}

impl<D: Digest, P: Array> Default for RecordingRelay<D, P> {
    fn default() -> Self {
        Self::with_feedback(Feedback::Ok)
    }
}

impl<D: Digest, P: Array> Relay for RecordingRelay<D, P> {
    type Digest = D;
    type Name = P;
    type Plan = ();

    fn broadcast(&mut self, payload: Self::Digest, (): Self::Plan) -> Feedback {
        // Span tests locate the relay call by this event.
        tracing::debug!("test relay received payload");
        let mut state = self.state.lock();
        let feedback = state.scripted.pop_front().unwrap_or(state.fallback);
        state.broadcasts.push((payload, feedback));
        feedback
    }
}

/// Returns whether an artifact authenticates.
type Authenticator<S, D> = Arc<dyn Fn(&Artifact<S, D>) -> bool + Send + Sync>;

struct ReporterState<S: Scheme, D: Digest> {
    feedback: Feedback,
    activities: Vec<Activity<S, D>>,
    authenticator: Option<Authenticator<S, D>>,
}

/// Configurable reporter that records every submitted activity.
pub struct RecordingReporter<S: Scheme, D: Digest> {
    state: Arc<Mutex<ReporterState<S, D>>>,
}

impl<S: Scheme, D: Digest> Clone for RecordingReporter<S, D> {
    fn clone(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
        }
    }
}

impl<S: Scheme, D: Digest> RecordingReporter<S, D> {
    /// Creates a reporter that returns `feedback` for every submitted activity.
    pub fn with_feedback(feedback: Feedback) -> Self {
        Self {
            state: Arc::new(Mutex::new(ReporterState {
                feedback,
                activities: Vec::new(),
                authenticator: None,
            })),
        }
    }

    /// Requires every later [`Activity::ProtocolAccepted`] to carry an artifact that authenticates
    /// under `verifier`. The report of any other artifact panics.
    pub fn authenticate<H: Hasher<Digest = D>>(&self, verifier: Generic<S>) {
        self.state.lock().authenticator = Some(Arc::new(move |artifact| {
            verifier.verify_artifacts::<_, H, _>(&mut test_rng(), &[artifact], &[&[]], &Sequential)
                == [true]
        }));
    }

    /// Returns the activities observed so far, in call order.
    pub fn activities(&self) -> Vec<Activity<S, D>> {
        self.state.lock().activities.clone()
    }

    /// Returns the activities observed after the first `offset`, in call order.
    ///
    /// # Panics
    ///
    /// Panics if fewer than `offset` activities were observed.
    pub fn since(&self, offset: usize) -> Vec<Activity<S, D>> {
        self.state
            .lock()
            .activities
            .get(offset..)
            .expect("activity offset must be within the observed activities")
            .to_vec()
    }

    /// Returns how many activities were observed.
    pub fn len(&self) -> usize {
        self.state.lock().activities.len()
    }

    /// Returns whether no activity was observed.
    pub fn is_empty(&self) -> bool {
        self.state.lock().activities.is_empty()
    }
}

impl<S: Scheme, D: Digest> Default for RecordingReporter<S, D> {
    fn default() -> Self {
        Self::with_feedback(Feedback::Ok)
    }
}

impl<S: Scheme, D: Digest> Reporter for RecordingReporter<S, D> {
    type Activity = Activity<S, D>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        // Span tests locate the reporter call by this event.
        tracing::debug!("test reporter received activity");
        let mut state = self.state.lock();
        if let Some(authenticator) = &state.authenticator
            && let Activity::ProtocolAccepted { artifact, .. } = &activity
        {
            assert!(authenticator(artifact), "{artifact:?} must authenticate");
        }
        state.activities.push(activity);
        state.feedback
    }
}
