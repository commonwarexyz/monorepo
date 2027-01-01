//! Live submission routes for RPC servers following Simplex.
//!
//! The epoch driver owns the active roster. Certificates can advance its view,
//! but cannot add a validator or replace an endpoint.

mod verifier;
pub use verifier::RouteVerifier;

#[cfg(test)]
mod verification_tests;

use alloy_primitives::B256;
use bytes::Bytes;
use commonware_actor::Feedback;
use commonware_codec::Encode;
use commonware_consensus::{
    Epochable as _, Reporter, Viewable as _,
    simplex::{
        elector::{Elector, Scheduled},
        types::{Activity, Certificate},
    },
    types::{Epoch, Height, Round, TermLength, View},
};
use commonware_cryptography::{
    Digest,
    certificate::{Attester, Roster},
};
use commonware_evm_rules::StakingPolicy;
use commonware_utils::{Array, channel::ring, ordered::Map, sync::Mutex};
use std::sync::{Arc, Weak};

/// The next proposal view and the active roster in voting order.
/// Vote-only seats and proposers without a relay have no endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "submission", derive(serde::Serialize))]
pub struct Routes {
    /// EIP-155 chain ID.
    pub chain_id: u64,
    /// Ethereum genesis block hash.
    pub genesis: B256,
    /// Height at which the driver installed this roster or address update.
    pub height: u64,
    /// Active voting epoch.
    pub epoch: u64,
    /// Predicted proposal view. A notarization need not be locally certified yet.
    pub view: u64,
    /// Position selected by the validator's Simplex elector for this view.
    pub leader: u32,
    /// HTTPS hosts and ports, indexed by the active validators' stable names.
    pub validators: Vec<Option<(String, u16)>>,
}

pub(crate) type Live = Arc<Mutex<Option<Routes>>>;

impl Routes {
    pub(crate) fn install<N: Array, P: StakingPolicy<N>>(
        &mut self,
        height: Height,
        peers: &Map<N, P::Peer>,
    ) {
        self.height = height.get();
        self.validators = peers
            .values()
            .iter()
            .map(|peer| {
                if !P::is_proposer(peer) {
                    return None;
                }
                P::submission(peer).map(|s| (s.host().to_owned(), s.port()))
            })
            .collect();
    }

    pub(crate) fn advance<S: Roster>(
        &mut self,
        epoch: Epoch,
        view: View,
        elector: &impl Elector<S, Mode = Scheduled>,
    ) {
        if self.epoch == epoch.get() && self.view <= view.get() {
            self.view = view.get();
            self.leader = elector.elect(Round::new(epoch, view), ()).get();
        }
    }
}

/// Encode a new certificate reported by Simplex. Votes, faults and the local
/// certification of an already reported notarization carry no new certificate.
pub fn encode_certificate<S: Attester, D: Digest>(activity: &Activity<S, D>) -> Option<Bytes> {
    let certificate: Certificate<S, D> = match activity {
        Activity::Notarization(n) => Certificate::Notarization(n.clone()),
        Activity::Nullification(n) => Certificate::Nullification(n.clone()),
        Activity::Finalization(f) => Certificate::Finalization(f.clone()),
        _ => return None,
    };
    Some(certificate.encode())
}

// A nullification skips the rest of its term. Even a decoded round may
// have no representable successor.
fn next_view(view: View, nullified: bool, length: TermLength) -> Option<View> {
    if view.is_zero() {
        return None;
    }
    let next = if nullified {
        view.term_start(length).get().checked_add(length.get())?
    } else {
        view.get().checked_add(1)?
    };
    Some(View::new(next))
}

/// The driver owns the only strong reference. Its exit withdraws the routes
/// even when a host keeps serving HTTP.
#[derive(Clone)]
pub(super) struct Observer<R, L> {
    pub elector: L,
    pub application: R,
    pub certificates: Option<ring::Sender<Bytes>>,
    pub routes: Weak<Mutex<Option<Routes>>>,
}

impl<R, L, S, D> Reporter for Observer<R, L>
where
    R: Reporter<Activity = Activity<S, D>>,
    S: Attester + Roster,
    L: Elector<S, Mode = Scheduled>,
    D: Digest,
{
    type Activity = R::Activity;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        // Elect locally without waiting for a remote observer.
        if activity.verified()
            && let Some(next) = next_view(
                activity.view(),
                matches!(activity, Activity::Nullification(_)),
                self.elector.terms().length(),
            )
            && let Some(live) = self.routes.upgrade()
            && let Some(routes) = live.lock().as_mut()
        {
            routes.advance(activity.epoch(), next, &self.elector);
        }

        // Only the application controls consensus backpressure.
        if let Some(sender) = &self.certificates
            && !sender.is_closed()
            && let Some(raw) = encode_certificate(&activity)
        {
            sender.send_lossy(raw);
        }
        self.application.report(activity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Ed25519Preset, SchemeBuilder, consensus::Committee};
    use commonware_consensus::{
        simplex::{
            elector::{Config as _, RoundRobin, RoundRobinElector},
            types::{Nullification, Nullify},
        },
        types::ViewDelta,
    };
    use commonware_cryptography::{Signer as _, ed25519, keccak256};
    use commonware_cryptography_keccak::Keccak256;
    use commonware_parallel::Sequential;
    use commonware_utils::{NZDuration, NZU32, NZUsize, non_empty, ordered::Set};
    use std::time::Duration;

    type Scheme = <Ed25519Preset as SchemeBuilder>::Scheme;

    #[derive(Clone)]
    struct ReporterStub;

    impl Reporter for ReporterStub {
        type Activity = Activity<Scheme, keccak256::Digest>;

        fn report(&mut self, _: Self::Activity) -> Feedback {
            Feedback::Backoff
        }
    }

    #[test]
    fn submission_view_advances_without_a_new_finalized_block() {
        let epoch = Epoch::new(7);
        let presets: Vec<_> = (1..=4)
            .map(|seed| Ed25519Preset::new(ed25519::PrivateKey::from_seed(seed)))
            .collect();
        let names =
            Set::try_from(presets.iter().map(SchemeBuilder::name).collect::<Vec<_>>()).unwrap();
        let elector: RoundRobinElector<Scheme> = RoundRobin::<Keccak256>::default()
            .with_term(
                TermLength::new(NZU32!(16)),
                NZDuration!(Duration::from_secs(2)),
                ViewDelta::new(1),
            )
            .build(&names);
        let mut routes = Routes {
            chain_id: 1,
            genesis: B256::ZERO,
            height: 42,
            epoch: 7,
            view: 1,
            leader: 0,
            validators: vec![None; 4],
        };

        // A regular certificate stays in the term.
        let round = Round::new(epoch, View::new(3));
        routes.advance(epoch, round.view(), &elector);
        assert_eq!((routes.view, routes.leader), (3, 0));

        // Only the assembled certificate can move the route to the next term.
        let committee = Committee {
            chain_id: 1,
            epoch,
            members: commonware_utils::ordered::Map::from_parts(
                names.clone(),
                vec![None; names.len()],
            )
            .unwrap(),
        };
        let schemes: Vec<_> = presets
            .iter()
            .map(|p| p.build(&committee).unwrap())
            .collect();
        let votes: Vec<_> = schemes
            .iter()
            .map(|s| Nullify::sign::<keccak256::Digest>(s, round).unwrap())
            .collect();
        let certificate =
            Nullification::from_nullifies(&schemes[0], non_empty![@votes.iter()], &Sequential)
                .unwrap();
        let live = Arc::new(Mutex::new(Some(routes)));
        let (sender, mut receiver) = ring::channel(NZUsize!(2));
        let mut observer = Observer {
            application: ReporterStub,
            certificates: Some(sender),
            elector: elector.clone(),
            routes: Arc::downgrade(&live),
        };
        assert_eq!(
            observer.report(Activity::Nullify(votes[0].clone())),
            Feedback::Backoff
        );
        assert_eq!(live.lock().as_ref().unwrap().view, 3);
        assert!(receiver.try_recv().is_err());
        let expected = Certificate::<Scheme, keccak256::Digest>::Nullification(certificate.clone());
        assert_eq!(
            observer.report(Activity::Nullification(certificate)),
            Feedback::Backoff
        );
        assert_eq!(receiver.try_recv().unwrap(), expected.encode());
        assert!(receiver.try_recv().is_err());
        let mut routes = live.lock().take().unwrap();
        assert_eq!((routes.view, routes.leader), (17, 1));

        // Late certificates and activity for another roster cannot move this cursor.
        routes.advance(epoch, View::new(2), &elector);
        routes.advance(Epoch::new(6), View::new(100), &elector);
        routes.advance(Epoch::new(8), View::new(100), &elector);
        assert_eq!((routes.epoch, routes.view, routes.height), (7, 17, 42));
    }
}
