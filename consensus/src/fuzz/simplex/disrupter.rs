use super::{EPOCH, strategy::Strategy, types::Message};
use crate::{
    Viewable,
    simplex::{
        scheme::Scheme,
        types::{Certificate, Finalize, Notarize, Nullify, Proposal, Vote},
    },
    types::{Epoch, Participant, Round, View},
};
use commonware_codec::{Encode, Read, ReadExt};
use commonware_cryptography::sha256::Digest as Sha256Digest;
use commonware_macros::select;
use commonware_p2p::{Receiver, Recipients, Sender};
use commonware_runtime::{Clock, ContextCell, Handle, IoBuf, Spawner, spawn_cell};
use rand::{Rng, RngExt as _};
use rand_core::CryptoRng;
use std::{collections::VecDeque, time::Duration};

const TIMEOUT: Duration = Duration::from_millis(100);
const LATEST_PROPOSALS_MIN_LEN: u64 = 10;
const LATEST_PROPOSALS_MAX_LEN: usize = 100;

/// Byzantine actor that disrupts consensus by sending malformed/mutated messages.
pub struct Disrupter<
    E: Clock + Spawner + CryptoRng,
    S: Scheme<Sha256Digest>,
    St: Strategy + 'static,
> {
    context: ContextCell<E>,
    scheme: S,
    strategy: St,
    fault_offset: u64,
    last_vote_view: u64,
    last_finalized_view: u64,
    last_nullified_view: u64,
    last_notarized_view: u64,
    latest_proposals: VecDeque<Proposal<Sha256Digest>>,
}

impl<E: Clock + Spawner + CryptoRng, S: Scheme<Sha256Digest>, St: Strategy + 'static>
    Disrupter<E, S, St>
where
    <S::Certificate as Read>::Cfg: Default,
{
    pub fn new(mut context: E, scheme: S, strategy: St) -> Self {
        let fault_offset = context.next_u64();
        Self {
            last_vote_view: 0,
            last_finalized_view: 0,
            last_nullified_view: 0,
            last_notarized_view: 0,
            latest_proposals: VecDeque::new(),
            context: ContextCell::new(context),
            scheme,
            strategy,
            fault_offset,
        }
    }

    fn message(&mut self) -> Message {
        match (self.context.random::<u8>()) % 4 {
            0 => Message::Notarize,
            1 => Message::Finalize,
            2 => Message::Nullify,
            _ => Message::Random,
        }
    }

    fn prune_latest_proposals(&mut self) {
        let active_range_size = self
            .last_notarized_view
            .max(self.last_vote_view)
            .saturating_sub(self.last_finalized_view)
            .saturating_add(1);

        let keep_count = (active_range_size.max(LATEST_PROPOSALS_MIN_LEN))
            .min(LATEST_PROPOSALS_MAX_LEN as u64) as usize;

        while self.latest_proposals.len() > keep_count {
            self.latest_proposals.pop_front();
        }
    }

    fn current_view(&self) -> u64 {
        self.last_vote_view
            .max(self.last_notarized_view)
            .max(self.last_finalized_view)
            .max(self.last_nullified_view)
    }

    fn is_faulty_view(&self, view: u64) -> bool {
        let Some((faults, bound)) = self.strategy.fault_bounds() else {
            return true;
        };
        if bound == 0 {
            return false;
        }
        let faults = faults.min(bound);
        if faults == 0 {
            return false;
        }
        let round_fault = self.fault_offset.wrapping_add(view) % bound;
        round_fault < faults
    }

    fn get_proposal(&mut self) -> Proposal<Sha256Digest> {
        let proposals_len = self.latest_proposals.len();
        let payload_source = self
            .strategy
            .repeated_proposal_index(self.context.as_mut(), proposals_len)
            .and_then(|idx| self.latest_proposals.get(idx).cloned())
            .unwrap_or_else(|| {
                self.strategy.random_proposal(
                    self.context.as_mut(),
                    self.last_vote_view,
                    self.last_finalized_view,
                    self.last_notarized_view,
                    self.last_nullified_view,
                )
            });

        let view = self.strategy.random_view_for_proposal(
            self.context.as_mut(),
            self.last_vote_view,
            self.last_finalized_view,
            self.last_notarized_view,
            self.last_nullified_view,
        );

        let parent_view = self.strategy.random_parent_view(
            self.context.as_mut(),
            view,
            self.last_finalized_view,
            self.last_notarized_view,
            self.last_nullified_view,
        );

        let proposal = Proposal::new(
            Round::new(Epoch::new(EPOCH), View::new(view)),
            View::new(parent_view),
            payload_source.payload,
        );

        self.prune_latest_proposals();
        proposal
    }

    fn bytes(&mut self) -> Vec<u8> {
        let len = self.context.random::<u8>();
        let mut bytes = vec![0u8; len as usize];
        self.context.fill_bytes(&mut bytes);
        bytes
    }

    fn mutate_bytes(&mut self, input: &[u8]) -> Vec<u8> {
        if input.is_empty() {
            return vec![0];
        }

        let mut result = input.to_vec();
        let pos = self.context.random_range(0..result.len());

        match (self.context.random::<u8>()) % 5 {
            0 => result[pos] = result[pos].wrapping_add(1),
            1 => result[pos] = result[pos].wrapping_sub(1),
            2 => result[pos] ^= 0xFF,
            3 => result[pos] = 0,
            _ => result[pos] = 0xFF,
        }

        result
    }

    pub fn start(
        mut self,
        vote_network: (impl Sender<Name = S::Name>, impl Receiver<Name = S::Name>),
        certificate_network: (impl Sender<Name = S::Name>, impl Receiver<Name = S::Name>),
        resolver_network: (impl Sender<Name = S::Name>, impl Receiver<Name = S::Name>),
    ) -> Handle<()> {
        spawn_cell!(
            self.context,
            self.run(vote_network, certificate_network, resolver_network)
        )
    }

    async fn run(
        mut self,
        vote_network: (impl Sender<Name = S::Name>, impl Receiver<Name = S::Name>),
        certificate_network: (impl Sender<Name = S::Name>, impl Receiver<Name = S::Name>),
        resolver_network: (impl Sender<Name = S::Name>, impl Receiver<Name = S::Name>),
    ) {
        let (mut vote_sender, mut vote_receiver) = vote_network;
        let (mut cert_sender, mut cert_receiver) = certificate_network;
        let (mut resolver_sender, mut resolver_receiver) = resolver_network;

        loop {
            // Send disruptive messages across all channels
            match (self.context.random::<u8>()) % 7 {
                0 => self.send_random_vote(&mut vote_sender),
                1 => self.send_proposal(&mut vote_sender),
                2 => {
                    // Equivocation style: send multiple different proposals
                    self.send_proposal(&mut vote_sender);
                    self.send_proposal(&mut vote_sender);
                }
                3 => {
                    self.send_random_message(&mut cert_sender);
                }
                4 => {
                    self.send_random_message(&mut resolver_sender);
                }
                5 => {
                    // flood random victim
                    self.flood_victim(&mut vote_sender);
                }
                _ => {
                    // Send on multiple channels simultaneously
                    self.send_proposal(&mut vote_sender);
                    self.send_random_message(&mut cert_sender);
                    self.send_random_message(&mut resolver_sender);
                }
            }

            select! {
                result = vote_receiver.recv() => {
                    if let Ok((_, msg)) = result {
                        self.handle_vote(&mut vote_sender, msg.into());
                    }
                },
                result = cert_receiver.recv() => {
                    if let Ok((_, msg)) = result {
                        self.handle_certificate(&mut cert_sender, msg.into());
                    }
                },
                result = resolver_receiver.recv() => {
                    if let Ok((_, msg)) = result {
                        self.handle_resolver(&mut resolver_sender, msg.into());
                    }
                },
                _ = self.context.sleep(TIMEOUT) => {
                    self.send_random_vote(&mut vote_sender);
                    self.send_random_message(&mut cert_sender);
                    self.send_random_message(&mut resolver_sender);
                },
            }

            // Keep non-finalizing configurations from spinning at one simulated timestamp.
            self.context.sleep(TIMEOUT).await;
        }
    }

    fn handle_vote(&mut self, sender: &mut impl Sender, msg: Vec<u8>) {
        let msg = IoBuf::from(msg);
        let Ok(vote) = Vote::<S, Sha256Digest>::read(&mut msg.clone()) else {
            return;
        };

        // Update the state for effective fuzzing
        self.last_vote_view = self.last_vote_view.max(vote.view().get());
        if let Vote::Notarize(notarize) = &vote {
            self.latest_proposals.push_back(notarize.proposal.clone());
        }

        if !self.is_faulty_view(self.last_vote_view) {
            return;
        }

        // Optionally send mutated vote
        if self.context.random_bool(0.5) {
            let mutated = self.mutate_bytes(msg.as_ref());
            let _ = sender.send(Recipients::All, mutated, true);
        }
        match vote {
            Vote::Notarize(notarize) => {
                let proposal = self.strategy.mutate_proposal(
                    self.context.as_mut(),
                    &notarize.proposal,
                    self.last_vote_view,
                    self.last_finalized_view,
                    self.last_notarized_view,
                    self.last_nullified_view,
                );
                if let Some(v) = Notarize::sign(&self.scheme, proposal) {
                    let msg = Vote::<S, Sha256Digest>::Notarize(v).encode();
                    let _ = sender.send(Recipients::All, msg, true);
                }
            }
            Vote::Finalize(finalize) => {
                let proposal = self.strategy.mutate_proposal(
                    self.context.as_mut(),
                    &finalize.proposal,
                    self.last_vote_view,
                    self.last_finalized_view,
                    self.last_notarized_view,
                    self.last_nullified_view,
                );
                if let Some(v) = Finalize::sign(&self.scheme, proposal) {
                    let msg = Vote::<S, Sha256Digest>::Finalize(v).encode();
                    let _ = sender.send(Recipients::All, msg, true);
                }
            }
            Vote::Nullify(_) => {
                let v = self.strategy.mutate_nullify_view(
                    self.context.as_mut(),
                    self.last_vote_view,
                    self.last_finalized_view,
                    self.last_notarized_view,
                    self.last_nullified_view,
                );
                let round = Round::new(Epoch::new(EPOCH), View::new(v));
                if let Some(v) = Nullify::<S>::sign::<Sha256Digest>(&self.scheme, round) {
                    let msg = Vote::<S, Sha256Digest>::Nullify(v).encode();
                    let _ = sender.send(Recipients::All, msg, true);
                }
            }
        }
    }

    fn handle_certificate(&mut self, sender: &mut impl Sender, msg: Vec<u8>) {
        let msg = IoBuf::from(msg);
        let cfg = self.scheme.certificate_codec_config();
        let Ok(cert) = Certificate::<S, Sha256Digest>::read_cfg(&mut msg.clone(), &cfg) else {
            return;
        };

        let view = match cert {
            Certificate::Notarization(n) => {
                let view = n.view().get();
                self.last_notarized_view = self.last_notarized_view.max(view);
                view
            }
            Certificate::Nullification(n) => {
                let view = n.view().get();
                self.last_nullified_view = self.last_nullified_view.max(view);
                view
            }
            Certificate::Finalization(f) => {
                let view = f.view().get();
                self.last_finalized_view = self.last_finalized_view.max(view);
                view
            }
        };

        if !self.is_faulty_view(view) {
            return;
        }

        // Optionally send mutated certificate
        if self.context.random_bool(0.5) {
            let cert = self
                .strategy
                .mutate_certificate_bytes(self.context.as_mut(), msg.as_ref());
            let _ = sender.send(Recipients::All, cert, true);
        }
    }

    fn handle_resolver(&mut self, sender: &mut impl Sender, msg: Vec<u8>) {
        if !self.is_faulty_view(self.current_view()) {
            return;
        }
        // Optionally send malformed resolver data
        if self.context.random_bool(0.5) {
            let mutated = self
                .strategy
                .mutate_resolver_bytes(self.context.as_mut(), &msg);
            let _ = sender.send(Recipients::All, IoBuf::from(mutated), true);
        }
    }

    fn flood_victim(&mut self, sender: &mut impl Sender<Name = S::Name>) {
        if !self.is_faulty_view(self.current_view()) {
            return;
        }
        let Some(me) = self.scheme.me().map(|m| m.index()) else {
            return;
        };

        let participants: Vec<_> = self
            .scheme
            .participants()
            .iter()
            .enumerate()
            .filter(|(idx, _)| Participant::from_usize(*idx) != me)
            .map(|(_, name)| name.clone())
            .collect();

        if participants.is_empty() {
            return;
        }

        let idx = self.context.random_range(0..participants.len());
        let victim = participants[idx].clone();

        // Send 10 messages to victim
        for _ in 0..10 {
            let proposal = self.get_proposal();
            let proposal = self.strategy.mutate_proposal(
                self.context.as_mut(),
                &proposal,
                self.last_vote_view,
                self.last_finalized_view,
                self.last_notarized_view,
                self.last_nullified_view,
            );
            if let Some(vote) = Notarize::sign(&self.scheme, proposal) {
                let msg = Vote::<S, Sha256Digest>::Notarize(vote).encode();
                let _ = sender.send(Recipients::One(victim.clone()), msg, true);
            }
        }
    }

    fn send_proposal(&mut self, sender: &mut impl Sender) {
        if !self.is_faulty_view(self.current_view()) {
            return;
        }
        let proposal = self.get_proposal();
        let proposal = self.strategy.mutate_proposal(
            self.context.as_mut(),
            &proposal,
            self.last_vote_view,
            self.last_finalized_view,
            self.last_notarized_view,
            self.last_nullified_view,
        );
        if let Some(vote) = Notarize::sign(&self.scheme, proposal) {
            let msg = Vote::<S, Sha256Digest>::Notarize(vote).encode();
            let _ = sender.send(Recipients::All, msg, true);
        }
    }

    fn send_random_message(&mut self, sender: &mut impl Sender) {
        if !self.is_faulty_view(self.current_view()) {
            return;
        }
        let cert = self.bytes();
        let _ = sender.send(Recipients::All, IoBuf::from(cert), true);
    }

    fn send_random_vote(&mut self, sender: &mut impl Sender<Name = S::Name>) {
        self.send_random_vote_to(sender, Recipients::All);
    }

    fn send_random_vote_to(
        &mut self,
        sender: &mut impl Sender<Name = S::Name>,
        recipients: Recipients<S::Name>,
    ) {
        if !self.is_faulty_view(self.current_view()) {
            return;
        }
        let proposal = self.get_proposal();

        match self.message() {
            Message::Notarize => {
                let proposal = self.strategy.mutate_proposal(
                    self.context.as_mut(),
                    &proposal,
                    self.last_vote_view,
                    self.last_finalized_view,
                    self.last_notarized_view,
                    self.last_nullified_view,
                );
                if let Some(vote) = Notarize::sign(&self.scheme, proposal) {
                    let msg = Vote::<S, Sha256Digest>::Notarize(vote).encode();
                    let _ = sender.send(recipients, msg, true);
                }
            }
            Message::Finalize => {
                let proposal = self.strategy.mutate_proposal(
                    self.context.as_mut(),
                    &proposal,
                    self.last_vote_view,
                    self.last_finalized_view,
                    self.last_notarized_view,
                    self.last_nullified_view,
                );
                if let Some(vote) = Finalize::sign(&self.scheme, proposal) {
                    let msg = Vote::<S, Sha256Digest>::Finalize(vote).encode();
                    let _ = sender.send(recipients, msg, true);
                }
            }
            Message::Nullify => {
                let view = self.strategy.mutate_nullify_view(
                    self.context.as_mut(),
                    self.last_vote_view,
                    self.last_finalized_view,
                    self.last_notarized_view,
                    self.last_nullified_view,
                );
                let round = Round::new(Epoch::new(EPOCH), View::new(view));
                if let Some(vote) = Nullify::<S>::sign::<Sha256Digest>(&self.scheme, round) {
                    let msg = Vote::<S, Sha256Digest>::Nullify(vote).encode();
                    let _ = sender.send(recipients, msg, true);
                }
            }
            Message::Random => {
                let bytes = self.bytes();
                let _ = sender.send(recipients, bytes, true);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            NAMESPACE,
            strategy::{AnyScope, Strategy},
        },
        Disrupter,
    };
    use crate::{
        simplex::{
            scheme::ed25519,
            types::{Proposal, Vote},
        },
        types::Attributable as _,
    };
    use commonware_actor::{Feedback, Unreliable};
    use commonware_codec::{DecodeExt as _, Encode as _};
    use commonware_cryptography::{
        certificate::Roster as _, ed25519::PublicKey, sha256::Digest as Sha256Digest,
    };
    use commonware_p2p::{CheckedSender, LimitedSender, Recipients};
    use commonware_parallel::Sequential;
    use commonware_runtime::{IoBufs, Runner as _, deterministic};
    use commonware_utils::{sync::Mutex, test_rng};
    use rand::Rng;
    use std::{sync::Arc, time::SystemTime};

    const PARTICIPANTS: u32 = 4;

    type TestScheme = ed25519::Scheme<PublicKey>;
    type Sent = Arc<Mutex<Vec<(Recipients<PublicKey>, Vec<u8>)>>>;

    /// Delegates to [`AnyScope`] and records every proposal `mutate_proposal` returns.
    #[derive(Clone, Default)]
    struct Recording {
        mutated: Arc<Mutex<Vec<Proposal<Sha256Digest>>>>,
    }

    impl Strategy for Recording {
        fn random_proposal(
            &self,
            rng: &mut impl Rng,
            last_vote_view: u64,
            last_finalized_view: u64,
            last_notarized_view: u64,
            last_nullified_view: u64,
        ) -> Proposal<Sha256Digest> {
            AnyScope.random_proposal(
                rng,
                last_vote_view,
                last_finalized_view,
                last_notarized_view,
                last_nullified_view,
            )
        }

        fn mutate_proposal(
            &self,
            rng: &mut impl Rng,
            proposal: &Proposal<Sha256Digest>,
            last_vote_view: u64,
            last_finalized_view: u64,
            last_notarized_view: u64,
            last_nullified_view: u64,
        ) -> Proposal<Sha256Digest> {
            let mutated = AnyScope.mutate_proposal(
                rng,
                proposal,
                last_vote_view,
                last_finalized_view,
                last_notarized_view,
                last_nullified_view,
            );
            self.mutated.lock().push(mutated.clone());
            mutated
        }

        fn mutate_nullify_view(
            &self,
            rng: &mut impl Rng,
            last_vote: u64,
            last_finalized_view: u64,
            last_notarized_view: u64,
            last_nullified_view: u64,
        ) -> u64 {
            AnyScope.mutate_nullify_view(
                rng,
                last_vote,
                last_finalized_view,
                last_notarized_view,
                last_nullified_view,
            )
        }

        fn random_view_for_proposal(
            &self,
            rng: &mut impl Rng,
            last_vote_view: u64,
            last_finalized_view: u64,
            last_notarized_view: u64,
            last_nullified_view: u64,
        ) -> u64 {
            AnyScope.random_view_for_proposal(
                rng,
                last_vote_view,
                last_finalized_view,
                last_notarized_view,
                last_nullified_view,
            )
        }

        fn random_parent_view(
            &self,
            rng: &mut impl Rng,
            last_vote_view: u64,
            last_finalized_view: u64,
            last_notarized_view: u64,
            last_nullified_view: u64,
        ) -> u64 {
            AnyScope.random_parent_view(
                rng,
                last_vote_view,
                last_finalized_view,
                last_notarized_view,
                last_nullified_view,
            )
        }

        fn random_payload(&self, rng: &mut impl Rng) -> Sha256Digest {
            AnyScope.random_payload(rng)
        }

        fn mutate_certificate_bytes(&self, rng: &mut impl Rng, cert: &[u8]) -> Vec<u8> {
            AnyScope.mutate_certificate_bytes(rng, cert)
        }

        fn mutate_resolver_bytes(&self, rng: &mut impl Rng, msg: &[u8]) -> Vec<u8> {
            AnyScope.mutate_resolver_bytes(rng, msg)
        }

        fn repeated_proposal_index(
            &self,
            rng: &mut impl Rng,
            proposals_len: usize,
        ) -> Option<usize> {
            AnyScope.repeated_proposal_index(rng, proposals_len)
        }

        fn fault_bounds(&self) -> Option<(u64, u64)> {
            AnyScope.fault_bounds()
        }
    }

    /// A sender that records every message with its recipients.
    #[derive(Clone, Default)]
    struct RecordingSender {
        sent: Sent,
    }

    struct RecordingCheck {
        recipients: Recipients<PublicKey>,
        sent: Sent,
    }

    impl LimitedSender for RecordingSender {
        type Name = PublicKey;
        type Checked<'a> = RecordingCheck;

        fn check(
            &mut self,
            recipients: Recipients<Self::Name>,
        ) -> Result<Self::Checked<'_>, SystemTime> {
            Ok(RecordingCheck {
                recipients,
                sent: Arc::clone(&self.sent),
            })
        }
    }

    impl CheckedSender for RecordingCheck {
        type Name = PublicKey;

        fn recipients(&self) -> Vec<Self::Name> {
            Vec::new()
        }

        fn send(self, message: impl Into<IoBufs> + Send, _: bool) -> Unreliable<Feedback> {
            let message = message.into().coalesce().as_ref().to_vec();
            self.sent.lock().push((self.recipients, message));
            Unreliable::Outcome(Feedback::Ok)
        }
    }

    /// Runs `send` on a disrupter that signs as participant 0 and checks each recorded message
    /// against the honest receiver's view of the vote channel. Returns the recipients of every
    /// message.
    fn check_notarize_messages(
        send: impl FnOnce(
            &mut Disrupter<deterministic::Context, TestScheme, Recording>,
            &mut RecordingSender,
        ),
    ) -> Vec<Recipients<PublicKey>> {
        deterministic::Runner::default().start(|mut context| async move {
            let fixture = ed25519::fixture(&mut context, NAMESPACE, PARTICIPANTS);
            let me = fixture.schemes[0]
                .me()
                .expect("participant 0 signs")
                .index();
            let strategy = Recording::default();
            let mut disrupter =
                Disrupter::new(context, fixture.schemes[0].clone(), strategy.clone());
            let mut sender = RecordingSender::default();
            send(&mut disrupter, &mut sender);

            let sent = sender.sent.lock().clone();
            let mutated = strategy.mutated.lock().clone();
            assert!(!sent.is_empty(), "the disrupter sent no message");
            assert_eq!(
                sent.len(),
                mutated.len(),
                "every mutated proposal is sent once"
            );

            let mut rng = test_rng();
            let mut recipients = Vec::with_capacity(sent.len());
            for ((to, message), proposal) in sent.into_iter().zip(mutated) {
                assert!(
                    Vote::<TestScheme, Sha256Digest>::decode(proposal.encode()).is_err(),
                    "a bare proposal decodes as a vote"
                );
                let vote = Vote::<TestScheme, Sha256Digest>::decode(message)
                    .expect("the message decodes as a vote");
                let Vote::Notarize(notarize) = vote else {
                    panic!("the message is not a notarize vote");
                };
                assert_eq!(notarize.proposal, proposal);
                assert_eq!(notarize.signer(), me);
                assert!(notarize.verify(&mut rng, &fixture.verifier, &Sequential));
                recipients.push(to);
            }
            recipients
        })
    }

    #[test]
    fn send_proposal_sends_signed_notarize() {
        let recipients =
            check_notarize_messages(|disrupter, sender| disrupter.send_proposal(sender));
        assert!(recipients.iter().all(|to| matches!(to, Recipients::All)));
    }

    #[test]
    fn flood_victim_sends_signed_notarize() {
        let recipients =
            check_notarize_messages(|disrupter, sender| disrupter.flood_victim(sender));
        let Recipients::One(victim) = &recipients[0] else {
            panic!("the flood targets one victim");
        };
        assert!(
            recipients
                .iter()
                .all(|to| matches!(to, Recipients::One(peer) if peer == victim))
        );
    }
}
