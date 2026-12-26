//! Glue that runs the claims under a fuzzer. It is not extracted, and needs the review of a test.
//!
//! [`check`] runs the claims of one input on a hash, through the same entry points that Lean
//! proves. The hashes are [`Rendered`], which has no collisions, [`Constant`], where every two
//! terms collide, and [`Blake3Rendered`], production's BLAKE3 over the rendering. [`honest`]
//! builds the inputs of every claim from an honest handshake, so that the claims about single
//! steps also run on messages that verify. [`run_production`] and [`run_symbolic`] run
//! production's public steps and the hashed instance on one [`Scenario`], to check that both
//! accept and reject the same messages for the same reason.

use super::{
    super::{
        Context as Ctx, Error, Version, dial_end, dial_start, listen_end, listen_start, protocol,
    },
    claims::{
        self,
        attacker::{Action, Dial, Listen, Recipe, Schedule, SynAckRecipe, SynRecipe},
        inputs,
    },
    environment::{
        harness::{names, public_context},
        model::{
            instance::{Draw, Hashed, Keyed, Native, Signer},
            public::Draws,
            symbolic::{self, Term},
        },
        rules::{self, Context, Rejection, Syn, Window},
    },
};
use crate::{Hasher as _, Signer as _, blake3::Blake3, ed25519, formal_hash::Hash};
use commonware_utils::test_rng;

/// Append to `out` an encoding of `term` that no other term shares: a tag, then each field, a
/// number in eight little-endian bytes.
fn render(term: &Term, out: &mut Vec<u8>) {
    let number = |out: &mut Vec<u8>, tag: u8, n: u64| {
        out.push(tag);
        out.extend_from_slice(&n.to_le_bytes());
    };
    match term {
        Term::Name(n) => number(out, 0, *n),
        Term::Version(v) => number(out, 1, u64::from(*v)),
        Term::Label(l) => number(out, 2, u64::from(*l)),
        Term::Time(t) => number(out, 3, *t),
        Term::Fresh(n) => number(out, 4, *n as u64),
        Term::Key(p) => number(out, 5, *p),
        Term::Identity(key) => {
            out.push(6);
            render(key, out);
        }
        Term::Signature(key, message) => {
            out.push(7);
            render(key, out);
            render(message, out);
        }
        Term::Ephemeral(n, raw) => {
            number(out, 8, *n as u64);
            out.extend_from_slice(&raw.to_le_bytes());
        }
        Term::LowOrder(raw) => number(out, 9, *raw),
        Term::Shared(a, b) => {
            number(out, 10, *a as u64);
            out.extend_from_slice(&(*b as u64).to_le_bytes());
        }
        Term::Exchange(n, point) => {
            number(out, 11, *n as u64);
            render(point, out);
        }
        Term::Commit(transcript, packet) => {
            out.push(12);
            render(transcript, out);
            render(packet, out);
        }
        Term::Code(transcript, label) => {
            out.push(13);
            render(transcript, out);
            render(label, out);
        }
    }
}

/// A hash whose digest is the term's rendering, so it has no collisions.
pub(crate) struct Rendered;

impl Hash<Term> for Rendered {
    type Digest = Vec<u8>;

    fn hash(&self, input: &Term) -> Vec<u8> {
        let mut out = Vec::new();
        render(input, &mut out);
        out
    }
}

/// A hash that maps every term to one digest, so any two different terms collide.
pub(crate) struct Constant;

impl Hash<Term> for Constant {
    type Digest = Vec<u8>;

    fn hash(&self, _input: &Term) -> Vec<u8> {
        vec![0]
    }
}

/// Production's BLAKE3 of the term's rendering.
pub(crate) struct Blake3Rendered;

impl Hash<Term> for Blake3Rendered {
    type Digest = Vec<u8>;

    fn hash(&self, input: &Term) -> Vec<u8> {
        Blake3::hash(&[&Rendered.hash(input)]).as_ref().to_vec()
    }
}

/// The input of one or more claims: one variant per input struct.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub enum Claim {
    /// `listen_draws_after_verifying` and `listen_accepts_only`.
    Listen(inputs::Listen),
    /// `listener_rejects_other_version`.
    Handshake(inputs::Handshake),
    /// `handshake_completes`.
    HandshakeCompletes(inputs::HandshakeCompletes),
    /// `dial_accepts_only`, `dial_start_matches_rules`, and `dial_end_matches_rules`.
    Dial(inputs::Dial),
    /// `listen_end_matches_rules`.
    ListenEnd(inputs::ListenEnd),
    /// `dialer_signature_binds`.
    DialerSignatureBinds(inputs::DialerSignatureBinds),
    /// `listener_signature_binds`.
    ListenerSignatureBinds(inputs::ListenerSignatureBinds),
    /// `roles_sign_different_transcripts`.
    RolesSignDifferentTranscripts(inputs::RolesSignDifferentTranscripts),
    /// `handshake_reachable`.
    HandshakeReachable(inputs::HandshakeReachable),
    /// `dialer_authentication`, `listener_authentication` and `listener_key_confirmation`.
    AtTime(inputs::AtTime),
    /// `dialer_secrecy` and `listener_secrecy`.
    Secrecy(inputs::Secrecy),
    /// `injective_agreement`.
    InjectiveAgreement(inputs::InjectiveAgreement),
    /// `erasure`.
    Erasure(inputs::Erasure),
    /// `dialer_rejects_other_version`.
    DialerRejectsOtherVersion(inputs::DialerRejectsOtherVersion),
    /// `steps_reject_low_order`.
    StepsRejectLowOrder(inputs::StepsRejectLowOrder<Vec<u8>>),
    /// `listener_rejects_reencoded_key`.
    ListenerRejectsReencodedKey(inputs::ListenerRejectsReencodedKey),
}

/// Whether every claim of `claim` returns `true` on `hash`.
pub fn check<H: Hash<Term, Digest = Vec<u8>>>(hash: &H, claim: &Claim) -> bool {
    match claim {
        Claim::Listen(input) => {
            claims::listen_draws_after_verifying(input)
                && claims::listen_accepts_only(input)
                && claims::listen_start_matches_rules(input)
        }
        Claim::Handshake(input) => claims::listener_rejects_other_version(hash, &Native, input),
        Claim::HandshakeCompletes(input) => claims::handshake_completes(hash, input),
        Claim::Dial(input) => {
            claims::dial_accepts_only(input)
                && claims::dial_start_matches_rules(&input.dialer)
                && claims::dial_end_matches_rules(input)
        }
        Claim::ListenEnd(input) => claims::listen_end_matches_rules(input),
        Claim::DialerSignatureBinds(input) => claims::dialer_signature_binds(hash, &Native, input),
        Claim::ListenerSignatureBinds(input) => {
            claims::listener_signature_binds(hash, &Native, input)
        }
        Claim::RolesSignDifferentTranscripts(input) => {
            claims::roles_sign_different_transcripts(hash, &Native, input)
        }
        Claim::HandshakeReachable(input) => claims::handshake_reachable(input),
        Claim::AtTime(input) => {
            claims::dialer_authentication(input)
                && claims::listener_authentication(input)
                && claims::listener_key_confirmation(input)
        }
        Claim::Secrecy(input) => claims::dialer_secrecy(input) && claims::listener_secrecy(input),
        Claim::InjectiveAgreement(input) => claims::injective_agreement(input),
        Claim::Erasure(input) => claims::erasure(input),
        Claim::DialerRejectsOtherVersion(input) => {
            claims::dialer_rejects_other_version(hash, &Native, input)
        }
        Claim::StepsRejectLowOrder(input) => claims::steps_reject_low_order(hash, input),
        Claim::ListenerRejectsReencodedKey(input) => {
            claims::listener_rejects_reencoded_key(hash, &Native, input)
        }
    }
}

/// Whether every claim of `claim` returns `true` on each of [`Rendered`], [`Constant`] and
/// [`Blake3Rendered`].
pub fn check_all(claim: &Claim) -> bool {
    check(&Rendered, claim) && check(&Constant, claim) && check(&Blake3Rendered, claim)
}

/// A copy of `window`.
pub(crate) const fn copy_window(window: &Window) -> Window {
    Window {
        start: window.start,
        end: window.end,
    }
}

/// A copy of a `Syn`.
pub(crate) fn copy_syn(msg: &Syn<Term, Term>) -> Syn<Term, Term> {
    Syn {
        time_ms: msg.time_ms,
        epk: msg.epk.clone(),
        sig: msg.sig.clone(),
    }
}

/// A copy of `handshake`, with the version `early`.
pub(crate) const fn with_version(handshake: &inputs::Handshake, early: bool) -> inputs::Handshake {
    inputs::Handshake {
        namespace: handshake.namespace,
        early,
        dialer: handshake.dialer,
        listener: handshake.listener,
        dialer_now: handshake.dialer_now,
        dialer_window: copy_window(&handshake.dialer_window),
        dialer_secret: handshake.dialer_secret,
        listener_now: handshake.listener_now,
        listener_window: copy_window(&handshake.listener_window),
        listener_secret: handshake.listener_secret,
    }
}

/// The input of `handshake_completes` for `handshake`: both peers start from its namespace and
/// version.
pub(crate) fn completes(handshake: &inputs::Handshake) -> inputs::HandshakeCompletes {
    inputs::HandshakeCompletes {
        transcript: symbolic::start(handshake.namespace, handshake.early),
        early: handshake.early,
        dialer: handshake.dialer,
        listener: handshake.listener,
        dialer_now: handshake.dialer_now,
        dialer_window: copy_window(&handshake.dialer_window),
        dialer_secret: handshake.dialer_secret,
        listener_now: handshake.listener_now,
        listener_window: copy_window(&handshake.listener_window),
        listener_secret: handshake.listener_secret,
    }
}

/// The schedule of `handshake` run honestly: the dialer dials, the listener answers, the dialer
/// finishes and the listener finishes.
pub(crate) fn honest_schedule(handshake: &inputs::Handshake) -> Schedule {
    vec![
        Action::Dial(Dial {
            dialer: handshake.dialer,
            listener: handshake.listener,
            namespace: handshake.namespace,
            early: handshake.early,
            now: handshake.dialer_now,
            start: handshake.dialer_window.start,
            end: handshake.dialer_window.end,
        }),
        Action::Listen(Listen {
            listener: handshake.listener,
            dialer: handshake.dialer,
            namespace: handshake.namespace,
            early: handshake.early,
            now: handshake.listener_now,
            start: handshake.listener_window.start,
            end: handshake.listener_window.end,
            syn: SynRecipe {
                time_ms: handshake.dialer_now,
                epk: Recipe::Known(0),
                sig: Recipe::Known(1),
            },
        }),
        Action::FinishDial {
            session: 0,
            syn_ack: SynAckRecipe {
                time_ms: handshake.listener_now,
                epk: Recipe::Known(2),
                sig: Recipe::Known(3),
                confirmation: Recipe::Known(4),
            },
        },
        Action::FinishListen {
            session: 1,
            ack: Recipe::Known(5),
        },
    ]
}

/// The inputs of every claim, built from the honest messages of `handshake` on the hashed instance
/// over `hash`, so that the claims about single steps run on messages that verify.
pub fn honest<H: Hash<Term, Digest = Vec<u8>>>(
    hash: &H,
    handshake: &inputs::Handshake,
) -> Vec<Claim> {
    let early = handshake.early;
    let hashed = Hashed { hash };
    let dialer = Signer(handshake.dialer);
    let listener = Signer(handshake.listener);
    let (secret, kept, syn) = rules::dial_start(
        &Native,
        &Native,
        Context {
            early,
            transcript: symbolic::start(handshake.namespace, early),
            now: handshake.dialer_now,
            window: &handshake.dialer_window,
            signer: &dialer,
            peer: &Keyed {
                hash,
                identity: symbolic::identity(handshake.listener),
            },
        },
        Draw(handshake.dialer_secret),
    );
    let listen = || inputs::ListenStep {
        early,
        transcript: symbolic::start(handshake.namespace, early),
        now: handshake.listener_now,
        window: copy_window(&handshake.listener_window),
        signer: Signer(listener.0),
        fresh: handshake.listener_secret,
    };
    let dialer_run = |early| inputs::DialerRun {
        namespace: handshake.namespace,
        early,
        now: handshake.dialer_now,
        dialer: handshake.dialer,
        listener: symbolic::identity(handshake.listener),
        secret: handshake.dialer_secret,
    };
    let listener_run = |msg: &Syn<Term, Term>| inputs::ListenerRun {
        namespace: handshake.namespace,
        early,
        now: handshake.listener_now,
        window: copy_window(&handshake.listener_window),
        listener: handshake.listener,
        dialer: symbolic::identity(handshake.dialer),
        secret: handshake.listener_secret,
        msg: copy_syn(msg),
    };
    let mut out = vec![
        Claim::Handshake(with_version(handshake, early)),
        Claim::HandshakeCompletes(completes(handshake)),
        Claim::DialerSignatureBinds(inputs::DialerSignatureBinds {
            a: dialer_run(early),
            b: dialer_run(!early),
        }),
        Claim::ListenerSignatureBinds(inputs::ListenerSignatureBinds {
            a: listener_run(&syn),
            b: listener_run(&syn),
        }),
        Claim::RolesSignDifferentTranscripts(inputs::RolesSignDifferentTranscripts {
            a: dialer_run(early),
            b: listener_run(&syn),
        }),
        Claim::DialerRejectsOtherVersion(inputs::DialerRejectsOtherVersion {
            run: with_version(handshake, early),
            msg: copy_syn(&syn),
        }),
        Claim::ListenerRejectsReencodedKey(inputs::ListenerRejectsReencodedKey {
            run: with_version(handshake, early),
            epk: Term::Ephemeral(handshake.dialer_secret, 1),
        }),
        Claim::HandshakeReachable(inputs::HandshakeReachable {
            namespace: handshake.namespace,
            early,
            dialer: handshake.dialer,
            listener: handshake.listener,
            dialer_now: handshake.dialer_now,
            dialer_start: handshake.dialer_window.start,
            dialer_end: handshake.dialer_window.end,
            listener_now: handshake.listener_now,
            listener_start: handshake.listener_window.start,
            listener_end: handshake.listener_window.end,
        }),
    ];
    for time in 0..4 {
        out.push(Claim::AtTime(inputs::AtTime {
            schedule: honest_schedule(handshake),
            time,
        }));
        out.push(Claim::Secrecy(inputs::Secrecy {
            schedule: honest_schedule(handshake),
            time,
            recipe: Recipe::Signed(Box::new(Recipe::Known(time))),
        }));
        out.push(Claim::InjectiveAgreement(inputs::InjectiveAgreement {
            schedule: honest_schedule(handshake),
            first: 2,
            second: time,
        }));
        out.push(Claim::Erasure(inputs::Erasure {
            schedule: honest_schedule(handshake),
            dialed: 2,
            answered: 3,
            recipe: Recipe::Known(time),
        }));
    }
    if let Ok((_, syn_ack)) = rules::listen_start(
        &Native,
        &Native,
        &hashed,
        Context {
            early,
            transcript: symbolic::start(handshake.namespace, early),
            now: handshake.listener_now,
            window: &handshake.listener_window,
            signer: &listener,
            peer: &Keyed {
                hash,
                identity: symbolic::identity(handshake.dialer),
            },
        },
        Draw(handshake.listener_secret),
        &syn,
    ) {
        out.push(Claim::StepsRejectLowOrder(inputs::StepsRejectLowOrder {
            listen: listen(),
            peer: symbolic::identity(handshake.dialer),
            syn: copy_syn(&syn),
            secret,
            kept,
            syn_ack,
        }));
    }
    out.extend(honest_public(handshake));
    out
}

/// The inputs of the claims about production's public steps, built from the honest messages of
/// `handshake` in production, with the low bytes of the participants as their identities.
pub(crate) fn honest_public(handshake: &inputs::Handshake) -> Vec<Claim> {
    let peer = |local: u64, remote: u64, now: u64, window: &Window, secret: usize| inputs::Peer {
        namespace: handshake.namespace.to_le_bytes().to_vec(),
        now,
        start: window.start,
        end: window.end,
        version: version(handshake.early),
        local: local as u8,
        remote: remote as u8,
        local_name: Vec::new(),
        peer_name: Vec::new(),
        secret: [secret as u8; 32],
    };
    let dialer = || {
        peer(
            handshake.dialer,
            handshake.listener,
            handshake.dialer_now,
            &handshake.dialer_window,
            handshake.dialer_secret,
        )
    };
    let listener = peer(
        handshake.listener,
        handshake.dialer,
        handshake.listener_now,
        &handshake.listener_window,
        handshake.listener_secret,
    );
    let d = dialer();
    let (_, syn) = protocol::dial_start(Draws::new(d.secret), public_context(&d), names(&d));
    let (time_ms, epk, sig) = syn.into_parts();
    let syn_fields = inputs::SynFields {
        time_ms,
        epk: epk.clone(),
        sig,
    };
    let syn = protocol::Syn::new(time_ms, epk, sig);
    let mut out = Vec::new();
    if let Ok((_, syn_ack)) = protocol::listen_start(
        Draws::new(listener.secret),
        public_context(&listener),
        names(&listener),
        syn,
    ) {
        let (time_ms, epk, sig, confirmation) = syn_ack.into_parts();
        out.push(Claim::Dial(inputs::Dial {
            dialer: dialer(),
            msg: inputs::SynAckFields {
                time_ms,
                epk,
                sig,
                confirmation,
            },
        }));
    }
    out.push(Claim::Listen(inputs::Listen {
        listener,
        msg: syn_fields,
    }));
    out
}

/// What a step did: accepted, or rejected for a reason.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) enum Outcome {
    Accepted,
    Timestamp,
    Signature,
    Ephemeral,
    Confirmation,
}

/// The outcome of production's error.
pub(crate) const fn production(error: &Error) -> Outcome {
    match error {
        Error::InvalidTimestamp(..) => Outcome::Timestamp,
        Error::InvalidSignature => Outcome::Signature,
        Error::InvalidEphemeralKey => Outcome::Ephemeral,
        Error::InvalidConfirmation => Outcome::Confirmation,
    }
}

/// The outcome of a step's rejection.
pub(crate) const fn symbolic(rejection: &Rejection) -> Outcome {
    match rejection {
        Rejection::Timestamp => Outcome::Timestamp,
        Rejection::Signature => Outcome::Signature,
        Rejection::Ephemeral => Outcome::Ephemeral,
        Rejection::Confirmation => Outcome::Confirmation,
    }
}

/// One handshake attempt between participants `dialer` and `listener`, each expecting a peer.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct Scenario {
    pub(crate) dialer_namespace: u8,
    pub(crate) listener_namespace: u8,
    pub(crate) dialer_v1: bool,
    pub(crate) listener_v1: bool,
    pub(crate) dialer: u64,
    pub(crate) listener: u64,
    pub(crate) dialer_expects: u64,
    pub(crate) listener_expects: u64,
    pub(crate) dialer_now: u64,
    pub(crate) dialer_window: (u64, u64),
    pub(crate) listener_now: u64,
    pub(crate) listener_window: (u64, u64),
}

/// The identity key of a participant in production.
pub(crate) fn key(participant: u64) -> ed25519::PrivateKey {
    ed25519::PrivateKey::from_seed(participant)
}

/// Production's version of a flag.
pub(crate) const fn version(v1: bool) -> Version {
    if v1 { Version::V1 } else { Version::V0 }
}

/// The outcome of each step that runs, in production.
pub fn run_production(s: &Scenario) -> Vec<Outcome> {
    let mut rng = test_rng();
    let mut outcomes = Vec::new();
    let (state, syn) = dial_start(
        &mut rng,
        Ctx::<_, _, super::super::X25519, crate::Blake3>::new(
            &[s.dialer_namespace],
            s.dialer_now,
            s.dialer_window.0..s.dialer_window.1,
            key(s.dialer),
            key(s.dialer_expects).public_key(),
            version(s.dialer_v1),
        ),
        protocol::Names::new(&[], &[]),
    );
    let (listen_state, syn_ack) = match listen_start(
        &mut rng,
        Ctx::<_, _, super::super::X25519, crate::Blake3>::new(
            &[s.listener_namespace],
            s.listener_now,
            s.listener_window.0..s.listener_window.1,
            key(s.listener),
            key(s.listener_expects).public_key(),
            version(s.listener_v1),
        ),
        protocol::Names::new(&[], &[]),
        syn,
    ) {
        Ok(answer) => answer,
        Err(e) => {
            outcomes.push(production(&e));
            return outcomes;
        }
    };
    outcomes.push(Outcome::Accepted);
    let ack = match dial_end(state, syn_ack) {
        Ok((ack, _)) => ack,
        Err(e) => {
            outcomes.push(production(&e));
            return outcomes;
        }
    };
    outcomes.push(Outcome::Accepted);
    outcomes.push(match listen_end(listen_state, ack) {
        Ok(_) => Outcome::Accepted,
        Err(e) => production(&e),
    });
    outcomes
}

/// The outcome of each step that runs, on the hashed instance with a hash without collisions.
pub fn run_symbolic(s: &Scenario) -> Vec<Outcome> {
    let mut outcomes = Vec::new();
    let hash = &Rendered;
    let hashed = Hashed { hash };
    let dialer = Signer(s.dialer);
    let listener = Signer(s.listener);
    let dialer_peer = Keyed {
        hash,
        identity: symbolic::identity(s.dialer_expects),
    };
    let listener_peer = Keyed {
        hash,
        identity: symbolic::identity(s.listener_expects),
    };
    let (secret, kept, syn) = rules::dial_start(
        &Native,
        &Native,
        Context {
            early: s.dialer_v1,
            transcript: symbolic::start(u64::from(s.dialer_namespace), s.dialer_v1),
            now: s.dialer_now,
            window: &Window {
                start: s.dialer_window.0,
                end: s.dialer_window.1,
            },
            signer: &dialer,
            peer: &dialer_peer,
        },
        Draw(0),
    );
    let (answered, syn_ack) = match rules::listen_start(
        &Native,
        &Native,
        &hashed,
        Context {
            early: s.listener_v1,
            transcript: symbolic::start(u64::from(s.listener_namespace), s.listener_v1),
            now: s.listener_now,
            window: &Window {
                start: s.listener_window.0,
                end: s.listener_window.1,
            },
            signer: &listener,
            peer: &listener_peer,
        },
        Draw(1),
        &syn,
    ) {
        Ok(answer) => answer,
        Err(r) => {
            outcomes.push(symbolic(&r));
            return outcomes;
        }
    };
    outcomes.push(Outcome::Accepted);
    let window = Window {
        start: s.dialer_window.0,
        end: s.dialer_window.1,
    };
    let ack = match rules::dial_end(
        &Native,
        &Native,
        &hashed,
        secret,
        kept,
        &dialer_peer,
        &window,
        &syn_ack,
    ) {
        Ok((ack, _)) => ack,
        Err(r) => {
            outcomes.push(symbolic(&r));
            return outcomes;
        }
    };
    outcomes.push(Outcome::Accepted);
    outcomes.push(match rules::listen_end(&hashed, answered, &ack) {
        Some(_) => Outcome::Accepted,
        None => Outcome::Confirmation,
    });
    outcomes
}

/// What the fuzzer runs.
#[cfg(feature = "fuzz")]
#[derive(arbitrary::Arbitrary)]
enum Input {
    /// The claims of an arbitrary input, on every hash.
    Claim(Claim),
    /// The claims of the inputs built from an honest handshake, on every hash.
    Honest(inputs::Handshake),
    /// Production's public steps and the hashed instance on one scenario.
    Compare(Scenario),
}

/// Run the claims, or compare production with the hashed instance, on an input that `data`
/// encodes; panic if a claim returns `false` or the two disagree.
#[cfg(feature = "fuzz")]
pub fn fuzz(data: &[u8]) {
    use arbitrary::{Arbitrary as _, Unstructured};
    let Ok(input) = Input::arbitrary(&mut Unstructured::new(data)) else {
        return;
    };
    match input {
        Input::Claim(claim) => assert!(check_all(&claim)),
        Input::Honest(handshake) => {
            for claim in honest(&Rendered, &handshake) {
                assert!(check(&Rendered, &claim));
            }
            for claim in honest(&Constant, &handshake) {
                assert!(check(&Constant, &claim));
            }
            for claim in honest(&Blake3Rendered, &handshake) {
                assert!(check(&Blake3Rendered, &claim));
            }
        }
        Input::Compare(scenario) => {
            assert_eq!(run_production(&scenario), run_symbolic(&scenario));
        }
    }
}
