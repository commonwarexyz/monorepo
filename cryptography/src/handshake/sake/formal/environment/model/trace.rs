//! Runs of the steps of `rules.rs` on the symbolic instance against the attacker. The claims about
//! runs are stated over what a run records, so an auditor reads it.
//!
//! A run executes a [`Schedule`] of [`Action`]s. The attacker chooses every action: who dials or
//! listens to whom, in which namespace and version, every clock value and window, every message a
//! step reads, which it builds from what it knows, and when keys and kept state leak.
//!
//! A run records its [`Trace`]: what the attacker knows, the events and the sessions. The attacker
//! knows every field of every message sent and every value that leaked or that it drew, in the
//! order they appeared, so it can replay or recombine any message a peer sent. Events hold what the
//! peers logged and when a compromise happened; an event's position in the list is its time.
//! Sessions hold what a peer keeps between its steps. A peer's last step takes its session, as
//! production's `dial_end` and `listen_end` take `DialState` and `ListenState` by value, so a
//! session finishes at most once and a later compromise finds nothing: taking a session appends it
//! to the finished sessions.
//!
//! [`Schedule`]: super::super::super::claims::attacker::Schedule
//!
//! Every list only grows. Each action appends at most three entries to each list and draws at most
//! one fresh value.

// Explicit matches and index loops translate directly to the Aeneas models.
#![allow(clippy::match_like_matches_macro, clippy::question_mark)]

use super::{
    super::{
        super::claims::attacker::{
            Action, Dial, Listen, Recipe, SynAckRecipe, derive, derive_syn, derive_syn_ack,
        },
        rules::{self, Context, Syn, SynAck, Window},
    },
    instance::{Draw, Native, Signer},
    symbolic::{self, Term},
};

/// A message that a peer sends.
pub(crate) enum Message {
    /// A dialer's first message.
    Syn(Syn<Term, Term>),
    /// A listener's answer.
    SynAck(SynAck<Term, Term, Term>),
    /// A dialer's confirmation.
    Ack(Term),
}

/// What a peer logged, or a compromise.
pub(crate) enum Event {
    /// A dialer started a handshake with a listener and kept a transcript.
    DialStarted {
        dialer: u64,
        listener: u64,
        transcript: Term,
    },
    /// A listener answered a dialer and kept a secret transcript.
    ListenAnswered {
        listener: u64,
        dialer: u64,
        transcript: Term,
    },
    /// A dialer finished a handshake with a listener and returned a secret transcript.
    DialFinished {
        dialer: u64,
        listener: u64,
        transcript: Term,
    },
    /// A listener finished a handshake with a dialer and returned a secret transcript.
    ListenFinished {
        listener: u64,
        dialer: u64,
        transcript: Term,
    },
    /// The identity key of a participant leaked.
    KeyCompromised(u64),
    /// What a participant kept for a handshake leaked. `transcript` is the transcript it kept.
    SessionCompromised {
        // Read only by the tests, which check whose session leaked.
        #[cfg_attr(not(test), allow(dead_code))]
        owner: u64,
        transcript: Term,
    },
}

/// What a peer keeps between its steps.
pub(crate) enum Session {
    /// A dialer waiting for an answer: its ephemeral secret, the transcript it kept and its window.
    Dialer {
        dialer: u64,
        listener: u64,
        secret: usize,
        transcript: Term,
        start: u64,
        end: u64,
    },
    /// A listener waiting for a confirmation: its secret transcript.
    Listener {
        listener: u64,
        dialer: u64,
        transcript: Term,
    },
}

/// The trace of a run: everything it records.
pub(crate) struct Trace {
    /// Every term the attacker knows, in the order it learned them.
    pub(crate) known: Vec<Term>,
    /// Every logged event, in order.
    pub(crate) events: Vec<Event>,
    /// What the peers keep, by the order in which their first steps ran.
    pub(crate) sessions: Vec<Session>,
    /// The sessions that a last step took, in order.
    pub(crate) finished: Vec<usize>,
    /// The number of fresh values drawn so far.
    pub(crate) fresh: usize,
}

/// Send `message`: the attacker learns each of its fields.
fn send(trace: &mut Trace, message: Message) {
    match &message {
        Message::Syn(msg) => {
            trace.known.push(msg.epk.clone());
            trace.known.push(msg.sig.clone());
        }
        Message::SynAck(msg) => {
            trace.known.push(msg.epk.clone());
            trace.known.push(msg.sig.clone());
            trace.known.push(msg.confirmation.clone());
        }
        Message::Ack(confirmation) => trace.known.push(confirmation.clone()),
    }
}

/// Draw the next fresh value.
const fn draw(trace: &mut Trace) -> usize {
    let n = trace.fresh;
    trace.fresh = n + 1;
    n
}

/// A dialer starts: it runs `dial_start`, logs the start, keeps its session and sends the `Syn`.
fn dial(trace: &mut Trace, action: &Dial) {
    let signer = Signer(action.dialer);
    let peer = symbolic::identity(action.listener);
    let fresh = draw(trace);
    let context = Context {
        early: action.early,
        transcript: symbolic::start(action.namespace, action.early),
        now: action.now,
        window: &Window {
            start: action.start,
            end: action.end,
        },
        signer: &signer,
        peer: &peer,
    };
    let (secret, transcript, syn) = rules::dial_start(&Native, &Native, context, Draw(fresh));
    trace.events.push(Event::DialStarted {
        dialer: action.dialer,
        listener: action.listener,
        transcript: transcript.clone(),
    });
    trace.sessions.push(Session::Dialer {
        dialer: action.dialer,
        listener: action.listener,
        secret,
        transcript,
        start: action.start,
        end: action.end,
    });
    send(trace, Message::Syn(syn));
}

/// A listener answers: it reads a `Syn`, runs `listen_start`, and if it accepts, logs the answer,
/// keeps its session and sends the `SynAck`.
fn listen(trace: &mut Trace, action: &Listen) {
    let msg = match derive_syn(&trace.known, &action.syn) {
        Some(msg) => msg,
        None => return,
    };
    let signer = Signer(action.listener);
    let peer = symbolic::identity(action.dialer);
    let fresh = draw(trace);
    let context = Context {
        early: action.early,
        transcript: symbolic::start(action.namespace, action.early),
        now: action.now,
        window: &Window {
            start: action.start,
            end: action.end,
        },
        signer: &signer,
        peer: &peer,
    };
    if let Ok((transcript, syn_ack)) =
        rules::listen_start(&Native, &Native, &Native, context, Draw(fresh), &msg)
    {
        trace.events.push(Event::ListenAnswered {
            listener: action.listener,
            dialer: action.dialer,
            transcript: transcript.clone(),
        });
        trace.sessions.push(Session::Listener {
            listener: action.listener,
            dialer: action.dialer,
            transcript,
        });
        send(trace, Message::SynAck(syn_ack));
    }
}

/// Whether `finished` from position `i` on contains `session`.
fn taken(finished: &[usize], session: usize, i: usize) -> bool {
    if i >= finished.len() {
        return false;
    }
    if finished[i] == session {
        return true;
    }
    taken(finished, session, i + 1)
}

/// A dialer finishes: it reads a `SynAck`, takes its session and runs `dial_end`. If it accepts,
/// it logs the finish and sends the `Ack`.
fn finish_dial(trace: &mut Trace, session: usize, syn_ack: &SynAckRecipe) {
    if session >= trace.sessions.len() || taken(&trace.finished, session, 0) {
        return;
    }
    let msg = match derive_syn_ack(&trace.known, syn_ack) {
        Some(msg) => msg,
        None => return,
    };
    let (dialer, listener, secret, transcript, start, end) = match &trace.sessions[session] {
        Session::Dialer {
            dialer,
            listener,
            secret,
            transcript,
            start,
            end,
        } => (
            *dialer,
            *listener,
            *secret,
            transcript.clone(),
            *start,
            *end,
        ),
        Session::Listener { .. } => return,
    };
    trace.finished.push(session);
    let peer = symbolic::identity(listener);
    let window = Window { start, end };
    if let Ok((ack, transcript)) = rules::dial_end(
        &Native, &Native, &Native, secret, transcript, &peer, &window, &msg,
    ) {
        trace.events.push(Event::DialFinished {
            dialer,
            listener,
            transcript,
        });
        send(trace, Message::Ack(ack));
    }
}

/// A listener finishes: it reads an `Ack`, takes its session and runs `listen_end`. If it accepts,
/// it logs the finish.
fn finish_listen(trace: &mut Trace, session: usize, ack: &Recipe) {
    if session >= trace.sessions.len() || taken(&trace.finished, session, 0) {
        return;
    }
    let confirmation = match derive(&trace.known, ack) {
        Some(confirmation) => confirmation,
        None => return,
    };
    let (listener, dialer, transcript) = match &trace.sessions[session] {
        Session::Listener {
            listener,
            dialer,
            transcript,
        } => (*listener, *dialer, transcript.clone()),
        Session::Dialer { .. } => return,
    };
    trace.finished.push(session);
    if let Some(transcript) = rules::listen_end(&Native, transcript, &confirmation) {
        trace.events.push(Event::ListenFinished {
            listener,
            dialer,
            transcript,
        });
    }
}

/// The attacker learns what a session keeps, if it still keeps anything.
fn compromise_session(trace: &mut Trace, session: usize) {
    if session >= trace.sessions.len() || taken(&trace.finished, session, 0) {
        return;
    }
    let (owner, transcript, leak) = match &trace.sessions[session] {
        Session::Dialer {
            dialer,
            secret,
            transcript,
            ..
        } => (*dialer, transcript.clone(), Term::Fresh(*secret)),
        Session::Listener {
            listener,
            transcript,
            ..
        } => (*listener, transcript.clone(), transcript.clone()),
    };
    trace
        .events
        .push(Event::SessionCompromised { owner, transcript });
    trace.known.push(leak);
}

/// Run one action.
fn step(trace: &mut Trace, action: &Action) {
    match action {
        Action::Fresh => {
            let n = draw(trace);
            trace.known.push(Term::Fresh(n));
        }
        Action::CompromiseKey(p) => {
            trace.events.push(Event::KeyCompromised(*p));
            trace.known.push(Term::Key(*p));
        }
        Action::CompromiseSession(s) => compromise_session(trace, *s),
        Action::Dial(action) => dial(trace, action),
        Action::Listen(action) => listen(trace, action),
        Action::FinishDial { session, syn_ack } => finish_dial(trace, *session, syn_ack),
        Action::FinishListen { session, ack } => finish_listen(trace, *session, ack),
    }
}

/// Run `actions` in order from the empty state.
pub(crate) fn execute(actions: &[Action]) -> Trace {
    let mut trace = Trace {
        known: Vec::new(),
        events: Vec::new(),
        sessions: Vec::new(),
        finished: Vec::new(),
        fresh: 0,
    };
    let mut i = 0;
    while i < actions.len() {
        step(&mut trace, &actions[i]);
        i += 1;
    }
    trace
}
