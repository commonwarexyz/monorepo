//! What the claims are stated in: which earlier event a claim asks for, what a signature was made
//! with, and what the attacker computes.

#[cfg(any(test, feature = "fuzz", lawful))]
use super::super::environment::model::{self, public::Sig};
use super::{
    super::environment::{
        model::{
            symbolic::Term,
            trace::{Event, Trace},
        },
        rules::Window,
    },
    attacker::{Action, Recipe, derive},
};
use crate::formal_hash::{Hash, same};

/// Whether a run of `actions` could teach the attacker more terms than a vector holds: each
/// action teaches it at most three. Such a list of actions cannot exist in memory; excluding
/// it keeps a run's lists representable.
pub(crate) const fn too_long(actions: &[Action]) -> bool {
    actions.len() > usize::MAX / 3
}

/// Whether `time_ms` lies in `window`.
pub(crate) const fn inside(window: &Window, time_ms: u64) -> bool {
    window.start <= time_ms && time_ms < window.end
}

/// Whether `time_ms` lies in `start..end`.
pub(crate) const fn within(start: u64, end: u64, time_ms: u64) -> bool {
    start <= time_ms && time_ms < end
}

/// Whether the signature `sig` verifies under the identity key of `participant`.
#[cfg(any(test, feature = "fuzz", lawful))]
pub(crate) fn signs_as(sig: &Sig, participant: u8) -> bool {
    model::public::participant(&sig.0) == participant
}

/// Whether `key` is a point of small order, in any encoding.
pub(crate) const fn low_order(key: &Term) -> bool {
    match key {
        Term::LowOrder(_) => true,
        _ => false,
    }
}

/// Whether a verifier cannot tell signatures `a` and `b` apart: they are made with the same
/// key, and the digests under `hash` of what they sign have the same bytes.
pub(crate) fn alike<H: Hash<Term>>(hash: &H, a: &Term, b: &Term) -> bool
where
    H::Digest: AsRef<[u8]>,
{
    match (a, b) {
        (Term::Signature(k, x), Term::Signature(l, y)) => {
            **k == **l && same(&hash.hash(x), &hash.hash(y))
        }
        _ => *a == *b,
    }
}

/// Whether `transcript` is `prefix` with zero or more packets committed after it.
pub(crate) fn extends(transcript: &Term, prefix: &Term) -> bool {
    if *transcript == *prefix {
        return true;
    }
    match transcript {
        Term::Commit(before, _) => extends(before, prefix),
        _ => false,
    }
}

/// Whether the third and fourth events of `trace` are the finishes of `dialer` and
/// `listener` with one secret transcript.
pub(crate) fn both_finished(trace: &Trace, dialer: u64, listener: u64) -> bool {
    if trace.events.len() != 4 {
        return false;
    }
    match (&trace.events[2], &trace.events[3]) {
        (
            Event::DialFinished {
                dialer: d,
                listener: l,
                transcript: dialed,
            },
            Event::ListenFinished {
                listener: l2,
                dialer: d2,
                transcript: answered,
            },
        ) => {
            *d == dialer
                && *l == listener
                && *l2 == listener
                && *d2 == dialer
                && *dialed == *answered
        }
        _ => false,
    }
}

/// An earlier event that a claim asks for.
pub(crate) trait Witness {
    /// Whether `event` is what this witness asks for.
    fn satisfies(&self, event: &Event) -> bool;
}

/// `listener` answered `dialer` with the secret `transcript`, or `listener`'s key leaked.
pub(crate) struct Answered {
    pub(crate) listener: u64,
    pub(crate) dialer: u64,
    pub(crate) transcript: Term,
}

impl Witness for Answered {
    fn satisfies(&self, event: &Event) -> bool {
        match event {
            Event::ListenAnswered {
                listener,
                dialer,
                transcript,
            } => {
                *listener == self.listener
                    && *dialer == self.dialer
                    && *transcript == self.transcript
            }
            Event::KeyCompromised(p) => *p == self.listener,
            _ => false,
        }
    }
}

/// `dialer` started a handshake with `listener` and kept a transcript that `transcript`
/// extends, or `dialer`'s key leaked.
pub(crate) struct Started {
    pub(crate) dialer: u64,
    pub(crate) listener: u64,
    pub(crate) transcript: Term,
}

impl Witness for Started {
    fn satisfies(&self, event: &Event) -> bool {
        match event {
            Event::DialStarted {
                dialer,
                listener,
                transcript: kept,
            } => {
                *dialer == self.dialer
                    && *listener == self.listener
                    && extends(&self.transcript, kept)
            }
            Event::KeyCompromised(p) => *p == self.dialer,
            _ => false,
        }
    }
}

/// `dialer` finished a handshake with `listener` and the secret `transcript`, or `dialer`'s
/// key leaked.
pub(crate) struct Finished {
    pub(crate) dialer: u64,
    pub(crate) listener: u64,
    pub(crate) transcript: Term,
}

impl Witness for Finished {
    fn satisfies(&self, event: &Event) -> bool {
        match event {
            Event::DialFinished {
                dialer,
                listener,
                transcript,
            } => {
                *dialer == self.dialer
                    && *listener == self.listener
                    && *transcript == self.transcript
            }
            Event::KeyCompromised(p) => *p == self.dialer,
            _ => false,
        }
    }
}

/// The identity key of `participant` leaked.
pub(crate) struct KeyLeaked {
    pub(crate) participant: u64,
}

impl Witness for KeyLeaked {
    fn satisfies(&self, event: &Event) -> bool {
        match event {
            Event::KeyCompromised(p) => *p == self.participant,
            _ => false,
        }
    }
}

/// What a peer kept for a handshake leaked, and `transcript` extends what it kept.
pub(crate) struct SessionLeaked {
    pub(crate) transcript: Term,
}

impl Witness for SessionLeaked {
    fn satisfies(&self, event: &Event) -> bool {
        match event {
            Event::SessionCompromised {
                transcript: kept, ..
            } => extends(&self.transcript, kept),
            _ => false,
        }
    }
}

/// Whether an event at a position in `from..end` satisfies `witness`.
pub(crate) fn witnessed<W: Witness>(
    events: &[Event],
    from: usize,
    end: usize,
    witness: &W,
) -> bool {
    if from >= end || from >= events.len() {
        return false;
    }
    if witness.satisfies(&events[from]) {
        return true;
    }
    witnessed(events, from + 1, end, witness)
}

/// Whether `recipe` computes `transcript` from the terms in `known`.
pub(crate) fn computes(known: &[Term], recipe: &Recipe, transcript: &Term) -> bool {
    match derive(known, recipe) {
        Some(t) => t == *transcript,
        None => false,
    }
}

/// Whether the attacker does not compute `transcript` with `recipe`, or the identity key of
/// `peer` leaked before `time`, or what a peer kept for a handshake that `transcript`
/// extends leaked.
pub(crate) fn kept_secret(
    trace: &Trace,
    time: usize,
    peer: u64,
    transcript: &Term,
    recipe: &Recipe,
) -> bool {
    witnessed(&trace.events, 0, time, &KeyLeaked { participant: peer })
        || witnessed(
            &trace.events,
            0,
            trace.events.len(),
            &SessionLeaked {
                transcript: transcript.clone(),
            },
        )
        || !computes(&trace.known, recipe, transcript)
}
