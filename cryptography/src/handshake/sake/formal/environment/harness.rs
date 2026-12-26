//! Plumbing for the claims: single steps of a peer on the hashed instance, packaged so that a
//! claim can compare what they return, the transcripts a step checks a signature against, and the
//! contexts, messages and outcomes of production's public steps. It adds no assumption of its own.

use super::{
    super::claims::inputs::{DialerRun, ListenerRun},
    model::{
        instance::{Draw, Hashed, Keyed, Native, Signer},
        symbolic::{self, Term},
    },
    rules::{self, Context, Exchange, Rejection, Syn, SynAck, Window},
};
#[cfg(any(test, feature = "fuzz", lawful))]
use super::{
    super::{
        super::{EphemeralPublicKey, Error, protocol},
        claims::inputs::{Peer, SynAckFields, SynFields},
    },
    model::public::{Key, Participant, Sig},
};
use crate::formal_hash::Hash;
#[cfg(any(test, feature = "fuzz", lawful))]
use crate::transcript::{self, Summary, Transcript};
#[cfg(any(test, feature = "fuzz", lawful))]
use commonware_codec::Encode;

/// The `Syn` of the dialer `run` under the key exchange `kex`.
pub(crate) fn dialer_syn<H: Hash<Term>, K: Exchange<Term, Term, Secret = usize>>(
    hash: &H,
    kex: &K,
    run: &DialerRun,
) -> Syn<Term, Term>
where
    H::Digest: AsRef<[u8]>,
{
    let signer = Signer(run.dialer);
    let peer = Keyed {
        hash,
        identity: run.listener.clone(),
    };
    let context = Context {
        early: run.early,
        transcript: symbolic::start(run.namespace, run.early),
        now: run.now,
        window: &Window { start: 0, end: 0 },
        signer: &signer,
        peer: &peer,
    };
    let (_, _, syn) = rules::dial_start(&Native, kex, context, Draw(run.secret));
    syn
}

/// The `SynAck` of the listener `run` under the key exchange `kex`, if it answers.
pub(crate) fn listener_syn_ack<H: Hash<Term>, K: Exchange<Term, Term, Secret = usize>>(
    hash: &H,
    kex: &K,
    run: &ListenerRun,
) -> Option<SynAck<Term, Term, H::Digest>>
where
    H::Digest: AsRef<[u8]>,
{
    let signer = Signer(run.listener);
    let peer = Keyed {
        hash,
        identity: run.dialer.clone(),
    };
    let context = Context {
        early: run.early,
        transcript: symbolic::start(run.namespace, run.early),
        now: run.now,
        window: &run.window,
        signer: &signer,
        peer: &peer,
    };
    match rules::listen_start(
        &Native,
        kex,
        &Hashed { hash },
        context,
        Draw(run.secret),
        &run.msg,
    ) {
        Ok((_, syn_ack)) => Some(syn_ack),
        Err(_) => None,
    }
}

/// Whether a step accepts.
pub(crate) const fn accepts<A>(result: &Result<A, Rejection>) -> bool {
    match result {
        Ok(_) => true,
        Err(_) => false,
    }
}

/// The transcript against which a dialer that kept `transcript` checks the signature of a
/// `SynAck` with `time_ms` and `epk`.
pub(crate) fn dial_checks(transcript: &Term, time_ms: u64, epk: &Term) -> Term {
    let mut checked = transcript.clone();
    symbolic::commit(&mut checked, Term::Time(time_ms));
    symbolic::commit(&mut checked, epk.clone());
    checked
}

/// The transcript against which a listener that starts from `transcript` checks the signature of
/// `msg`, expecting `dialer`.
pub(crate) fn listen_checks(
    early: bool,
    transcript: &Term,
    listener: &Signer,
    dialer: &Term,
    msg: &Syn<Term, Term>,
) -> Term {
    let mut checked = transcript.clone();
    symbolic::commit(&mut checked, Term::Time(msg.time_ms));
    symbolic::commit(&mut checked, symbolic::identity(listener.0));
    if early {
        symbolic::commit(&mut checked, dialer.clone());
    }
    symbolic::commit(&mut checked, msg.epk.clone());
    checked
}

/// The context of `peer` for production's public steps.
#[cfg(any(test, feature = "fuzz", lawful))]
pub(crate) fn public_context(peer: &Peer) -> protocol::Context<Participant, Key> {
    protocol::Context::new(
        &peer.namespace,
        peer.now,
        peer.start..peer.end,
        Participant(peer.local),
        Key([peer.remote]),
        peer.version,
    )
}

/// The names of `peer` for production's public steps.
#[cfg(any(test, feature = "fuzz", lawful))]
pub(crate) fn names(peer: &Peer) -> protocol::Names<'_> {
    protocol::Names::new(&peer.local_name, &peer.peer_name)
}

/// The `Syn` with `fields`.
#[cfg(any(test, feature = "fuzz", lawful))]
pub(crate) fn syn(fields: &SynFields) -> protocol::Syn<Sig> {
    protocol::Syn::new(fields.time_ms, fields.epk.clone(), fields.sig)
}

/// The `SynAck` with `fields`.
#[cfg(any(test, feature = "fuzz", lawful))]
pub(crate) fn syn_ack(fields: &SynAckFields) -> protocol::SynAck<Sig> {
    protocol::SynAck::new(
        fields.time_ms,
        fields.epk.clone(),
        fields.sig,
        fields.confirmation,
    )
}

/// Whether a public step rejects for the peer's timestamp or signature.
#[cfg(any(test, feature = "fuzz", lawful))]
pub(crate) const fn rejects_syn<A>(result: &Result<A, Error>) -> bool {
    match result {
        Err(Error::InvalidTimestamp(_, _)) | Err(Error::InvalidSignature) => true,
        _ => false,
    }
}

/// Whether two public steps reject for the same reason.
#[cfg(any(test, feature = "fuzz", lawful))]
pub(crate) const fn rejected_alike<A, B>(a: &Result<A, Error>, b: &Result<B, Error>) -> bool {
    match (a, b) {
        (Err(Error::InvalidTimestamp(_, _)), Err(Error::InvalidTimestamp(_, _)))
        | (Err(Error::InvalidSignature), Err(Error::InvalidSignature))
        | (Err(Error::InvalidEphemeralKey), Err(Error::InvalidEphemeralKey))
        | (Err(Error::InvalidConfirmation), Err(Error::InvalidConfirmation)) => true,
        _ => false,
    }
}

/// The `rules::Syn` with `fields`.
#[cfg(any(test, feature = "fuzz", lawful))]
pub(crate) fn rules_syn(fields: &SynFields) -> Syn<EphemeralPublicKey, Sig> {
    Syn {
        time_ms: fields.time_ms,
        epk: fields.epk.clone(),
        sig: fields.sig,
    }
}

/// The `rules::SynAck` with `fields`.
#[cfg(any(test, feature = "fuzz", lawful))]
pub(crate) fn rules_syn_ack(fields: &SynAckFields) -> SynAck<EphemeralPublicKey, Sig, Summary> {
    SynAck {
        time_ms: fields.time_ms,
        epk: fields.epk.clone(),
        sig: fields.sig,
        confirmation: fields.confirmation,
    }
}

/// Whether two summaries are equal under every reflexive equality predicate (for an arbitrary
/// opaque `Summary::eq`, universally quantified equality here is equivalent to `a == b`).
#[cfg(any(test, feature = "fuzz", lawful))]
#[allow(clippy::eq_op)]
pub(crate) fn same_summary(a: &Summary, b: &Summary) -> bool {
    if a == a { a == b } else { true }
}

/// Whether two transcripts have the same summary.
#[cfg(any(test, feature = "fuzz", lawful))]
pub(crate) fn same_transcript(a: &Transcript, b: &Transcript) -> bool {
    same_summary(&a.summarize(), &b.summarize())
}

/// Whether two ephemeral public keys have the same encoding.
#[cfg(any(test, feature = "fuzz", lawful))]
pub(crate) fn same_epk(a: &EphemeralPublicKey, b: &EphemeralPublicKey) -> bool {
    let mut ta: Transcript = Transcript::new(b"", transcript::Version::V1);
    ta.commit(a.encode());
    let mut tb: Transcript = Transcript::new(b"", transcript::Version::V1);
    tb.commit(b.encode());
    same_summary(&ta.summarize(), &tb.summarize())
}

/// Whether production's `Error` matches `rules::Rejection`.
#[cfg(any(test, feature = "fuzz", lawful))]
pub(crate) fn same_rejection(
    err: &Error,
    rej: Rejection,
    time_ms: u64,
    start: u64,
    end: u64,
) -> bool {
    match (err, rej) {
        (Error::InvalidTimestamp(t, range), Rejection::Timestamp) => {
            *t == time_ms && range.start == start && range.end == end
        }
        (Error::InvalidSignature, Rejection::Signature)
        | (Error::InvalidEphemeralKey, Rejection::Ephemeral)
        | (Error::InvalidConfirmation, Rejection::Confirmation) => true,
        _ => false,
    }
}
