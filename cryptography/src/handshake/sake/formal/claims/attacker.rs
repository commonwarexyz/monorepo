//! What the attacker controls: what it computes from the terms it knows, and the actions of a run.
//!
//! The attacker is a Dolev-Yao attacker. It knows a list of terms, and [`derive()`] computes a term
//! from that list by a [`Recipe`]. It reads every term in the list and every public value, and it
//! builds terms with every constructor whose inputs it knows:
//!
//! | From | It computes |
//! | --- | --- |
//! | a signature | the message it signs |
//! | a key `k` | the identity `Identity(k)` |
//! | a key `k` and a message `m` | the signature `Signature(k, m)` |
//! | a fresh value | its ephemeral public key, in encoding 0 |
//! | an ephemeral key or a point of small order | the same point in any encoding |
//! | a fresh value and a public value not of small order | the secret they share |
//! | a transcript and a packet | the transcript with the packet committed |
//! | a transcript and a label | the code of the label under the transcript |
//!
//! It also knows every point of small order, in every encoding. Opening a signature is the only way
//! it takes a term apart: it inverts no hash, code or key exchange. The attacker knows nothing of a
//! run but the list: the runs of [`super::super::environment::model::trace`] append to it every
//! field of every message sent and every value that leaks.
//!
//! A run executes a [`Schedule`]: every [`Action`], from who dials whom to what the attacker sends
//! and what leaks when, is the attacker's choice.

use super::super::environment::{
    model::symbolic::{Term, identity, shared},
    rules::{Syn, SynAck},
};

/// How the attacker computes a term from the terms it knows.
#[cfg_attr(test, derive(Clone))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub(crate) enum Recipe {
    /// A namespace.
    Name(u64),
    /// A version.
    Version(bool),
    /// A label.
    Label(u8),
    /// A timestamp.
    Time(u64),
    /// The public identity of a participant.
    Identity(u64),
    /// The `n`-th known term.
    Known(usize),
    /// The message that a signature signs.
    Signed(Box<Self>),
    /// The public identity of a key.
    IdentityOf(Box<Self>),
    /// A signature of a message under a key.
    Sign(Box<Self>, Box<Self>),
    /// The ephemeral public key of a fresh value, in encoding 0.
    Ephemeral(Box<Self>),
    /// A point of small order, in an encoding.
    LowOrder(u64),
    /// An ephemeral key or a point of small order, in another encoding.
    Encode(Box<Self>, u64),
    /// The secret that a fresh value shares with a public value.
    Shared(Box<Self>, Box<Self>),
    /// A transcript extended with a packet.
    Commit(Box<Self>, Box<Self>),
    /// The code of a label under a transcript.
    Code(Box<Self>, Box<Self>),
}

/// The term that `recipe` computes from the terms in `known`, if it computes one.
pub(crate) fn derive(known: &[Term], recipe: &Recipe) -> Option<Term> {
    match recipe {
        Recipe::Name(n) => Some(Term::Name(*n)),
        Recipe::Version(v) => Some(Term::Version(*v)),
        Recipe::Label(l) => Some(Term::Label(*l)),
        Recipe::Time(t) => Some(Term::Time(*t)),
        Recipe::Identity(p) => Some(identity(*p)),
        Recipe::Known(n) => {
            if *n < known.len() {
                Some(known[*n].clone())
            } else {
                None
            }
        }
        Recipe::Signed(r) => match derive(known, r) {
            Some(Term::Signature(_, message)) => Some(*message),
            _ => None,
        },
        Recipe::IdentityOf(r) => match derive(known, r) {
            Some(key) => Some(Term::Identity(Box::new(key))),
            None => None,
        },
        Recipe::Sign(k, m) => match (derive(known, k), derive(known, m)) {
            (Some(key), Some(message)) => Some(Term::Signature(Box::new(key), Box::new(message))),
            _ => None,
        },
        Recipe::Ephemeral(r) => match derive(known, r) {
            Some(Term::Fresh(n)) => Some(Term::Ephemeral(n, 0)),
            _ => None,
        },
        Recipe::LowOrder(raw) => Some(Term::LowOrder(*raw)),
        Recipe::Encode(r, raw) => match derive(known, r) {
            Some(Term::Ephemeral(n, _)) => Some(Term::Ephemeral(n, *raw)),
            Some(Term::LowOrder(_)) => Some(Term::LowOrder(*raw)),
            _ => None,
        },
        Recipe::Shared(s, p) => match (derive(known, s), derive(known, p)) {
            (Some(Term::Fresh(n)), Some(peer)) => shared(n, &peer),
            _ => None,
        },
        Recipe::Commit(t, p) => match (derive(known, t), derive(known, p)) {
            (Some(transcript), Some(packet)) => {
                Some(Term::Commit(Box::new(transcript), Box::new(packet)))
            }
            _ => None,
        },
        Recipe::Code(t, l) => match (derive(known, t), derive(known, l)) {
            (Some(transcript), Some(label)) => {
                Some(Term::Code(Box::new(transcript), Box::new(label)))
            }
            _ => None,
        },
    }
}

/// A `Syn` that the attacker builds from what it knows.
#[cfg_attr(test, derive(Clone))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub(crate) struct SynRecipe {
    pub(crate) time_ms: u64,
    pub(crate) epk: Recipe,
    pub(crate) sig: Recipe,
}

/// A `SynAck` that the attacker builds from what it knows.
#[cfg_attr(test, derive(Clone))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub(crate) struct SynAckRecipe {
    pub(crate) time_ms: u64,
    pub(crate) epk: Recipe,
    pub(crate) sig: Recipe,
    pub(crate) confirmation: Recipe,
}

/// The `Syn` that `recipe` builds from the terms in `known`, if it builds one.
pub(crate) fn derive_syn(known: &[Term], recipe: &SynRecipe) -> Option<Syn<Term, Term>> {
    match (derive(known, &recipe.epk), derive(known, &recipe.sig)) {
        (Some(epk), Some(sig)) => Some(Syn {
            time_ms: recipe.time_ms,
            epk,
            sig,
        }),
        _ => None,
    }
}

/// The `SynAck` that `recipe` builds from the terms in `known`, if it builds one.
pub(crate) fn derive_syn_ack(
    known: &[Term],
    recipe: &SynAckRecipe,
) -> Option<SynAck<Term, Term, Term>> {
    match (
        derive(known, &recipe.epk),
        derive(known, &recipe.sig),
        derive(known, &recipe.confirmation),
    ) {
        (Some(epk), Some(sig), Some(confirmation)) => Some(SynAck {
            time_ms: recipe.time_ms,
            epk,
            sig,
            confirmation,
        }),
        _ => None,
    }
}

/// What the attacker does next, or which step of a peer it runs. A step reads a message that the
/// attacker builds from what it knows, which includes every field of every message sent: there
/// is no network beside it.
#[cfg_attr(test, derive(Clone))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub(crate) enum Action {
    /// Draw a fresh value and learn it.
    Fresh,
    /// Learn the identity key of a participant.
    CompromiseKey(u64),
    /// Learn what the `n`-th session keeps: a dialer's ephemeral secret or a listener's secret
    /// transcript.
    CompromiseSession(usize),
    /// A dialer starts a handshake with a listener.
    Dial(Dial),
    /// A listener answers a `Syn`.
    Listen(Listen),
    /// The dialer of session `session` reads the `SynAck` that `syn_ack` builds.
    FinishDial {
        session: usize,
        syn_ack: SynAckRecipe,
    },
    /// The listener of session `session` reads the confirmation that `ack` builds.
    FinishListen { session: usize, ack: Recipe },
}

/// A dialer that starts a handshake with a listener: its namespace, version, clock and window.
#[cfg_attr(test, derive(Clone))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub(crate) struct Dial {
    pub(crate) dialer: u64,
    pub(crate) listener: u64,
    pub(crate) namespace: u64,
    pub(crate) early: bool,
    pub(crate) now: u64,
    pub(crate) start: u64,
    pub(crate) end: u64,
}

/// A listener that answers the `Syn` that `syn` builds: its namespace, version, clock and
/// window.
#[cfg_attr(test, derive(Clone))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub(crate) struct Listen {
    pub(crate) listener: u64,
    pub(crate) dialer: u64,
    pub(crate) namespace: u64,
    pub(crate) early: bool,
    pub(crate) now: u64,
    pub(crate) start: u64,
    pub(crate) end: u64,
    pub(crate) syn: SynRecipe,
}

/// The actions of a run, in order.
pub(crate) type Schedule = Vec<Action>;

#[cfg(test)]
use super::super::environment::{
    model::{
        instance::{Draw, Native, Signer},
        symbolic,
    },
    rules::{self, Context, Terms, Window},
};

/// A deliberately insecure instance: like [`Native`], but a transcript does not commit ephemeral
/// keys, so each key travels beside the message its owner signs rather than inside it. This is
/// the flaw of Dolev and Yao's example of a public-key protocol that encrypts a message and its
/// sender's name separately: what is bound together can be taken apart and recombined.
#[cfg(test)]
pub(crate) struct Unbound;

#[cfg(test)]
impl Terms for Unbound {
    type Transcript = Term;
    type Ephemeral = Term;

    fn time(&self, transcript: &mut Term, time_ms: u64) {
        Native.time(transcript, time_ms);
    }

    fn ephemeral(&self, _transcript: &mut Term, _key: &Term) {}
}

/// A man in the middle between a dialer and a listener that run the model's steps on
/// `terms`, each expecting the other, with the dialer's ephemeral secret `0` and the listener's
/// `1`. The attacker draws its own secrets `2` and `3` and knows only what it draws and the fields
/// of the messages it intercepts. It forwards the dialer's `Syn` with its own ephemeral key `2`
/// in place of the dialer's, and the listener's `SynAck` with its own key `3` in place of the
/// listener's; it computes both secret transcripts by recipes, and sends each peer a confirmation
/// of its own secret transcript.
///
/// Returns whether the attack succeeds: both peers finish, each believing it talks to the other,
/// with different secret transcripts, both of which the attacker computes.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn man_in_the_middle<T>(
    terms: &T,
    namespace: u64,
    early: bool,
    dialer: u64,
    listener: u64,
    dialer_now: u64,
    dialer_window: Window,
    listener_now: u64,
    listener_window: Window,
) -> bool
where
    T: Terms<Transcript = Term, Ephemeral = Term>,
{
    let dialer_signer = Signer(dialer);
    let listener_signer = Signer(listener);
    let dialer_identity = symbolic::identity(dialer);
    let listener_identity = symbolic::identity(listener);
    let (secret, kept, syn) = rules::dial_start(
        terms,
        &Native,
        Context {
            early,
            transcript: symbolic::start(namespace, early),
            now: dialer_now,
            window: &Window {
                start: dialer_window.start,
                end: dialer_window.end,
            },
            signer: &dialer_signer,
            peer: &listener_identity,
        },
        Draw(0),
    );

    // The attacker knows the dialer's key and signature and its own two fresh values.
    let mut known = Vec::new();
    known.push(syn.epk.clone());
    known.push(syn.sig.clone());
    known.push(Term::Fresh(2));
    known.push(Term::Fresh(3));
    let forged = Syn {
        time_ms: syn.time_ms,
        epk: match derive(&known, &Recipe::Ephemeral(Box::new(Recipe::Known(2)))) {
            Some(epk) => epk,
            None => return false,
        },
        sig: syn.sig,
    };
    let (answered, syn_ack) = match rules::listen_start(
        terms,
        &Native,
        &Native,
        Context {
            early,
            transcript: symbolic::start(namespace, early),
            now: listener_now,
            window: &listener_window,
            signer: &listener_signer,
            peer: &dialer_identity,
        },
        Draw(1),
        &forged,
    ) {
        Ok(answer) => answer,
        Err(_) => return false,
    };

    // It learns the listener's key, signature and confirmation, at positions 4, 5 and 6.
    known.push(syn_ack.epk.clone());
    known.push(syn_ack.sig.clone());
    known.push(syn_ack.confirmation.clone());
    let k = |n| Box::new(Recipe::Known(n));
    // The dialer's secret transcript: what it signed, with its identity in V0, the listener's
    // timestamp, and the secret of the dialer's key with the attacker's fresh value 3.
    let signed = Recipe::Signed(k(1));
    let dialer_kept = if early {
        signed
    } else {
        Recipe::Commit(Box::new(signed), Box::new(Recipe::Identity(dialer)))
    };
    let dialer_secret = Recipe::Commit(
        Box::new(Recipe::Commit(
            Box::new(dialer_kept),
            Box::new(Recipe::Time(syn_ack.time_ms)),
        )),
        Box::new(Recipe::Shared(k(3), k(0))),
    );
    // The listener's secret transcript: what it signed, and the secret of the listener's key with
    // the attacker's fresh value 2.
    let listener_secret = Recipe::Commit(
        Box::new(Recipe::Signed(k(5))),
        Box::new(Recipe::Shared(k(2), k(4))),
    );
    let (Some(dialer_knows), Some(listener_knows)) = (
        derive(&known, &dialer_secret),
        derive(&known, &listener_secret),
    ) else {
        return false;
    };
    // It confirms each secret transcript under the last byte of production's label for it,
    // `confirmation_l2d` and `confirmation_d2l`, as `Recipe::Code` would, and sends the dialer
    // the ephemeral key of its fresh value 3.
    let forged = SynAck {
        time_ms: syn_ack.time_ms,
        epk: Term::Ephemeral(3, 0),
        sig: syn_ack.sig,
        confirmation: Term::Code(Box::new(dialer_knows.clone()), Box::new(Term::Label(b'd'))),
    };
    let dialed = match rules::dial_end(
        terms,
        &Native,
        &Native,
        secret,
        kept,
        &listener_identity,
        &dialer_window,
        &forged,
    ) {
        Ok((_, dialed)) => dialed,
        Err(_) => return false,
    };
    let to_listener = Term::Code(
        Box::new(listener_knows.clone()),
        Box::new(Term::Label(b'l')),
    );
    let finished = match rules::listen_end(&Native, answered, &to_listener) {
        Some(finished) => finished,
        None => return false,
    };
    dialed == dialer_knows && finished == listener_knows && dialed != finished
}
