//! The claims about the SAKE handshake. Every function here returns `true` on every input, for
//! every implementation of its traits whose functions return; Lean proves it for each function of
//! this module, and fails if one is missing.
//!
//! `listen_draws_after_verifying`, `listen_accepts_only` and `dial_accepts_only` call production's
//! public steps in [`protocol`], with the signer, keys and random number
//! generators of [`super::environment::model::public`]; `cargo lawful` extracts them
//! from `commonware-cryptography` and proves them for every BLAKE3, X25519 and codec function that
//! returns. They are compiled only in `commonware-cryptography`. The other claims run the steps of
//! [`rules`](super::environment::rules) that model the public steps: the claims about single steps on the
//! hashed instance [`Hashed`], for every [`Hash`], where a hash with collisions could break one,
//! the claim exhibits a collision instead; the claims about runs on the symbolic instance of
//! [`super::environment::model::instance`], over the terms of
//! [`super::environment::model::symbolic`], against the attacker of [`attacker`].
//! `cargo lawful` extracts these.

use super::environment::{
    extract::{signed_against, signed_both},
    harness::{accepts, dial_checks, dialer_syn, listen_checks, listener_syn_ack},
    model::{
        instance::{Draw, Hashed, Keyed, Native, Signer},
        symbolic::{self, Term},
        trace::{Event, execute},
    },
    rules::{Context, Exchange, Syn, Window, dial_end, dial_start, listen_end, listen_start},
};
#[cfg(any(test, feature = "fuzz", lawful))]
use super::{
    super::{Error, protocol},
    environment::{
        harness::{
            names, public_context, rejected_alike, rejects_syn, rules_syn, rules_syn_ack, same_epk,
            same_rejection, same_summary, same_transcript, syn, syn_ack,
        },
        model::public::{Draws, Key, Refuses, Scheme, participant},
    },
};
use crate::formal_hash::{Hash, is_collision};
use attacker::{Action, Dial, Listen, Recipe, SynAckRecipe, SynRecipe};
#[cfg(any(test, feature = "fuzz", lawful))]
use terms::signs_as;
use terms::{
    Answered, Finished, SessionLeaked, Started, alike, both_finished, computes, inside,
    kept_secret, low_order, too_long, within, witnessed,
};

/// **Honest runs complete.** (Safety and liveness.) When each peer's timestamp is inside the
/// other's window, the four steps accept each other's messages and both peers return the same
/// secret transcript, in either version, from any transcript that both start from, whatever the
/// hash. The claims that limit what a step accepts hold for steps that reject everything; this one
/// rules that out. It pins the result, two equal transcripts, not only that each step returns
/// `Ok`.
/// Link to production: `handshake::sake::dial_end` proved (`dial_end_matches_rules`), `handshake::sake::dial_start` proved (`dial_start_matches_rules`), `handshake::sake::listen_end` proved (`listen_end_matches_rules`), `handshake::sake::listen_start` proved (`listen_start_matches_rules`).
/// Depends 100% on formal code (statement 21%, assumptions 35%, plumbing 44%) of 357 lines.
pub(crate) fn handshake_completes<H: Hash<Term>>(
    hash: &H,
    input: &inputs::HandshakeCompletes,
) -> bool
where
    H::Digest: AsRef<[u8]>,
{
    if !inside(&input.listener_window, input.dialer_now)
        || !inside(&input.dialer_window, input.listener_now)
    {
        return true;
    }
    let terms = Hashed { hash };
    let dialer_signer = Signer(input.dialer);
    let listener_signer = Signer(input.listener);
    let dialer_identity = Keyed {
        hash,
        identity: symbolic::identity(input.dialer),
    };
    let listener_identity = Keyed {
        hash,
        identity: symbolic::identity(input.listener),
    };
    let (secret, kept, syn) = dial_start(
        &Native,
        &Native,
        Context {
            early: input.early,
            transcript: input.transcript.clone(),
            now: input.dialer_now,
            window: &input.dialer_window,
            signer: &dialer_signer,
            peer: &listener_identity,
        },
        Draw(input.dialer_secret),
    );
    let (answered, syn_ack) = match listen_start(
        &Native,
        &Native,
        &terms,
        Context {
            early: input.early,
            transcript: input.transcript.clone(),
            now: input.listener_now,
            window: &input.listener_window,
            signer: &listener_signer,
            peer: &dialer_identity,
        },
        Draw(input.listener_secret),
        &syn,
    ) {
        Ok(answer) => answer,
        Err(_) => return false,
    };
    let (ack, dialed) = match dial_end(
        &Native,
        &Native,
        &terms,
        secret,
        kept,
        &listener_identity,
        &input.dialer_window,
        &syn_ack,
    ) {
        Ok(finish) => finish,
        Err(_) => return false,
    };
    match listen_end(&terms, answered, &ack) {
        Some(finished) => finished == dialed,
        None => false,
    }
}

/// **A dialer's signature binds.** (Safety.) A dialer's signature fixes the namespace, the version,
/// its timestamp, both identities and its ephemeral key: two signatures that a verifier cannot tell
/// apart, of dialers that differ in any of these, yield a collision, under any key exchange.
/// Without it an attacker reuses a dialer's signature in another namespace, version or time, toward
/// another listener or with its own ephemeral key, as `unbound_keys_admit_man_in_the_middle` in
/// `tests.rs` does. A transcript that leaves out any of these fields, as `Unbound` leaves out the
/// keys, lets two such dialers sign alike without a collision.
/// Link to production: `handshake::sake::dial_start` proved (`dial_start_matches_rules`).
/// Depends 100% on formal code (statement 19%, assumptions 41%, plumbing 40%) of 191 lines.
pub(crate) fn dialer_signature_binds<H: Hash<Term>, K: Exchange<Term, Term, Secret = usize>>(
    hash: &H,
    kex: &K,
    input: &inputs::DialerSignatureBinds,
) -> bool
where
    H::Digest: AsRef<[u8]>,
{
    let a = dialer_syn(hash, kex, &input.a);
    let b = dialer_syn(hash, kex, &input.b);
    if !alike(hash, &a.sig, &b.sig)
        || (input.a.namespace == input.b.namespace
            && input.a.early == input.b.early
            && input.a.now == input.b.now
            && input.a.dialer == input.b.dialer
            && input.a.listener == input.b.listener
            && a.epk == b.epk)
    {
        return true;
    }
    match signed_both(&a.sig, &b.sig) {
        Some(collision) => is_collision(hash, &collision),
        None => false,
    }
}

/// **A listener's signature binds.** (Safety.) A listener's signature fixes the namespace, the
/// version, both timestamps, both identities and both ephemeral keys: two signatures that a
/// verifier cannot tell apart, of listeners that differ in any of these, yield a collision, under
/// any key exchange. A dialer relies on it when it checks a `SynAck`: the signature fixes the
/// dialer's own key and timestamp as the listener received them, so an attacker cannot replace
/// either key or move the answer to another handshake. A transcript that leaves out the `Syn`'s
/// key, as `Unbound` does, lets two listeners that differ only in it sign alike without a
/// collision.
/// Link to production: `handshake::sake::listen_start` proved (`listen_start_matches_rules`).
/// Depends 100% on formal code (statement 17%, assumptions 41%, plumbing 42%) of 259 lines.
pub(crate) fn listener_signature_binds<H: Hash<Term>, K: Exchange<Term, Term, Secret = usize>>(
    hash: &H,
    kex: &K,
    input: &inputs::ListenerSignatureBinds,
) -> bool
where
    H::Digest: AsRef<[u8]>,
{
    let (Some(a), Some(b)) = (
        listener_syn_ack(hash, kex, &input.a),
        listener_syn_ack(hash, kex, &input.b),
    ) else {
        return true;
    };
    let (x, y) = (&input.a, &input.b);
    if !alike(hash, &a.sig, &b.sig)
        || (x.namespace == y.namespace
            && x.early == y.early
            && x.now == y.now
            && x.listener == y.listener
            && x.dialer == y.dialer
            && a.epk == b.epk
            && x.msg.time_ms == y.msg.time_ms
            && x.msg.epk == y.msg.epk)
    {
        return true;
    }
    match signed_both(&a.sig, &b.sig) {
        Some(collision) => is_collision(hash, &collision),
        None => false,
    }
}

/// **The roles sign different transcripts.** (Safety.) No transcript is signed both by a dialer and
/// by a listener: a dialer's signature and a listener's that a verifier cannot tell apart yield a
/// collision, under any key exchange. It rules out reflection, where an attacker passes a
/// participant's signature made in one role as that participant's signature in the other. Both
/// roles sign under the same identity key and commit the same kinds of fields, so only the layout
/// of the two transcripts keeps them apart.
/// Link to production: `handshake::sake::dial_start` proved (`dial_start_matches_rules`), `handshake::sake::listen_start` proved (`listen_start_matches_rules`).
/// Depends 100% on formal code (statement 11%, assumptions 33%, plumbing 56%) of 317 lines.
pub(crate) fn roles_sign_different_transcripts<
    H: Hash<Term>,
    K: Exchange<Term, Term, Secret = usize>,
>(
    hash: &H,
    kex: &K,
    input: &inputs::RolesSignDifferentTranscripts,
) -> bool
where
    H::Digest: AsRef<[u8]>,
{
    let Some(answer) = listener_syn_ack(hash, kex, &input.b) else {
        return true;
    };
    let syn = dialer_syn(hash, kex, &input.a);
    if !alike(hash, &syn.sig, &answer.sig) {
        return true;
    }
    match signed_both(&syn.sig, &answer.sig) {
        Some(collision) => is_collision(hash, &collision),
        None => false,
    }
}

/// **The claims about runs are not empty.** (Liveness.) When each timestamp is inside the other
/// peer's window, the run in which a dialer dials, the listener answers, the dialer finishes and
/// the listener finishes ends with both peers finished with one secret transcript, in either
/// version. Every claim about runs holds vacuously if `execute` never lets a peer finish, for
/// example if the model's actions were wired wrongly; this run shows that it does. It pins the four
/// events and the shared transcript, not only that the run returns.
/// Link to production: `handshake::sake::dial_end` proved (`dial_end_matches_rules`), `handshake::sake::dial_start` proved (`dial_start_matches_rules`), `handshake::sake::listen_end` proved (`listen_end_matches_rules`), `handshake::sake::listen_start` proved (`listen_start_matches_rules`).
/// Depends 100% on formal code (statement 12%, assumptions 64%, plumbing 24%) of 646 lines.
pub(crate) fn handshake_reachable(input: &inputs::HandshakeReachable) -> bool {
    if !within(input.listener_start, input.listener_end, input.dialer_now)
        || !within(input.dialer_start, input.dialer_end, input.listener_now)
    {
        return true;
    }
    let actions = [
        Action::Dial(Dial {
            dialer: input.dialer,
            listener: input.listener,
            namespace: input.namespace,
            early: input.early,
            now: input.dialer_now,
            start: input.dialer_start,
            end: input.dialer_end,
        }),
        Action::Listen(Listen {
            listener: input.listener,
            dialer: input.dialer,
            namespace: input.namespace,
            early: input.early,
            now: input.listener_now,
            start: input.listener_start,
            end: input.listener_end,
            syn: SynRecipe {
                time_ms: input.dialer_now,
                epk: Recipe::Known(0),
                sig: Recipe::Known(1),
            },
        }),
        Action::FinishDial {
            session: 0,
            syn_ack: SynAckRecipe {
                time_ms: input.listener_now,
                epk: Recipe::Known(2),
                sig: Recipe::Known(3),
                confirmation: Recipe::Known(4),
            },
        },
        Action::FinishListen {
            session: 1,
            ack: Recipe::Known(5),
        },
    ];
    both_finished(&execute(&actions), input.dialer, input.listener)
}

/// **A finished dialer was answered by the listener it expects.** (Safety.) On every run, a dialer
/// that finishes a handshake with a listener and a secret transcript finishes one that this
/// listener answered earlier, for this dialer and with this secret transcript, unless the
/// listener's identity key leaked earlier. The secret transcript fixes the namespace, the version,
/// both identities, both timestamps and both ephemeral keys. It rules out impersonating the
/// listener, or a man in the middle, against an attacker who controls the network and every other
/// key. An honest run meets its hypothesis (`handshake_reachable`), and a listener signature that
/// does not cover the dialer's key breaks it (`unbound_keys_admit_man_in_the_middle` in
/// `tests.rs`).
/// Link to production: `handshake::sake::dial_end` proved (`dial_end_matches_rules`), `handshake::sake::dial_start` proved (`dial_start_matches_rules`), `handshake::sake::listen_end` proved (`listen_end_matches_rules`), `handshake::sake::listen_start` proved (`listen_start_matches_rules`).
/// Depends 100% on formal code (statement 9%, assumptions 66%, plumbing 25%) of 631 lines.
pub(crate) fn dialer_authentication(input: &inputs::AtTime) -> bool {
    if too_long(&input.schedule) {
        return true;
    }
    let trace = execute(&input.schedule);
    if input.time >= trace.events.len() {
        return true;
    }
    match &trace.events[input.time] {
        Event::DialFinished {
            dialer,
            listener,
            transcript,
        } => witnessed(
            &trace.events,
            0,
            input.time,
            &Answered {
                listener: *listener,
                dialer: *dialer,
                transcript: transcript.clone(),
            },
        ),
        _ => true,
    }
}

/// **A finished listener was dialed by the dialer it expects.** (Safety.) On every run, a listener
/// that finishes a handshake with a dialer and a secret transcript finishes one that this dialer
/// started earlier with this listener: the dialer kept a transcript that the listener's extends.
/// This holds unless the dialer's identity key leaked earlier. A replayed `Syn` satisfies it: it
/// rests on the dialer's signature. It rules out impersonating the dialer to a listener. Resting on
/// the signature alone, it holds even when what a peer kept leaked, where
/// `listener_key_confirmation` says nothing.
/// Link to production: `handshake::sake::dial_end` proved (`dial_end_matches_rules`), `handshake::sake::dial_start` proved (`dial_start_matches_rules`), `handshake::sake::listen_end` proved (`listen_end_matches_rules`), `handshake::sake::listen_start` proved (`listen_start_matches_rules`).
/// Depends 100% on formal code (statement 11%, assumptions 65%, plumbing 24%) of 640 lines.
pub(crate) fn listener_authentication(input: &inputs::AtTime) -> bool {
    if too_long(&input.schedule) {
        return true;
    }
    let trace = execute(&input.schedule);
    if input.time >= trace.events.len() {
        return true;
    }
    match &trace.events[input.time] {
        Event::ListenFinished {
            listener,
            dialer,
            transcript,
        } => witnessed(
            &trace.events,
            0,
            input.time,
            &Started {
                dialer: *dialer,
                listener: *listener,
                transcript: transcript.clone(),
            },
        ),
        _ => true,
    }
}

/// **A finished dialer's transcript stays secret, even after identity keys leak.** (Safety.) On
/// every run, no recipe computes the secret transcript of a finished dialer, unless the listener's
/// identity key leaked before the finish or what one of the two peers kept for this handshake
/// leaked, at any time: the dialer's ephemeral secret or the listener's secret transcript. Identity
/// keys that leak after the finish do not reveal it. The secret transcript keys the session, so an
/// attacker that computes it reads and forges the dialer's traffic. The signatures alone do not
/// give it: the secret comes from the exchange of ephemeral keys, which an attacker who later
/// learns both identity keys still cannot compute.
/// Link to production: `handshake::sake::dial_end` proved (`dial_end_matches_rules`), `handshake::sake::dial_start` proved (`dial_start_matches_rules`), `handshake::sake::listen_end` proved (`listen_end_matches_rules`), `handshake::sake::listen_start` proved (`listen_start_matches_rules`).
/// Depends 100% on formal code (statement 13%, assumptions 63%, plumbing 24%) of 656 lines.
pub(crate) fn dialer_secrecy(input: &inputs::Secrecy) -> bool {
    if too_long(&input.schedule) {
        return true;
    }
    let trace = execute(&input.schedule);
    if input.time >= trace.events.len() {
        return true;
    }
    match &trace.events[input.time] {
        Event::DialFinished {
            listener,
            transcript,
            ..
        } => kept_secret(&trace, input.time, *listener, transcript, &input.recipe),
        _ => true,
    }
}

/// **A finished listener's transcript stays secret, even after identity keys leak.** (Safety.) On
/// every run, no recipe computes the secret transcript of a finished listener, unless the dialer's
/// identity key leaked before the finish or what one of the two peers kept for this handshake
/// leaked, at any time. As for `dialer_secrecy`, an attacker that computes the transcript reads and
/// forges the listener's traffic. It is stated for every finish of a listener, whether or not its
/// dialer finished, which `dialer_secrecy` does not reach.
/// Link to production: `handshake::sake::dial_end` proved (`dial_end_matches_rules`), `handshake::sake::dial_start` proved (`dial_start_matches_rules`), `handshake::sake::listen_end` proved (`listen_end_matches_rules`), `handshake::sake::listen_start` proved (`listen_start_matches_rules`).
/// Depends 100% on formal code (statement 13%, assumptions 63%, plumbing 24%) of 654 lines.
pub(crate) fn listener_secrecy(input: &inputs::Secrecy) -> bool {
    if too_long(&input.schedule) {
        return true;
    }
    let trace = execute(&input.schedule);
    if input.time >= trace.events.len() {
        return true;
    }
    match &trace.events[input.time] {
        Event::ListenFinished {
            dialer, transcript, ..
        } => kept_secret(&trace, input.time, *dialer, transcript, &input.recipe),
        _ => true,
    }
}

/// **A listener finishes only after its dialer finished.** (Safety.) On every run, a listener that
/// finishes a handshake with a dialer and a secret transcript finishes one that this dialer
/// finished earlier with this listener and this secret transcript. This holds unless, before the
/// listener finished, the dialer's identity key leaked or what one of the two peers kept for this
/// handshake leaked. So replaying a `Syn` does not by itself get a listener to finish. In
/// particular, a listener does not finish on its own `SynAck` confirmation sent back as the
/// dialer's `Ack`: the attacker can send that confirmation in any run, and no dialer finished with
/// that transcript. It closes the gap `listener_authentication` leaves, where a replayed `Syn` gets
/// a listener to answer.
/// Link to production: `handshake::sake::dial_end` proved (`dial_end_matches_rules`), `handshake::sake::dial_start` proved (`dial_start_matches_rules`), `handshake::sake::listen_end` proved (`listen_end_matches_rules`), `handshake::sake::listen_start` proved (`listen_start_matches_rules`).
/// Depends 100% on formal code (statement 13%, assumptions 63%, plumbing 24%) of 659 lines.
pub(crate) fn listener_key_confirmation(input: &inputs::AtTime) -> bool {
    if too_long(&input.schedule) {
        return true;
    }
    let trace = execute(&input.schedule);
    if input.time >= trace.events.len() {
        return true;
    }
    match &trace.events[input.time] {
        Event::ListenFinished {
            listener,
            dialer,
            transcript,
        } => {
            witnessed(
                &trace.events,
                0,
                input.time,
                &Finished {
                    dialer: *dialer,
                    listener: *listener,
                    transcript: transcript.clone(),
                },
            ) || witnessed(
                &trace.events,
                0,
                input.time,
                &SessionLeaked {
                    transcript: transcript.clone(),
                },
            )
        }
        _ => true,
    }
}

/// **No two finishes of one role share a transcript.** (Safety.) On every run, no two finishes of
/// dialers share a secret transcript, and no two finishes of listeners do, whatever leaked. With
/// `dialer_authentication` and `listener_key_confirmation`, each finish has a matching event of its
/// peer that no other finish shares. It rules out replaying a handshake to make a second session
/// finish with a key already in use. It holds because each session commits an ephemeral key of a
/// fresh secret, even when the attacker replays every message; steps that reused a secret would
/// break it.
/// Link to production: `handshake::sake::dial_end` proved (`dial_end_matches_rules`), `handshake::sake::dial_start` proved (`dial_start_matches_rules`), `handshake::sake::listen_end` proved (`listen_end_matches_rules`), `handshake::sake::listen_start` proved (`listen_start_matches_rules`).
/// Depends 100% on formal code (statement 4%, assumptions 70%, plumbing 26%) of 595 lines.
pub(crate) fn injective_agreement(input: &inputs::InjectiveAgreement) -> bool {
    if too_long(&input.schedule) {
        return true;
    }
    let trace = execute(&input.schedule);
    let first = input.first;
    let second = input.second;
    if first >= trace.events.len() || second >= trace.events.len() || first == second {
        return true;
    }
    match (&trace.events[first], &trace.events[second]) {
        (Event::DialFinished { transcript: a, .. }, Event::DialFinished { transcript: b, .. }) => {
            *a != *b
        }
        (
            Event::ListenFinished { transcript: a, .. },
            Event::ListenFinished { transcript: b, .. },
        ) => *a != *b,
        _ => true,
    }
}

/// **A finished handshake stays secret after any later compromise.** (Safety.) On every run, once a
/// dialer and its listener both finished a handshake with one secret transcript, no recipe computes
/// it, unless what one of the two peers kept for this handshake leaked before both finished. The
/// identity keys may leak at any time, even before the handshake. A compromise of anything after both
/// finished does not reveal it: each peer's last step takes what it kept, as production's
/// `dial_end` and `listen_end` take it by value. It rules out recovering a finished session's key
/// by compromising either peer later. A model whose last steps borrowed what was kept, leaving it
/// in the session, would break it.
/// Link to production: `handshake::sake::dial_end` proved (`dial_end_matches_rules`), `handshake::sake::dial_start` proved (`dial_start_matches_rules`), `handshake::sake::listen_end` proved (`listen_end_matches_rules`), `handshake::sake::listen_start` proved (`listen_start_matches_rules`).
/// Depends 100% on formal code (statement 12%, assumptions 64%, plumbing 24%) of 651 lines.
pub(crate) fn erasure(input: &inputs::Erasure) -> bool {
    if too_long(&input.schedule) {
        return true;
    }
    let trace = execute(&input.schedule);
    let dialed = input.dialed;
    let answered = input.answered;
    if dialed >= trace.events.len() || answered >= trace.events.len() {
        return true;
    }
    let (
        Event::DialFinished {
            dialer,
            listener,
            transcript,
        },
        Event::ListenFinished {
            listener: l,
            dialer: d,
            transcript: t,
        },
    ) = (&trace.events[dialed], &trace.events[answered])
    else {
        return true;
    };
    if *l != *listener || *d != *dialer || *t != *transcript {
        return true;
    }
    let both = if dialed < answered { answered } else { dialed };
    witnessed(
        &trace.events,
        0,
        both,
        &SessionLeaked {
            transcript: transcript.clone(),
        },
    ) || !computes(&trace.known, &input.recipe, transcript)
}

/// **A listener rejects the other version.** (Safety.) A listener whose version differs from the
/// dialer's rejects the dialer's `Syn`, in the same namespace, with the same identities and under
/// any key exchange, because the two versions sign different transcripts; if it accepts, the
/// transcript the dialer signed and the one the listener checked collide. It rules out a handshake
/// whose peers run different versions, so the guarantees of each version describe only its own
/// runs. Its hypothesis is met by every honest dialer, and both the committed version and the place
/// of the dialer's identity keep the two transcripts apart.
/// Link to production: `handshake::sake::dial_start` proved (`dial_start_matches_rules`), `handshake::sake::listen_start` proved (`listen_start_matches_rules`).
/// Depends 100% on formal code (statement 21%, assumptions 35%, plumbing 44%) of 307 lines.
pub(crate) fn listener_rejects_other_version<
    H: Hash<Term>,
    K: Exchange<Term, Term, Secret = usize>,
>(
    hash: &H,
    kex: &K,
    input: &inputs::Handshake,
) -> bool
where
    H::Digest: AsRef<[u8]>,
{
    let terms = Hashed { hash };
    let dialer_signer = Signer(input.dialer);
    let listener_signer = Signer(input.listener);
    let dialer_identity = Keyed {
        hash,
        identity: symbolic::identity(input.dialer),
    };
    let listener_identity = Keyed {
        hash,
        identity: symbolic::identity(input.listener),
    };
    let (_, _, syn) = dial_start(
        &Native,
        kex,
        Context {
            early: input.early,
            transcript: symbolic::start(input.namespace, input.early),
            now: input.dialer_now,
            window: &Window { start: 0, end: 0 },
            signer: &dialer_signer,
            peer: &listener_identity,
        },
        Draw(input.dialer_secret),
    );
    let checked = listen_checks(
        !input.early,
        &symbolic::start(input.namespace, !input.early),
        &listener_signer,
        &dialer_identity.identity,
        &syn,
    );
    let context = Context {
        early: !input.early,
        transcript: symbolic::start(input.namespace, !input.early),
        now: input.listener_now,
        window: &input.listener_window,
        signer: &listener_signer,
        peer: &dialer_identity,
    };
    match listen_start(
        &Native,
        kex,
        &terms,
        context,
        Draw(input.listener_secret),
        &syn,
    ) {
        Ok(_) => match signed_against(&syn.sig, checked) {
            Some(collision) => is_collision(hash, &collision),
            None => false,
        },
        Err(_) => true,
    }
}

/// **A dialer rejects the other version.** (Safety.) A dialer rejects every answer of a listener
/// whose version differs from its own, whatever `Syn` the listener answered and whatever the key
/// exchange; if it accepts, the transcript the listener signed and the one the dialer checked
/// collide. With `listener_rejects_other_version` it rules out a handshake whose peers run
/// different versions, in either direction. It covers every `Syn`, including one the attacker
/// forged for the listener's version, not only the dialer's own.
/// Link to production: `handshake::sake::dial_end` proved (`dial_end_matches_rules`), `handshake::sake::dial_start` proved (`dial_start_matches_rules`), `handshake::sake::listen_start` proved (`listen_start_matches_rules`).
/// Depends 100% on formal code (statement 21%, assumptions 31%, plumbing 48%) of 338 lines.
pub(crate) fn dialer_rejects_other_version<H: Hash<Term>, K: Exchange<Term, Term, Secret = usize>>(
    hash: &H,
    kex: &K,
    input: &inputs::DialerRejectsOtherVersion,
) -> bool
where
    H::Digest: AsRef<[u8]>,
{
    let run = &input.run;
    let terms = Hashed { hash };
    let dialer_signer = Signer(run.dialer);
    let listener_signer = Signer(run.listener);
    let dialer_identity = Keyed {
        hash,
        identity: symbolic::identity(run.dialer),
    };
    let listener_identity = Keyed {
        hash,
        identity: symbolic::identity(run.listener),
    };
    let (secret, kept, _) = dial_start(
        &Native,
        kex,
        Context {
            early: run.early,
            transcript: symbolic::start(run.namespace, run.early),
            now: run.dialer_now,
            window: &run.dialer_window,
            signer: &dialer_signer,
            peer: &listener_identity,
        },
        Draw(run.dialer_secret),
    );
    let context = Context {
        early: !run.early,
        transcript: symbolic::start(run.namespace, !run.early),
        now: run.listener_now,
        window: &run.listener_window,
        signer: &listener_signer,
        peer: &dialer_identity,
    };
    match listen_start(
        &Native,
        kex,
        &terms,
        context,
        Draw(run.listener_secret),
        &input.msg,
    ) {
        Ok((_, syn_ack)) => {
            let checked = dial_checks(&kept, syn_ack.time_ms, &syn_ack.epk);
            match dial_end(
                &Native,
                kex,
                &terms,
                secret,
                kept,
                &listener_identity,
                &run.dialer_window,
                &syn_ack,
            ) {
                Ok(_) => match signed_against(&syn_ack.sig, checked) {
                    Some(collision) => is_collision(hash, &collision),
                    None => false,
                },
                Err(_) => true,
            }
        }
        Err(_) => true,
    }
}

/// **A peer rejects a key of small order.** (Safety.) A listener that accepts a `Syn` has a
/// dialer's key that is not of small order, in any encoding, and so does a dialer that accepts a
/// `SynAck`: the exchange with it would not be contributory. Such an exchange yields a secret the
/// attacker knows without any secret key, so accepting it hands the attacker the session key. It
/// holds only because both steps reject when `exchange` fails; a step that ignored its result would
/// break it.
/// Link to production: `handshake::sake::dial_end` proved (`dial_end_matches_rules`), `handshake::sake::listen_start` proved (`listen_start_matches_rules`).
/// Depends 100% on formal code (statement 18%, assumptions 44%, plumbing 38%) of 286 lines.
pub(crate) fn steps_reject_low_order<H: Hash<Term>>(
    hash: &H,
    input: &inputs::StepsRejectLowOrder<H::Digest>,
) -> bool
where
    H::Digest: AsRef<[u8]>,
{
    let listen = &input.listen;
    let terms = Hashed { hash };
    let peer = Keyed {
        hash,
        identity: input.peer.clone(),
    };
    let context = Context {
        early: listen.early,
        transcript: listen.transcript.clone(),
        now: listen.now,
        window: &listen.window,
        signer: &listen.signer,
        peer: &peer,
    };
    if accepts(&listen_start(
        &Native,
        &Native,
        &terms,
        context,
        Draw(listen.fresh),
        &input.syn,
    )) && low_order(&input.syn.epk)
    {
        return false;
    }
    match dial_end(
        &Native,
        &Native,
        &terms,
        input.secret,
        input.kept.clone(),
        &peer,
        &listen.window,
        &input.syn_ack,
    ) {
        Ok(_) => !low_order(&input.syn_ack.epk),
        Err(_) => true,
    }
}

/// **A listener rejects a re-encoded key.** (Safety.) The key of an honest dialer's `Syn` replaced
/// by any other key makes its listener reject the `Syn`, under any key exchange, even a key that
/// gives the same secret, such as the same point in other bytes: the dialer's signature covers the
/// bytes of its key, not the point. If the listener accepts, the transcript the dialer signed and
/// the one the listener checked collide. The transcript commits the key's bytes, so a listener that
/// accepted other bytes would commit a key the dialer never signed and end with a transcript the
/// dialer does not compute. Since a re-encoded key gives the same secret, only the signature over
/// the bytes stops it.
/// Link to production: `handshake::sake::dial_start` proved (`dial_start_matches_rules`), `handshake::sake::listen_start` proved (`listen_start_matches_rules`).
/// Depends 100% on formal code (statement 23%, assumptions 34%, plumbing 43%) of 316 lines.
pub(crate) fn listener_rejects_reencoded_key<
    H: Hash<Term>,
    K: Exchange<Term, Term, Secret = usize>,
>(
    hash: &H,
    kex: &K,
    input: &inputs::ListenerRejectsReencodedKey,
) -> bool
where
    H::Digest: AsRef<[u8]>,
{
    let run = &input.run;
    let terms = Hashed { hash };
    let dialer_signer = Signer(run.dialer);
    let listener_signer = Signer(run.listener);
    let dialer_identity = Keyed {
        hash,
        identity: symbolic::identity(run.dialer),
    };
    let listener_identity = Keyed {
        hash,
        identity: symbolic::identity(run.listener),
    };
    let (_, _, syn) = dial_start(
        &Native,
        kex,
        Context {
            early: run.early,
            transcript: symbolic::start(run.namespace, run.early),
            now: run.dialer_now,
            window: &Window { start: 0, end: 0 },
            signer: &dialer_signer,
            peer: &listener_identity,
        },
        Draw(run.dialer_secret),
    );
    if input.epk == syn.epk {
        return true;
    }
    let forged = Syn {
        time_ms: syn.time_ms,
        epk: input.epk.clone(),
        sig: syn.sig,
    };
    let checked = listen_checks(
        run.early,
        &symbolic::start(run.namespace, run.early),
        &listener_signer,
        &dialer_identity.identity,
        &forged,
    );
    let context = Context {
        early: run.early,
        transcript: symbolic::start(run.namespace, run.early),
        now: run.listener_now,
        window: &run.listener_window,
        signer: &listener_signer,
        peer: &dialer_identity,
    };
    match listen_start(
        &Native,
        kex,
        &terms,
        context,
        Draw(run.listener_secret),
        &forged,
    ) {
        Ok(_) => match signed_against(&forged.sig, checked) {
            Some(collision) => is_collision(hash, &collision),
            None => false,
        },
        Err(_) => true,
    }
}

/// **A listener draws its ephemeral secret only after the dialer's signature verifies.** (Safety.)
/// When production's public `listen_start` rejects a `Syn` for its timestamp or signature, it
/// rejects it the same way when it is given a random number generator that panics when it is used,
/// for every implementation of the transcript, X25519 and codec functions it calls. So a forged or
/// stale `Syn` costs the listener no draw and no key generation, which bounds the work an attacker
/// forces with `Syn`s it cannot sign. A listener that drew first, as `dial_start` does, reaches
/// the panicking generator on every such `Syn` and breaks the claim.
/// The step it compares with may draw any ephemeral secret (`Draws`).
/// Link to production: calls `Context::new`, `Names::new`, `handshake::sake::listen_start`.
/// Depends 39% on formal code (statement 4%, assumptions 28%, plumbing 7%) of 431 lines.
#[cfg(any(test, feature = "fuzz", lawful))]
pub(crate) fn listen_draws_after_verifying(input: &inputs::Listen) -> bool {
    let first = protocol::listen_start(
        Draws::new(input.listener.secret),
        public_context(&input.listener),
        names(&input.listener),
        syn(&input.msg),
    );
    if !rejects_syn(&first) {
        return true;
    }
    let second = protocol::listen_start(
        Refuses,
        public_context(&input.listener),
        names(&input.listener),
        syn(&input.msg),
    );
    rejected_alike(&first, &second)
}

/// **A listener accepts only a timely `Syn` of the dialer it expects.** (Safety.) When production's
/// public `listen_start` accepts a `Syn`, its timestamp is inside the listener's accepted range
/// and its signature verifies under the identity key of the dialer the listener expects, for every
/// implementation of the transcript, X25519 and codec functions it calls. It rules out a listener
/// that answers a `Syn` of another identity or from outside its range. A step that skipped the
/// range or verified against a key other than the expected dialer's would break it.
/// The step may draw any ephemeral secret, and draws nothing else (`Draws`).
/// Link to production: calls `Context::new`, `Names::new`, `handshake::sake::listen_start`.
/// Depends 34% on formal code (statement 5%, assumptions 25%, plumbing 4%) of 402 lines.
#[cfg(any(test, feature = "fuzz", lawful))]
pub(crate) fn listen_accepts_only(input: &inputs::Listen) -> bool {
    let listener = &input.listener;
    match protocol::listen_start(
        Draws::new(listener.secret),
        public_context(listener),
        names(listener),
        syn(&input.msg),
    ) {
        Ok(_) => {
            within(listener.start, listener.end, input.msg.time_ms)
                && signs_as(&input.msg.sig, listener.remote)
        }
        Err(_) => true,
    }
}

/// **A dialer accepts only a timely `SynAck` of the listener it expects.** (Safety.) When
/// production's public `dial_end` accepts a `SynAck` after `dial_start`, its timestamp is inside
/// the dialer's accepted range and its signature verifies under the identity key of the listener
/// the dialer expects, for every implementation of the transcript, X25519 and codec functions they
/// call. It rules out a dialer that finishes on an impersonated or stale answer. A step that skipped
/// the range or verified against a key other than the expected listener's would break it. Unlike
/// the claims about runs, it does not say which transcript the signature covers: the signatures
/// here name only their signer, and the transcript is opaque.
/// The step may draw any ephemeral secret, and draws nothing else (`Draws`).
/// Link to production: calls `Context::new`, `Names::new`, `handshake::sake::dial_end`, `handshake::sake::dial_start`.
/// Depends 32% on formal code (statement 5%, assumptions 22%, plumbing 5%) of 452 lines.
#[cfg(any(test, feature = "fuzz", lawful))]
pub(crate) fn dial_accepts_only(input: &inputs::Dial) -> bool {
    let dialer = &input.dialer;
    let (state, _) = protocol::dial_start(
        Draws::new(dialer.secret),
        public_context(dialer),
        names(dialer),
    );
    match protocol::dial_end(state, syn_ack(&input.msg)) {
        Ok(_) => {
            within(dialer.start, dialer.end, input.msg.time_ms)
                && signs_as(&input.msg.sig, dialer.remote)
        }
        Err(_) => true,
    }
}

/// **Production `protocol::dial_start` matches `rules::dial_start`.** (Refinement.) On every
/// peer context, production's public `dial_start` produces the same ephemeral key, transcript,
/// peer identity, timestamp window, and `Syn` message as `rules::dial_start` instantiated with
/// production's BLAKE3 transcript and X25519 key exchange.
/// The step may draw any ephemeral secret, and draws nothing else (`Draws`).
/// Link to production: calls `Context::new`, `Names::new`, `Transcript::commit`, `handshake::sake::dial_start`.
/// Depends 49% on formal code (statement 5%, assumptions 31%, plumbing 13%) of 550 lines.
#[cfg(any(test, feature = "fuzz", lawful))]
pub(crate) fn dial_start_matches_rules(peer: &inputs::Peer) -> bool {
    let (state, msg) =
        protocol::dial_start(Draws::new(peer.secret), public_context(peer), names(peer));
    let (version, mut transcript, now, ok_timestamps, signer, remote) =
        public_context(peer).into_parts();
    version.commit_names_for_formal(&mut transcript, &peer.local_name, &peer.peer_name);
    let window = Window {
        start: ok_timestamps.start,
        end: ok_timestamps.end,
    };
    let rctx = Context {
        early: version.early(),
        transcript,
        now,
        window: &window,
        signer: &signer,
        peer: &remote,
    };
    let (r_secret, r_transcript, r_msg) =
        dial_start(&Scheme, &Scheme, rctx, Draws::new(peer.secret));
    let (time_ms, epk, sig) = msg.into_parts();
    same_epk(&state.dk().public(), &r_secret.public())
        && same_transcript(state.transcript(), &r_transcript)
        && participant(&state.peer_identity().0) == peer.remote
        && state.ok_timestamps().start == peer.start
        && state.ok_timestamps().end == peer.end
        && time_ms == r_msg.time_ms
        && same_epk(&epk, &r_msg.epk)
        && participant(&sig.0) == participant(&r_msg.sig.0)
}

/// **Production `protocol::listen_start` matches `rules::listen_start`.** (Refinement.) On every
/// listener context and `Syn`, production's public `listen_start` produces the same secret
/// transcript and `SynAck` (or the same rejection reason) as `rules::listen_start` instantiated
/// with production's BLAKE3 transcript and X25519 key exchange.
/// The step may draw any ephemeral secret, and draws nothing else (`Draws`).
/// Link to production: calls `Context::new`, `Names::new`, `Transcript::commit`, `handshake::sake::listen_start`.
/// Depends 54% on formal code (statement 7%, assumptions 28%, plumbing 19%) of 644 lines.
#[cfg(any(test, feature = "fuzz", lawful))]
pub(crate) fn listen_start_matches_rules(input: &inputs::Listen) -> bool {
    let listener = &input.listener;
    let prod = protocol::listen_start(
        Draws::new(listener.secret),
        public_context(listener),
        names(listener),
        syn(&input.msg),
    );
    let (version, mut transcript, now, ok_timestamps, signer, remote) =
        public_context(listener).into_parts();
    version.commit_names_for_formal(&mut transcript, &listener.peer_name, &listener.local_name);
    let window = Window {
        start: ok_timestamps.start,
        end: ok_timestamps.end,
    };
    let rctx = Context {
        early: version.early(),
        transcript,
        now,
        window: &window,
        signer: &signer,
        peer: &remote,
    };
    let model = listen_start(
        &Scheme,
        &Scheme,
        &Scheme,
        rctx,
        Draws::new(listener.secret),
        &rules_syn(&input.msg),
    );
    match (prod, model) {
        (Ok((state, msg)), Ok((r_transcript, r_msg))) => {
            let (time_ms, epk, sig, confirmation) = msg.into_parts();
            same_transcript(state.transcript(), &r_transcript)
                && time_ms == r_msg.time_ms
                && same_epk(&epk, &r_msg.epk)
                && participant(&sig.0) == participant(&r_msg.sig.0)
                && same_summary(&confirmation, &r_msg.confirmation)
        }
        (Err(e), Err(r)) => same_rejection(&e, r, input.msg.time_ms, listener.start, listener.end),
        _ => false,
    }
}

/// **Production `protocol::dial_end` matches `rules::dial_end`.** (Refinement.) After
/// `dial_start`, on every `SynAck`, production's public `dial_end` produces the same `Ack`
/// confirmation and final transcript (or the same rejection reason) as `rules::dial_end`
/// instantiated with production's BLAKE3 transcript and X25519 key exchange.
/// The step may draw any ephemeral secret, and draws nothing else (`Draws`).
/// Link to production: calls `Context::new`, `Names::new`, `handshake::sake::dial_end`, `handshake::sake::dial_start`.
/// Depends 51% on formal code (statement 6%, assumptions 26%, plumbing 19%) of 699 lines.
#[cfg(any(test, feature = "fuzz", lawful))]
pub(crate) fn dial_end_matches_rules(input: &inputs::Dial) -> bool {
    let dialer = &input.dialer;
    let (state, _) = protocol::dial_start(
        Draws::new(dialer.secret),
        public_context(dialer),
        names(dialer),
    );
    let prod = protocol::dial_end(state, syn_ack(&input.msg));

    let (version, mut transcript, now, ok_timestamps, signer, remote) =
        public_context(dialer).into_parts();
    version.commit_names_for_formal(&mut transcript, &dialer.local_name, &dialer.peer_name);
    let window = Window {
        start: ok_timestamps.start,
        end: ok_timestamps.end,
    };
    let rctx = Context {
        early: version.early(),
        transcript,
        now,
        window: &window,
        signer: &signer,
        peer: &remote,
    };
    let (r_secret, r_transcript, _) = dial_start(&Scheme, &Scheme, rctx, Draws::new(dialer.secret));
    let peer_key = Key([dialer.remote]);
    let model = dial_end(
        &Scheme,
        &Scheme,
        &Scheme,
        r_secret,
        r_transcript,
        &peer_key,
        &window,
        &rules_syn_ack(&input.msg),
    );
    match (prod, model) {
        (Ok((ack, transcript)), Ok((r_conf, r_transcript))) => {
            same_summary(ack.confirmation(), &r_conf) && same_transcript(&transcript, &r_transcript)
        }
        (Err(e), Err(r)) => same_rejection(&e, r, input.msg.time_ms, dialer.start, dialer.end),
        _ => false,
    }
}

/// **Production `protocol::listen_end` matches `rules::listen_end`.** (Refinement.) On every
/// listener state and `Ack`, production's public `listen_end` produces the same final transcript
/// (or rejects with `InvalidConfirmation`) as `rules::listen_end` instantiated with production's
/// BLAKE3 transcript.
/// Link to production: calls `Context::new`, `handshake::sake::listen_end`.
/// Depends 27% on formal code (statement 7%, assumptions 7%, plumbing 13%) of 208 lines.
#[cfg(any(test, feature = "fuzz", lawful))]
pub(crate) fn listen_end_matches_rules(input: &inputs::ListenEnd) -> bool {
    let (_, transcript1, _, _, _, _) = public_context(&input.listener).into_parts();
    let prod = protocol::listen_end(
        protocol::ListenState::new(transcript1),
        protocol::Ack::new(input.confirmation),
    );
    let (_, transcript2, _, _, _, _) = public_context(&input.listener).into_parts();
    let model = listen_end(&Scheme, transcript2, &input.confirmation);
    match (prod, model) {
        (Ok(t1), Some(t2)) => same_transcript(&t1, &t2),
        (Err(Error::InvalidConfirmation), None) => true,
        _ => false,
    }
}

#[path = "claims/attacker.rs"]
pub(crate) mod attacker;
#[path = "claims/inputs.rs"]
pub(crate) mod inputs;
#[path = "claims/terms.rs"]
pub(crate) mod terms;
