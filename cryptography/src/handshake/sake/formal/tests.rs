//! Runs of the symbolic handshake, and a differential test against production's public steps.

use super::{
    super::{Context as Ctx, dial_start, listen_start, protocol},
    claims::{
        self,
        attacker::{
            Action, Dial, Listen, Recipe, SynAckRecipe, SynRecipe, Unbound, derive,
            man_in_the_middle,
        },
        inputs,
    },
    environment::{
        harness::{names, public_context, syn as harness_syn},
        model::{
            instance::{Draw, Hashed, Keyed, Native, Signer},
            public::{Draws, Sig},
            symbolic::{self, Term},
            trace::{Event, Trace, execute},
        },
        rules::{self, Context, Syn, Terms, Window},
    },
    fuzz::{
        Claim, Constant, Outcome, Rendered, Scenario, check_all, copy_syn, honest, honest_public,
        key, production, run_production, run_symbolic, symbolic as outcome, version,
    },
};
use crate::{Signer as _, ed25519, formal_hash::Hash};
use commonware_utils::test_rng;

const fn dial(dialer: u64, listener: u64) -> Action {
    Action::Dial(Dial {
        dialer,
        listener,
        namespace: 7,
        early: true,
        now: 10,
        start: 0,
        end: 100,
    })
}

const fn listen(listener: u64, dialer: u64, syn: SynRecipe) -> Action {
    Action::Listen(Listen {
        listener,
        dialer,
        namespace: 7,
        early: true,
        now: 20,
        start: 0,
        end: 100,
        syn,
    })
}

/// The `Syn` whose key and signature are the `i`-th and next known terms, at 10 ms.
const fn syn_at(i: usize) -> SynRecipe {
    SynRecipe {
        time_ms: 10,
        epk: Recipe::Known(i),
        sig: Recipe::Known(i + 1),
    }
}

/// The dialer of session `session` reads the `SynAck` whose fields are the `i`-th and next two
/// known terms, at 20 ms.
const fn finish_dial(session: usize, i: usize) -> Action {
    Action::FinishDial {
        session,
        syn_ack: SynAckRecipe {
            time_ms: 20,
            epk: Recipe::Known(i),
            sig: Recipe::Known(i + 1),
            confirmation: Recipe::Known(i + 2),
        },
    }
}

/// The listener of session `session` reads the `i`-th known term as the dialer's confirmation.
const fn finish_listen(session: usize, i: usize) -> Action {
    Action::FinishListen {
        session,
        ack: Recipe::Known(i),
    }
}

/// An honest dialer 1 and listener 2 in namespace 7, each inside the other's window.
const fn handshake(early: bool) -> inputs::Handshake {
    inputs::Handshake {
        namespace: 7,
        early,
        dialer: 1,
        listener: 2,
        dialer_now: 10,
        dialer_window: Window { start: 0, end: 100 },
        dialer_secret: 0,
        listener_now: 20,
        listener_window: Window { start: 0, end: 100 },
        listener_secret: 1,
    }
}

fn finishes(trace: &Trace) -> Vec<(bool, Term)> {
    trace
        .events
        .iter()
        .filter_map(|event| match event {
            Event::DialFinished { transcript, .. } => Some((true, transcript.clone())),
            Event::ListenFinished { transcript, .. } => Some((false, transcript.clone())),
            _ => None,
        })
        .collect()
}

#[test]
fn honest_run_finishes_with_one_transcript() {
    let trace = execute(&[
        dial(1, 2),
        listen(2, 1, syn_at(0)),
        finish_dial(0, 2),
        finish_listen(1, 5),
    ]);
    let finished = finishes(&trace);
    assert_eq!(finished.len(), 2);
    assert!(finished[0].0 && !finished[1].0);
    assert!(finished[0].1 == finished[1].1);
    // The attacker learned every field of the three messages: two, three and one.
    assert_eq!(trace.known.len(), 6);
}

#[test]
fn listener_rejects_wrong_dialer_and_session_finishes_once() {
    let trace = execute(&[
        dial(1, 2),
        // The listener expects participant 3, so the signature of 1 does not verify.
        listen(2, 3, syn_at(0)),
        listen(2, 1, syn_at(0)),
        finish_dial(0, 2),
        // A second finish from the same session is refused.
        finish_dial(0, 2),
    ]);
    let finished = finishes(&trace);
    assert_eq!(finished.len(), 1);
}

#[test]
fn attacker_learns_transcript_only_through_a_leak() {
    let mut actions = vec![dial(1, 2), listen(2, 1, syn_at(0)), finish_dial(0, 2)];
    let trace = execute(&actions);
    let transcript = finishes(&trace)[0].1.clone();
    // The listener's signature, the fourth known term, reveals what it signs, but that is not the
    // secret transcript.
    let guess = Recipe::Signed(Box::new(Recipe::Known(3)));
    assert!(derive(&trace.known, &guess).is_some());
    assert!(derive(&trace.known, &guess) != Some(transcript.clone()));
    for recipe in [guess, Recipe::Known(4)] {
        assert!(claims::dialer_secrecy(&inputs::Secrecy {
            schedule: actions.clone(),
            time: 2,
            recipe,
        }));
    }
    // A compromise of the listener's session leaks it, as the seventh known term.
    actions.push(Action::CompromiseSession(1));
    let trace = execute(&actions);
    assert!(derive(&trace.known, &Recipe::Known(6)) == Some(transcript));
}

#[test]
fn claims_hold_on_small_runs() {
    let honest = [
        dial(1, 2),
        listen(2, 1, syn_at(0)),
        finish_dial(0, 2),
        finish_listen(1, 5),
    ];
    let leaky = [
        Action::CompromiseKey(2),
        dial(1, 2),
        Action::Fresh,
        Action::FinishDial {
            session: 0,
            syn_ack: SynAckRecipe {
                time_ms: 20,
                epk: Recipe::Ephemeral(Box::new(Recipe::Known(2))),
                sig: Recipe::Known(1),
                confirmation: Recipe::Known(1),
            },
        },
        Action::CompromiseSession(0),
    ];
    // The attacker re-encodes the dialer's key, which the listener rejects, and answers with a
    // point of small order, which the dialer rejects.
    let malleable = [
        dial(1, 2),
        listen(
            2,
            1,
            SynRecipe {
                time_ms: 10,
                epk: Recipe::Encode(Box::new(Recipe::Known(0)), 1),
                sig: Recipe::Known(1),
            },
        ),
        Action::FinishDial {
            session: 0,
            syn_ack: SynAckRecipe {
                time_ms: 20,
                epk: Recipe::LowOrder(0),
                sig: Recipe::Known(1),
                confirmation: Recipe::Known(1),
            },
        },
    ];
    let trace = execute(&malleable);
    assert!(finishes(&trace).is_empty());
    assert!(
        !trace
            .events
            .iter()
            .any(|event| matches!(event, Event::ListenAnswered { .. }))
    );
    // Both identity keys leak first, and then the session that ended the handshake.
    let exposed = [
        Action::CompromiseKey(1),
        Action::CompromiseKey(2),
        dial(1, 2),
        listen(2, 1, syn_at(2)),
        finish_dial(0, 4),
        finish_listen(1, 7),
        Action::CompromiseSession(0),
        Action::CompromiseSession(1),
    ];
    assert_eq!(finishes(&execute(&exposed)).len(), 2);
    for actions in [&honest[..], &leaky[..], &malleable[..], &exposed[..]] {
        for time in 0..8 {
            let at = inputs::AtTime {
                schedule: actions.to_vec(),
                time,
            };
            assert!(claims::dialer_authentication(&at));
            assert!(claims::listener_authentication(&at));
            assert!(claims::listener_key_confirmation(&at));
            for n in 0..8 {
                let secrecy = inputs::Secrecy {
                    schedule: actions.to_vec(),
                    time,
                    recipe: Recipe::Known(n),
                };
                assert!(claims::dialer_secrecy(&secrecy));
                assert!(claims::listener_secrecy(&secrecy));
                assert!(claims::injective_agreement(&inputs::InjectiveAgreement {
                    schedule: actions.to_vec(),
                    first: time,
                    second: n,
                }));
                assert!(claims::erasure(&inputs::Erasure {
                    schedule: actions.to_vec(),
                    dialed: time,
                    answered: n,
                    recipe: Recipe::Known(n),
                }));
            }
        }
    }
    for early in [false, true] {
        assert!(claims::handshake_reachable(&inputs::HandshakeReachable {
            namespace: 7,
            early,
            dialer: 1,
            listener: 2,
            dialer_now: 10,
            dialer_start: 0,
            dialer_end: 100,
            listener_now: 20,
            listener_start: 0,
            listener_end: 100,
        }));
        assert!(claims::handshake_completes(
            &Rendered,
            &super::fuzz::completes(&handshake(early))
        ));
    }
}

/// Production's public steps and the hashed instance accept and reject the same messages, for
/// the same reason, on every combination of namespaces, versions, expected peers and timestamps
/// below. This checks the glue in `protocol.rs` that the proofs do not cover: the version's flag,
/// the window built from the accepted range, and the mapping of rejections to errors.
#[test]
fn production_and_model_agree() {
    let windows = [(0, 100), (11, 100), (0, 10)];
    let mut runs = 0;
    let mut completed = 0;
    for dialer_namespace in [1, 2] {
        for dialer_v1 in [false, true] {
            for listener_v1 in [false, true] {
                for dialer_expects in [2, 3] {
                    for listener_expects in [1, 3] {
                        for dialer_window in windows {
                            for listener_window in windows {
                                let s = Scenario {
                                    dialer_namespace,
                                    listener_namespace: 1,
                                    dialer_v1,
                                    listener_v1,
                                    dialer: 1,
                                    listener: 2,
                                    dialer_expects,
                                    listener_expects,
                                    dialer_now: 10,
                                    dialer_window,
                                    listener_now: 10,
                                    listener_window,
                                };
                                let model = run_symbolic(&s);
                                assert_eq!(run_production(&s), model);
                                runs += 1;
                                if model.len() == 3 && model[2] == Outcome::Accepted {
                                    completed += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(runs, 288);
    // Both versions complete when everything matches and both timestamps are inside the windows.
    assert_eq!(completed, 2);
}

/// The claims about single steps hold on the messages of an honest run, and on those messages
/// with each field replaced, for a hash without collisions and for one where every comparison
/// collides.
#[test]
fn step_claims_hold() {
    step_claims_hold_for(&Rendered);
    step_claims_hold_for(&Constant);
}

fn step_claims_hold_for<H: Hash<Term, Digest = Vec<u8>>>(hash: &H) {
    let window = || Window { start: 0, end: 100 };
    let dialer = Signer(1);
    let listener = Signer(2);
    let hashed = Hashed { hash };
    for early in [false, true] {
        let (secret, kept, syn) = rules::dial_start(
            &Native,
            &Native,
            Context {
                early,
                transcript: symbolic::start(7, early),
                now: 10,
                window: &window(),
                signer: &dialer,
                peer: &Keyed {
                    hash,
                    identity: symbolic::identity(2),
                },
            },
            Draw(0),
        );
        let (_, _) = rules::listen_start(
            &Native,
            &Native,
            &hashed,
            Context {
                early,
                transcript: symbolic::start(7, early),
                now: 20,
                window: &window(),
                signer: &listener,
                peer: &Keyed {
                    hash,
                    identity: symbolic::identity(1),
                },
            },
            Draw(1),
            &syn,
        )
        .unwrap_or_else(|_| panic!("the listener answers"));
        let syns = [
            rules::Syn {
                time_ms: syn.time_ms,
                epk: syn.epk.clone(),
                sig: syn.sig.clone(),
            },
            rules::Syn {
                time_ms: 200,
                epk: syn.epk.clone(),
                sig: syn.sig.clone(),
            },
            rules::Syn {
                time_ms: syn.time_ms,
                epk: Term::Ephemeral(5, 0),
                sig: syn.sig,
            },
        ];
        let listen = || inputs::ListenStep {
            early,
            transcript: symbolic::start(7, early),
            now: 20,
            window: window(),
            signer: Signer(listener.0),
            fresh: 1,
        };
        let listener_run = |dialer: &Term, msg: &Syn<Term, Term>| inputs::ListenerRun {
            namespace: 7,
            early,
            now: 20,
            window: window(),
            listener: 2,
            dialer: dialer.clone(),
            secret: 1,
            msg: copy_syn(msg),
        };
        let dialer_run = |early| inputs::DialerRun {
            namespace: 7,
            early,
            now: 10,
            dialer: 1,
            listener: symbolic::identity(2),
            secret: 0,
        };
        for msg in &syns {
            for expects in [1, 3] {
                let peer = symbolic::identity(expects);
                assert!(claims::listener_signature_binds(
                    hash,
                    &Native,
                    &inputs::ListenerSignatureBinds {
                        a: listener_run(&peer, msg),
                        b: listener_run(&peer, &syns[0]),
                    }
                ));
                assert!(claims::roles_sign_different_transcripts(
                    hash,
                    &Native,
                    &inputs::RolesSignDifferentTranscripts {
                        a: dialer_run(early),
                        b: listener_run(&peer, msg),
                    }
                ));
                assert!(claims::dialer_rejects_other_version(
                    hash,
                    &Native,
                    &inputs::DialerRejectsOtherVersion {
                        run: handshake(early),
                        msg: copy_syn(msg),
                    }
                ));
            }
        }
        for other in [false, true] {
            assert!(claims::dialer_signature_binds(
                hash,
                &Native,
                &inputs::DialerSignatureBinds {
                    a: dialer_run(early),
                    b: dialer_run(other),
                }
            ));
        }
        assert!(claims::listener_rejects_other_version(
            hash,
            &Native,
            &handshake(early)
        ));
        for epk in [
            Term::Ephemeral(0, 0),
            Term::Ephemeral(0, 1),
            Term::Ephemeral(4, 1),
            Term::LowOrder(0),
            Term::Time(3),
        ] {
            assert!(claims::listener_rejects_reencoded_key(
                hash,
                &Native,
                &inputs::ListenerRejectsReencodedKey {
                    run: handshake(early),
                    epk: epk.clone(),
                }
            ));
            let syn = rules::Syn {
                time_ms: 10,
                epk: epk.clone(),
                sig: Term::Signature(Box::new(Term::Key(1)), Box::new(Term::Time(0))),
            };
            let syn_ack = rules::SynAck {
                time_ms: 20,
                epk,
                sig: Term::Signature(Box::new(Term::Key(1)), Box::new(Term::Time(0))),
                confirmation: hash.hash(&Term::Time(0)),
            };
            assert!(claims::steps_reject_low_order(
                hash,
                &inputs::StepsRejectLowOrder {
                    listen: listen(),
                    peer: symbolic::identity(1),
                    syn,
                    secret,
                    kept: kept.clone(),
                    syn_ack,
                }
            ));
        }
    }
}

/// The equivalence of keys: every encoding of a fresh value's key gives the same secret, a point
/// of small order gives none, and a transcript commits the encoding.
/// Whether X25519 reads keys `a` and `b` as the same point once it clears the cofactor.
fn equivalent(a: &Term, b: &Term) -> bool {
    symbolic::class(a) == symbolic::class(b)
}

#[test]
fn secrets_depend_on_the_class_and_transcripts_on_the_bytes() {
    let keys = [
        Term::Ephemeral(4, 0),
        Term::Ephemeral(4, 9),
        Term::Ephemeral(5, 0),
        Term::LowOrder(0),
        Term::LowOrder(7),
        Term::Time(3),
    ];
    for a in &keys {
        for b in &keys {
            if equivalent(a, b) {
                assert!(symbolic::shared(2, a) == symbolic::shared(2, b));
            }
            let mut ta = symbolic::start(7, true);
            let mut tb = symbolic::start(7, true);
            Native.ephemeral(&mut ta, a);
            Native.ephemeral(&mut tb, b);
            assert_eq!(ta == tb, a == b);
        }
    }
    assert!(equivalent(&keys[0], &keys[1]));
    assert!(!equivalent(&keys[0], &keys[2]));
    assert!(equivalent(&keys[3], &keys[4]));
    assert!(symbolic::shared(2, &keys[3]).is_none());
    assert!(symbolic::shared(2, &keys[0]).is_some());
}

/// X25519 reads several byte strings as one point, as `symbolic::class` models: it ignores the
/// top bit and reduces a coordinate modulo the field's prime, so re-encoded keys give the same
/// secret; and a point of small order gives the all-zero secret, which production rejects as not
/// contributory.
#[test]
fn x25519_reads_equivalent_keys_as_one_point() {
    let scalar = [7u8; 32];
    let base = x25519_dalek::X25519_BASEPOINT_BYTES;
    let public = x25519_dalek::x25519(scalar, base);
    let other = [11u8; 32];
    let shared = x25519_dalek::x25519(other, public);
    // The top bit set.
    let mut top = public;
    top[31] ^= 0x80;
    assert_ne!(top, public);
    assert_eq!(x25519_dalek::x25519(other, top), shared);
    // The base point's coordinate 9 plus the prime 2^255 - 19, which is 2^255 - 10.
    let mut unreduced = [0xffu8; 32];
    unreduced[0] = 0xf6;
    unreduced[31] = 0x7f;
    assert_eq!(
        x25519_dalek::x25519(other, unreduced),
        x25519_dalek::x25519(other, base)
    );
    // The point of order 1, 0, gives the all-zero secret.
    assert_eq!(x25519_dalek::x25519(other, [0u8; 32]), [0u8; 32]);
}

/// Production and the model both reject a dialer's `Syn` whose key was re-encoded: flipping the
/// top bit of the key keeps its point, so the secret, but changes the bytes the dialer signed.
#[test]
fn production_and_model_reject_reencoded_key() {
    use commonware_codec::{Copying, DecodeExt, Encode};
    for v1 in [false, true] {
        let mut rng = test_rng();
        let (_, syn) = dial_start(
            &mut rng,
            Ctx::<_, _, super::super::X25519, crate::Blake3>::new(
                &[1],
                10,
                0..100,
                key(1),
                key(2).public_key(),
                version(v1),
            ),
            protocol::Names::new(&[], &[]),
        );
        let mut bytes = syn.encode().to_vec();
        // The key follows the 8 bytes of the timestamp; its last byte holds the top bit.
        bytes[8 + 31] ^= 0x80;
        let reencoded = super::super::Syn::<ed25519::Signature>::decode(Copying(bytes.as_slice()))
            .unwrap_or_else(|_| panic!("a re-encoded key decodes"));
        let production_error = listen_start(
            &mut rng,
            Ctx::<_, _, super::super::X25519, crate::Blake3>::new(
                &[1],
                10,
                0..100,
                key(2),
                key(1).public_key(),
                version(v1),
            ),
            protocol::Names::new(&[], &[]),
            reencoded,
        )
        .err()
        .unwrap_or_else(|| panic!("production rejects a re-encoded key"));

        let hash = &Rendered;
        let hashed = Hashed { hash };
        let (_, _, syn) = rules::dial_start(
            &Native,
            &Native,
            Context {
                early: v1,
                transcript: symbolic::start(1, v1),
                now: 10,
                window: &Window { start: 0, end: 100 },
                signer: &Signer(1),
                peer: &Keyed {
                    hash,
                    identity: symbolic::identity(2),
                },
            },
            Draw(0),
        );
        let reencoded = Syn {
            time_ms: syn.time_ms,
            epk: Term::Ephemeral(0, 1),
            sig: syn.sig,
        };
        assert!(equivalent(&reencoded.epk, &Term::Ephemeral(0, 0)));
        let model_rejection = match rules::listen_start(
            &Native,
            &Native,
            &hashed,
            Context {
                early: v1,
                transcript: symbolic::start(1, v1),
                now: 10,
                window: &Window { start: 0, end: 100 },
                signer: &Signer(2),
                peer: &Keyed {
                    hash,
                    identity: symbolic::identity(1),
                },
            },
            Draw(1),
            &reencoded,
        ) {
            Ok(_) => panic!("the model rejects a re-encoded key"),
            Err(rejection) => rejection,
        };
        assert_eq!(production(&production_error), Outcome::Signature);
        assert_eq!(outcome(&model_rejection), Outcome::Signature);
    }
}

/// With a hash where every comparison collides, a dialer accepts a `SynAck` signed over a
/// transcript unrelated to its own; without collisions it rejects it.
#[test]
fn collisions_admit_unrelated_signatures() {
    let hash = &Constant;
    let window = Window { start: 0, end: 100 };
    let kept = symbolic::start(7, true);
    let forged = rules::SynAck {
        time_ms: 20,
        epk: Term::Ephemeral(1, 0),
        sig: Term::Signature(Box::new(Term::Key(2)), Box::new(Term::Name(9))),
        confirmation: vec![0],
    };
    let accepted = rules::dial_end(
        &Native,
        &Native,
        &Hashed { hash },
        0,
        kept.clone(),
        &Keyed {
            hash,
            identity: symbolic::identity(2),
        },
        &window,
        &forged,
    );
    assert!(accepted.is_ok());
    // Without collisions, the same `SynAck` is rejected.
    assert!(
        rules::dial_end(
            &Native,
            &Native,
            &Hashed { hash: &Rendered },
            0,
            kept,
            &Keyed {
                hash: &Rendered,
                identity: symbolic::identity(2),
            },
            &window,
            &rules::SynAck {
                time_ms: 20,
                epk: Term::Ephemeral(1, 0),
                sig: Term::Signature(Box::new(Term::Key(2)), Box::new(Term::Name(9))),
                confirmation: vec![0],
            },
        )
        .is_err()
    );
}

/// The attacker computes every kind of term from what it knows, and replays and forges messages.
#[test]
fn attacker_builds_terms_and_messages() {
    let known = [Term::Fresh(3), Term::Key(9), symbolic::identity(2)];
    let k = |n| Box::new(Recipe::Known(n));
    let sign = Recipe::Sign(k(1), Box::new(Recipe::Name(4)));
    let cases = [
        (Recipe::Name(4), Term::Name(4)),
        (Recipe::Version(true), Term::Version(true)),
        (Recipe::Label(8), Term::Label(8)),
        (Recipe::Time(5), Term::Time(5)),
        (Recipe::Identity(2), symbolic::identity(2)),
        (Recipe::Known(2), symbolic::identity(2)),
        (Recipe::Signed(Box::new(sign)), Term::Name(4)),
        (Recipe::IdentityOf(k(1)), symbolic::identity(9)),
        (Recipe::Ephemeral(k(0)), Term::Ephemeral(3, 0)),
        (
            Recipe::Encode(Box::new(Recipe::Ephemeral(k(0))), 6),
            Term::Ephemeral(3, 6),
        ),
        (Recipe::LowOrder(2), Term::LowOrder(2)),
        (
            Recipe::Encode(Box::new(Recipe::LowOrder(2)), 5),
            Term::LowOrder(5),
        ),
        (
            Recipe::Shared(k(0), Box::new(Recipe::Ephemeral(k(0)))),
            Term::Shared(3, 3),
        ),
        (
            Recipe::Shared(
                k(0),
                Box::new(Recipe::Encode(Box::new(Recipe::Ephemeral(k(0))), 6)),
            ),
            Term::Shared(3, 3),
        ),
        (
            Recipe::Commit(Box::new(Recipe::Time(1)), Box::new(Recipe::Time(2))),
            Term::Commit(Box::new(Term::Time(1)), Box::new(Term::Time(2))),
        ),
        (
            Recipe::Code(Box::new(Recipe::Time(1)), Box::new(Recipe::Label(8))),
            Term::Code(Box::new(Term::Time(1)), Box::new(Term::Label(8))),
        ),
    ];
    for (recipe, term) in &cases {
        assert!(derive(&known, recipe) == Some(term.clone()));
    }
    // Nothing opens a key exchange, an exchange with a point of small order gives no secret, and
    // an unknown index computes nothing.
    assert!(derive(&known, &Recipe::Ephemeral(k(2))).is_none());
    assert!(derive(&known, &Recipe::Shared(k(0), Box::new(Recipe::LowOrder(1)))).is_none());
    assert!(derive(&known, &Recipe::Encode(k(2), 1)).is_none());
    assert!(derive(&known, &Recipe::Known(3)).is_none());

    // A replayed `Syn` gets a second answer, and a forged `Ack` and `Syn` are refused.
    let actions = [
        dial(1, 2),
        listen(2, 1, syn_at(0)),
        listen(2, 1, syn_at(0)),
        finish_listen(1, 4),
        listen(
            2,
            1,
            SynRecipe {
                time_ms: 10,
                epk: Recipe::Known(0),
                sig: Recipe::Known(4),
            },
        ),
        // The listener's failed finish took session 1, so only session 2 leaks.
        Action::CompromiseSession(1),
        Action::CompromiseSession(2),
    ];
    let trace = execute(&actions);
    let answers = trace
        .events
        .iter()
        .filter(|event| matches!(event, Event::ListenAnswered { .. }))
        .count();
    assert_eq!(answers, 2);
    assert!(finishes(&trace).is_empty());
    let leaks = trace
        .events
        .iter()
        .filter(|event| matches!(event, Event::SessionCompromised { owner: 2, .. }))
        .count();
    assert_eq!(leaks, 1);
    for time in 0..trace.events.len() {
        let at = inputs::AtTime {
            schedule: actions.to_vec(),
            time,
        };
        assert!(claims::listener_authentication(&at));
        assert!(claims::listener_key_confirmation(&at));
    }
}

/// With transcripts that do not commit ephemeral keys, a man in the middle impersonates each peer
/// to the other and computes both secret transcripts; the same attack against the symbolic
/// instance of the model's steps fails, because the dialer's check of the listener's signature
/// covers the keys. This is the flaw of Dolev and Yao's example of a message and its sender's name
/// encrypted separately; `dialer_authentication` and `dialer_secrecy` rule the attack out for the
/// production steps because they commit the keys that are signed.
#[test]
fn unbound_keys_admit_man_in_the_middle() {
    let window = || Window { start: 0, end: 100 };
    for early in [false, true] {
        assert!(man_in_the_middle(
            &Unbound,
            7,
            early,
            1,
            2,
            10,
            window(),
            20,
            window()
        ));
        assert!(!man_in_the_middle(
            &Native,
            7,
            early,
            1,
            2,
            10,
            window(),
            20,
            window()
        ));
    }
}

/// Every claim holds on the inputs built from honest handshakes, in both versions, on every hash
/// of the fuzzer.
#[test]
fn claims_hold_on_honest_inputs() {
    for early in [false, true] {
        let input = handshake(early);
        assert!(check_all(&super::fuzz::Claim::Handshake(handshake(early))));
        for claim in honest(&Rendered, &input) {
            assert!(super::fuzz::check(&Rendered, &claim));
        }
        for claim in honest(&Constant, &input) {
            assert!(super::fuzz::check(&Constant, &claim));
        }
    }
}

/// The claims about production's public steps hold on the honest messages of a handshake, which
/// both steps accept, and on copies with a stale timestamp or another signer, which they reject.
#[test]
fn public_claims_hold_on_honest_and_rejected_messages() {
    for early in [false, true] {
        let handshake = inputs::Handshake {
            namespace: 7,
            early,
            dialer: 1,
            listener: 2,
            dialer_now: 10,
            dialer_window: Window { start: 0, end: 100 },
            dialer_secret: 0,
            listener_now: 20,
            listener_window: Window { start: 0, end: 100 },
            listener_secret: 1,
        };
        let claims = honest_public(&handshake);
        assert_eq!(claims.len(), 2, "the listener answers the honest Syn");
        for claim in claims {
            assert!(check_all(&claim));
            match claim {
                Claim::Listen(input) => {
                    let syn = |time_ms, signer| inputs::SynFields {
                        time_ms,
                        epk: input.msg.epk.clone(),
                        sig: Sig([signer]),
                    };
                    for msg in [syn(200, 1), syn(10, 3)] {
                        let forged = inputs::Listen {
                            listener: copy_peer(&input.listener),
                            msg,
                        };
                        assert!(
                            protocol::listen_start(
                                Draws::new(forged.listener.secret),
                                public_context(&forged.listener),
                                names(&forged.listener),
                                harness_syn(&forged.msg)
                            )
                            .is_err()
                        );
                        assert!(check_all(&Claim::Listen(forged)));
                    }
                }
                Claim::Dial(input) => {
                    let syn_ack = |time_ms, signer| inputs::SynAckFields {
                        time_ms,
                        epk: input.msg.epk.clone(),
                        sig: Sig([signer]),
                        confirmation: input.msg.confirmation,
                    };
                    for msg in [syn_ack(200, 2), syn_ack(20, 3)] {
                        assert!(check_all(&Claim::Dial(inputs::Dial {
                            dialer: copy_peer(&input.dialer),
                            msg,
                        })));
                    }
                    let (_, transcript, _, _, _, _) = public_context(&input.dialer).into_parts();
                    let matching = transcript.fork(b"confirmation_d2l").summarize();
                    for confirmation in [matching, input.msg.confirmation] {
                        assert!(check_all(&Claim::ListenEnd(inputs::ListenEnd {
                            listener: copy_peer(&input.dialer),
                            confirmation,
                        })));
                    }
                }
                _ => panic!("only claims about the public steps"),
            }
        }
    }
}

/// A copy of `peer`.
fn copy_peer(peer: &inputs::Peer) -> inputs::Peer {
    inputs::Peer {
        namespace: peer.namespace.clone(),
        now: peer.now,
        start: peer.start,
        end: peer.end,
        version: peer.version,
        local: peer.local,
        remote: peer.remote,
        local_name: peer.local_name.clone(),
        peer_name: peer.peer_name.clone(),
        secret: peer.secret,
    }
}
