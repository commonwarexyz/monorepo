use super::*;
use crate::simplex::{
    scheme::Transfer,
    types::{Finalization, Subject},
    unsigned::verifier::{
        FinalizeSubject, Signed,
        counted::{Sig as CountedSig, decodes},
        ed25519 as u_ed25519,
        sealed::Sealed,
        signed_ed25519_fixture,
    },
};
use bytes::Bytes;
use commonware_codec::{FixedSize, Read, ReadExt, types::lazy::Lazy};
use commonware_cryptography::{
    PublicKey as PublicKeyTrait, Sha256,
    certificate::{Attestation, Attester as _, Membership, Signer, UnboundedCodec, Verifier as _},
    ed25519::Signature as EdSig,
};
use commonware_parallel::{Sequential, Strategy};
use commonware_utils::sync::Mutex;
use rand_core::CryptoRng;
use std::{cell::Cell, sync::Arc};

const NS: &[u8] = b"state_signed_finalize_tests";
const EPOCH: Epoch = Epoch::new(1);

type SignedEd = Signed<u_ed25519::Scheme<PublicKey>>;
type EdScheme = Verifier<PublicKey, SignedEd>;
type EdState = State<PublicKey, Sha256Digest, RoundRobinElector<EdScheme>, SignedEd>;
type CountScheme = Verifier<PublicKey, Counting>;
type CountState = State<PublicKey, Sha256Digest, RoundRobinElector<CountScheme>, Counting>;
type Attempts = Arc<Mutex<Vec<Vec<Participant>>>>;
type EdRecord = Record<Sha256Digest, Lazy<EdSig>, <SignedEd as Finalizer>::Certificate>;
type Restarted = Result<(EdState, Vec<Output<PublicKey, Sha256Digest, SignedEd>>), ReplayError>;

thread_local! {
    static HANDOVERS: Cell<usize> = const { Cell::new(0) };
}

/// Ed25519 finalizer that records the pending signers of every quorum attempt. With
/// `ok` false, an attempt never returns a certificate and returns one verdict for each
/// pending signature instead.
#[derive(Clone, Debug)]
struct Counting {
    inner: SignedEd,
    ok: bool,
    attempts: Attempts,
}

impl Sealed for Counting {}

impl Counting {
    fn to_inner(signature: &Lazy<CountedSig>) -> Option<Lazy<EdSig>> {
        signature.get().map(|sig| Lazy::new(sig.0.clone()))
    }

    fn verifies(&self, id: &Id, signer: Participant, signature: Lazy<EdSig>) -> bool {
        self.inner.inner().verify_attestation::<_, Sha256Digest>(
            &mut test_rng(),
            FinalizeSubject { id },
            &Attestation { signer, signature },
            &Sequential,
        )
    }
}

impl Finalizer for Counting {
    type WireSignature = Lazy<CountedSig>;
    type Certificate = <SignedEd as Finalizer>::Certificate;
    type FloorAnchor<P: PublicKeyTrait, D: Digest> = Finalization<Verifier<P, Self>, D>;
    type Generator = <SignedEd as Finalizer>::Generator;

    const TRANSFER: Transfer = Transfer::Finalizations;

    fn generator<R: CryptoRng + ?Sized>(rng: &mut R) -> Self::Generator {
        SignedEd::generator(rng)
    }

    fn sign(&self, id: &Id) -> Option<Self::WireSignature> {
        let sig = self.inner.sign(id)?;
        Some(Lazy::new(CountedSig(sig.get()?.clone())))
    }

    fn assemble<I>(&self, signatures: I) -> Option<Self::Certificate>
    where
        I: Iterator<Item = (Participant, Self::WireSignature)> + Send,
    {
        let signatures: Vec<_> = signatures
            .map(|(p, s)| (p, Self::to_inner(&s).expect("verified signature decodes")))
            .collect();
        self.inner.assemble(signatures.into_iter())
    }

    fn optimistic_assemble(
        &self,
        generator: &mut Self::Generator,
        id: &Id,
        pending: &[(Participant, &Self::WireSignature)],
        verified: &[(Participant, &Self::WireSignature)],
    ) -> Result<Self::Certificate, (Vec<Participant>, Vec<Participant>)> {
        self.attempts
            .lock()
            .push(pending.iter().map(|(p, _)| *p).collect());
        let verified: Vec<_> = verified
            .iter()
            .map(|(p, s)| (*p, Self::to_inner(s).expect("verified signature decodes")))
            .collect();
        let mut decoded = Vec::new();
        let mut failed = Vec::new();
        for (p, s) in pending {
            match Self::to_inner(s) {
                Some(sig) => decoded.push((*p, sig)),
                None => failed.push(*p),
            }
        }
        if self.ok && !decoded.is_empty() {
            let decoded: Vec<_> = decoded.iter().map(|(p, s)| (*p, s)).collect();
            let verified: Vec<_> = verified.iter().map(|(p, s)| (*p, s)).collect();
            return self
                .inner
                .optimistic_assemble(generator, id, &decoded, &verified)
                .map_err(|(passed, mut bad)| {
                    bad.extend(failed);
                    (passed, bad)
                });
        }
        let mut passed = Vec::new();
        for (p, sig) in decoded {
            if self.verifies(id, p, sig) {
                passed.push(p);
            } else {
                failed.push(p);
            }
        }
        Err((passed, failed))
    }

    fn verify_certificate<R: CryptoRng>(
        &self,
        rng: &mut R,
        id: &Id,
        certificate: &Self::Certificate,
        strategy: &impl Strategy,
    ) -> bool {
        self.inner
            .verify_certificate(rng, id, certificate, strategy)
    }

    fn verify_handover_certificate(
        &self,
        generator: &mut Self::Generator,
        id: &Id,
        certificate: &Self::Certificate,
    ) -> bool {
        HANDOVERS.with(|h| h.set(h.get() + 1));
        self.inner
            .verify_handover_certificate(generator, id, certificate)
    }

    fn max_certificate_size(participants: u32) -> usize {
        SignedEd::max_certificate_size(participants)
    }

    fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
        self.inner.certificate_codec_config()
    }

    fn certificate_codec_config_unbounded() -> <Self::Certificate as Read>::Cfg {
        SignedEd::certificate_codec_config_unbounded()
    }

    fn resolve_floor_anchor<P: PublicKeyTrait, D: Digest>(
        &self,
        _generator: &mut Self::Generator,
        _epoch: Epoch,
        _anchor: &Self::FloorAnchor<P, D>,
    ) -> (Candidate<D>, Option<Certificate<Self::Certificate>>) {
        unimplemented!("counting tests start at genesis")
    }
}

/// Returns the generator from which run `run` of the node of `scheme` seeds the generator
/// of its checks: one stream for each participant index, and one for a node without an
/// index.
fn node_rng<F: Finalizer>(scheme: &Verifier<PublicKey, F>, run: u64) -> ChaCha8Rng {
    let mut rng = ChaCha8Rng::seed_from_u64(run);
    rng.set_stream(
        scheme
            .me()
            .map_or(u64::MAX, |me| u64::from(me.index().get())),
    );
    rng
}

fn start<F: Finalizer>(
    scheme: Verifier<PublicKey, F>,
    floor: Floor<Sha256Digest, F::FloorAnchor<PublicKey, Sha256Digest>>,
) -> State<PublicKey, Sha256Digest, RoundRobinElector<Verifier<PublicKey, F>>, F> {
    let elector = RoundRobin::<Sha256>::default().build(scheme.participants());
    let mut rng = node_rng(&scheme, 0);
    let mut state = State::with_floor(EPOCH, scheme, elector, floor, &mut rng);
    let _ = state.end_replay();
    state
}

fn ed_cluster(n: u32) -> (Vec<EdState>, Vec<EdScheme>, EdScheme) {
    let fx = signed_ed25519_fixture(&mut test_rng(), NS, n);
    let states = fx
        .schemes
        .iter()
        .map(|s| start(s.clone(), Floor::Genesis(digest(0))))
        .collect();
    (states, fx.schemes, fx.verifier)
}

/// Returns states that start at genesis, their schemes, one attempt log per node, and an
/// Ed25519 verifier for the certificates they assemble.
fn counting_cluster(
    n: u32,
    ok: bool,
) -> (Vec<CountState>, Vec<CountScheme>, Vec<Attempts>, EdScheme) {
    let fx = u_ed25519::fixture(&mut test_rng(), NS, n);
    let verifier = Verifier::signed(fx.verifier);
    let mut states = Vec::new();
    let mut schemes = Vec::new();
    let mut logs = Vec::new();
    for inner in fx.schemes {
        let attempts = Attempts::default();
        let scheme = Verifier::with_finalizer(
            inner.participants().clone(),
            inner.me(),
            Counting {
                inner: Signed::new(inner),
                ok,
                attempts: attempts.clone(),
            },
        );
        states.push(start(scheme.clone(), Floor::Genesis(digest(0))));
        schemes.push(scheme);
        logs.push(attempts);
    }
    (states, schemes, logs, verifier)
}

/// Candidate of `view` on genesis with payload `byte`.
fn on_genesis(view: u64, byte: u8) -> Candidate<Sha256Digest> {
    Candidate::new(
        Round::new(EPOCH, View::new(view)),
        View::zero(),
        Candidate::genesis(EPOCH, digest(0)).id(),
        digest(byte),
    )
}

/// Returns the encoded signature of `scheme` over `cand` as it arrives from the wire.
fn wire<F: Finalizer>(
    scheme: &Verifier<PublicKey, F>,
    cand: &Candidate<Sha256Digest>,
) -> F::WireSignature {
    let sig = scheme.finalizer().sign(&cand.id()).expect("signer signs");
    let mut bytes = Bytes::from(sig.encode().to_vec());
    F::WireSignature::read(&mut bytes).expect("signature bytes decode lazily")
}

/// Returns a signature of `CountedSig::SIZE` bytes that fails to decode.
fn garbage() -> Lazy<CountedSig> {
    Lazy::deferred(&mut Bytes::from(vec![0xFFu8; CountedSig::SIZE]), ())
}

fn blocks<F: Finalizer>(
    outputs: &[Output<PublicKey, Sha256Digest, F>],
) -> Vec<(Participant, BlockReason)> {
    outputs
        .iter()
        .filter_map(|o| match o {
            Output::Block { sender, reason } => Some((*sender, *reason)),
            _ => None,
        })
        .collect()
}

fn finalized<F: Finalizer>(
    outputs: &[Output<PublicKey, Sha256Digest, F>],
) -> Vec<(Candidate<Sha256Digest>, Certificate<F::Certificate>)> {
    outputs
        .iter()
        .filter_map(|o| match o {
            Output::Record(Record::Finalized { candidate, signers }) => {
                Some((candidate.clone(), signers.clone()))
            }
            _ => None,
        })
        .collect()
}

fn finalization_reports<F: Finalizer>(
    outputs: &[Output<PublicKey, Sha256Digest, F>],
) -> Vec<Finalization<Verifier<PublicKey, F>, Sha256Digest>> {
    outputs
        .iter()
        .filter_map(|o| match o {
            Output::Report(CertificateActivity::Finalization(f)) => Some(f.clone()),
            _ => None,
        })
        .collect()
}

fn verifies(
    verifier: &EdScheme,
    cand: &Candidate<Sha256Digest>,
    cert: &Certificate<<SignedEd as Finalizer>::Certificate>,
) -> bool {
    verifier.verify_certificate(
        &mut test_rng(),
        Subject::Finalize {
            proposal: &cand.proposal(),
        },
        cert,
        &Sequential,
    )
}

fn n_count<F: Finalizer>(
    state: &State<PublicKey, Sha256Digest, RoundRobinElector<Verifier<PublicKey, F>>, F>,
    cand: &Candidate<Sha256Digest>,
) -> usize {
    state.views[&cand.view()].candidates[&cand.id()].n_count()
}

fn signature_states<F: Finalizer>(
    state: &State<PublicKey, Sha256Digest, RoundRobinElector<Verifier<PublicKey, F>>, F>,
    cand: &Candidate<Sha256Digest>,
) -> Vec<(Participant, SignatureState)> {
    state.views[&cand.view()].candidates[&cand.id()]
        .finalize
        .iter()
        .map(|(p, (_, s))| (*p, *s))
        .collect()
}

#[test]
fn test_signed_statements_count_in_n_and_never_move_floor() {
    let c = on_genesis(1, 7);
    let notarized_by = |p: u32| (Participant::new(p), Statement::Notarized(c.clone()));
    let finalized_by = |p: u32| (Participant::new(p), Statement::Finalized(c.clone()));
    // Claims in arrival order, and the step at which N(c) reaches W = 2 with the tuple known:
    // the second distinct claimant when the tuple comes first, else the tuple.
    for (claims, at_w) in [
        (
            vec![
                notarized_by(1),
                finalized_by(1),
                finalized_by(2),
                finalized_by(3),
            ],
            2,
        ),
        (
            vec![
                finalized_by(1),
                finalized_by(2),
                finalized_by(3),
                notarized_by(1),
            ],
            3,
        ),
    ] {
        let (mut states, _schemes, _verifier) = ed_cluster(4);
        let mut outputs = Vec::new();
        for (step, (sender, stmt)) in claims.into_iter().enumerate() {
            let out = states[0].statement(sender, stmt);

            // Statements feed N(c). The own Notarized follows at W, and with it N(c)
            // reaches Q = 3: notarized(c) is reported in the same step.
            let own = out
                .iter()
                .any(|o| matches!(o, Output::Broadcast(Vote::Notarized(v)) if *v == c));
            let report = out.iter().any(|o| {
                matches!(
                    o,
                    Output::Report(CertificateActivity::Notarization(n)) if n.proposal == c.proposal()
                )
            });
            assert_eq!(own, step == at_w, "own Notarized at step {step}");
            assert_eq!(report, step == at_w, "notarization report at step {step}");
            outputs.extend(out);
        }
        assert_eq!(n_count(&states[0], &c), 4);
        assert!(states[0].is_notarized(View::new(1), &c.id()));

        // Statements never finalize under Signed.
        assert_eq!(states[0].highest_finalized().view(), View::zero());
        assert!(finalized(&outputs).is_empty());
        assert!(finalization_reports(&outputs).is_empty());
        assert!(states[0].floor_cert.is_none());
    }
}

#[test]
fn test_signed_late_ancestry_counts_for_notarization_only() {
    let (mut nodes, schemes, verifier) = ed_cluster(4);
    let node = &mut nodes[0];
    let parent = on_genesis(1, 7);
    let middle = Candidate::new(
        Round::new(EPOCH, View::new(2)),
        parent.view(),
        parent.id(),
        digest(8),
    );
    let tip = Candidate::new(
        Round::new(EPOCH, View::new(3)),
        middle.view(),
        middle.id(),
        digest(9),
    );

    // Two statements would finalize the tip in pure mode. The missing link leaves
    // the parent with only one claim, a signed vote from a different sender.
    for peer in [1, 2] {
        assert!(
            node.statement(Participant::new(peer), Statement::Finalized(tip.clone()))
                .is_empty()
        );
    }
    let _ = node.vote(
        Participant::new(3),
        Vote::Finalize(parent.clone(), wire(&schemes[3], &parent)),
    );
    assert_eq!(n_count(node, &parent), 1);
    let outputs = node.vote(Participant::new(1), Vote::Notarized(middle));
    assert!(node.is_notarized(parent.view(), &parent.id()));
    assert_eq!(n_count(node, &parent), 4);
    assert!(finalized(&outputs).is_empty());
    assert!(node.highest_finalized().view().is_zero());

    // The two statements and one signature meet the pure decision threshold.
    // Signed mode still needs two more signatures on the parent itself.
    for peer in [1usize, 2] {
        let out = node.vote(
            Participant::from_usize(peer),
            Vote::Finalize(parent.clone(), wire(&schemes[peer], &parent)),
        );
        let decisions = finalized(&out);
        if peer == 1 {
            assert!(decisions.is_empty());
        } else {
            assert_eq!(decisions.len(), 1);
            assert!(verifies(&verifier, &parent, &decisions[0].1));
        }
    }
    assert_eq!(node.highest_finalized(), &parent);
}

#[test]
fn test_signed_quorum_attempt_blocks_bad_signature_and_finalizes() {
    let c = on_genesis(1, 7);
    let other = on_genesis(1, 8);

    // Q claims with one bad: the attempt blocks the sender, N(c) keeps it, and no floor
    // moves. With a working scheme, one fresh honest signature then finalizes. With a
    // scheme that returns only verdicts, the verified quorum left by the attempt
    // assembles in the same step.
    for ok in [true, false] {
        let (mut states, schemes, logs, verifier) = counting_cluster(7, ok);
        let mut outputs = states[0].vote(
            Participant::new(1),
            Vote::Finalize(c.clone(), wire(&schemes[1], &other)),
        );
        for peer in [2usize, 3, 4, 5] {
            outputs.extend(states[0].vote(
                Participant::from_usize(peer),
                Vote::Finalize(c.clone(), wire(&schemes[peer], &c)),
            ));
        }
        assert_eq!(logs[0].lock().len(), 1);
        assert_eq!(
            blocks(&outputs),
            vec![(Participant::new(1), BlockReason::InvalidSignature)]
        );
        assert!(states[0].blocked.contains(&Participant::new(1)));
        assert_eq!(n_count(&states[0], &c), 6);
        assert_eq!(
            signature_states(&states[0], &c)
                .iter()
                .filter(|(_, s)| *s == SignatureState::Verified)
                .count(),
            4
        );
        assert!(finalized(&outputs).is_empty());
        assert_eq!(states[0].highest_finalized().view(), View::zero());

        let out = states[0].vote(
            Participant::new(6),
            Vote::Finalize(c.clone(), wire(&schemes[6], &c)),
        );
        assert_eq!(
            *logs[0].lock(),
            vec![
                (1..=5).map(Participant::new).collect::<Vec<_>>(),
                vec![Participant::new(6)],
            ]
        );
        let decided = finalized(&out);
        assert_eq!(decided.len(), 1);
        assert_eq!(decided[0].0, c);
        assert!(verifies(&verifier, &c, &decided[0].1));
        assert_eq!(finalization_reports(&out).len(), 1);
        assert_eq!(states[0].highest_finalized(), &c);
    }

    // Q peer claims with one bad while the own certify is pending: after the verdicts no
    // peer signature follows, and the own R7 signature completes a verified quorum with
    // no further attempt.
    let (mut states, schemes, logs, verifier) = counting_cluster(4, true);
    let _ = states[0].vote(
        Participant::new(1),
        Vote::Finalize(c.clone(), wire(&schemes[1], &other)),
    );
    let mut outputs = Vec::new();
    for peer in [2usize, 3] {
        outputs.extend(states[0].vote(
            Participant::from_usize(peer),
            Vote::Finalize(c.clone(), wire(&schemes[peer], &c)),
        ));
    }
    assert!(outputs.iter().any(|o| matches!(o, Output::Certify { .. })));
    assert_eq!(logs[0].lock().len(), 1);
    assert!(finalized(&outputs).is_empty());
    let out = states[0].certified(c.round, c.payload, true);
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Broadcast(Vote::Finalize(..))))
    );
    assert_eq!(logs[0].lock().len(), 1);
    let decided = finalized(&out);
    assert_eq!(decided.len(), 1);
    assert!(verifies(&verifier, &c, &decided[0].1));

    // A committee of one finalizes on its own signature.
    let (mut states, _schemes, logs, verifier) = counting_cluster(1, true);
    let payload = digest(77);
    let _ = states[0].proposed(View::new(1), Some(payload));
    let out = states[0].certified(Round::new(EPOCH, View::new(1)), payload, true);
    let decided = finalized(&out);
    assert_eq!(decided.len(), 1);
    assert!(verifies(&verifier, &decided[0].0, &decided[0].1));
    assert!(logs[0].lock().is_empty());
}

#[test]
fn test_signed_signatures_are_decoded_and_checked_only_at_quorum() {
    let c = on_genesis(1, 7);
    let (mut states, schemes, logs, _verifier) = counting_cluster(7, true);
    let before = decodes();

    // Below Q = 5 claims nothing is decoded or checked, malformed bytes included.
    let mut outputs = states[0].vote(Participant::new(1), Vote::Finalize(c.clone(), garbage()));
    for peer in [2usize, 3, 4] {
        outputs.extend(states[0].vote(
            Participant::from_usize(peer),
            Vote::Finalize(c.clone(), wire(&schemes[peer], &c)),
        ));
    }
    assert_eq!(decodes(), before);
    assert!(logs[0].lock().is_empty());
    assert!(blocks(&outputs).is_empty());

    // The Q-th claim starts one attempt over the pending signatures, which blocks the
    // malformed one without a panic.
    let out = states[0].vote(
        Participant::new(5),
        Vote::Finalize(c.clone(), wire(&schemes[5], &c)),
    );
    assert_eq!(
        *logs[0].lock(),
        vec![(1..=5).map(Participant::new).collect::<Vec<_>>()]
    );
    assert!(decodes() > before);
    assert_eq!(
        blocks(&out),
        vec![(Participant::new(1), BlockReason::InvalidSignature)]
    );

    // The next attempt passes only the signature that is not yet verified.
    let _ = states[0].vote(
        Participant::new(6),
        Vote::Finalize(c.clone(), wire(&schemes[6], &c)),
    );
    assert_eq!(logs[0].lock()[1], vec![Participant::new(6)]);

    // One sender with 64 Finalize votes in empty future views starts no attempt.
    let (mut states, schemes, logs, _verifier) = counting_cluster(7, true);
    let before = decodes();
    for view in 2..=65u64 {
        let d = on_genesis(view, 9);
        let _ = states[0].vote(
            Participant::new(2),
            Vote::Finalize(d.clone(), wire(&schemes[2], &d)),
        );
    }
    assert!(logs[0].lock().is_empty());
    assert_eq!(decodes(), before);
}

#[test]
fn test_signed_finalize_takes_future_slots_like_any_vote() {
    // Finalize votes fill the 16 slots and a Nullify evicts the lowest of them.
    let (mut states, schemes, _verifier) = ed_cluster(4);
    let sender = Participant::new(1);
    for view in 2..=17u64 {
        let d = on_genesis(view, 9);
        let _ = states[0].vote(sender, Vote::Finalize(d.clone(), wire(&schemes[1], &d)));
    }
    assert_eq!(states[0].future_views[&sender].len(), FUTURE_VIEW_BUDGET);
    let _ = states[0].vote(sender, Vote::Nullify(Round::new(EPOCH, View::new(18))));
    assert!(!states[0].future_views[&sender].contains(&View::new(2)));
    assert!(states[0].future_views[&sender].contains(&View::new(18)));
    assert!(!states[0].views.contains_key(&View::new(2)));

    // Nullify votes fill the slots and a Finalize evicts the lowest of them.
    let (mut states, schemes, _verifier) = ed_cluster(4);
    for view in 2..=17u64 {
        let _ = states[0].vote(sender, Vote::Nullify(Round::new(EPOCH, View::new(view))));
    }
    let d = on_genesis(18, 9);
    let _ = states[0].vote(sender, Vote::Finalize(d.clone(), wire(&schemes[1], &d)));
    assert!(!states[0].future_views[&sender].contains(&View::new(2)));
    assert_eq!(
        signature_states(&states[0], &d),
        vec![(sender, SignatureState::Pending)]
    );
}

#[test]
fn test_signed_stored_signature_does_not_keep_the_message() {
    let (mut states, schemes, _verifier) = ed_cluster(4);
    let c = on_genesis(1, 7);
    let batch = Batch::new(vec![
        Statement::Notarized(c.clone()),
        Statement::Finalize(c.clone(), wire(&schemes[1], &c)),
    ])
    .unwrap();
    let bytes = Bytes::from(batch.encode().to_vec());
    let received =
        Batch::<Sha256Digest, Lazy<EdSig>>::decode_cfg(bytes.clone(), &MAX_BATCH_SIZE).unwrap();
    assert!(!bytes.is_unique());

    // The node keeps the pending signature of peer 1, but not the message it came in.
    let _ = states[0].batch(Participant::new(1), received);
    assert_eq!(
        signature_states(&states[0], &c),
        vec![(Participant::new(1), SignatureState::Pending)]
    );
    assert!(bytes.is_unique());
}

#[test]
fn test_signed_block_of_third_party_does_not_stop_batch() {
    let c = on_genesis(1, 7);
    let other = on_genesis(1, 8);
    let (mut states, schemes, _logs, _verifier) = counting_cluster(4, true);
    let _ = states[0].vote(
        Participant::new(1),
        Vote::Finalize(c.clone(), wire(&schemes[1], &other)),
    );
    let _ = states[0].vote(
        Participant::new(3),
        Vote::Finalize(c.clone(), wire(&schemes[3], &c)),
    );
    let batch = Batch::new(vec![
        Statement::Finalize(c.clone(), wire(&schemes[2], &c)),
        Statement::Nullified(Round::new(EPOCH, View::new(1))),
    ])
    .unwrap();
    let out = states[0].batch(Participant::new(2), batch);
    assert_eq!(
        blocks(&out),
        vec![(Participant::new(1), BlockReason::InvalidSignature)]
    );
    assert!(
        states[0].views[&View::new(1)]
            .nullified_votes
            .contains(&Participant::new(2))
    );
}

#[test]
fn test_signed_blocked_sender_input_dropped_and_pending_signatures_invalid() {
    let c = on_genesis(1, 7);
    let other = on_genesis(1, 8);
    let d = on_genesis(2, 9);
    let (mut states, schemes, logs, _verifier) = counting_cluster(7, true);
    let bad = Participant::new(1);

    // The sender's signature in view 2 waits as pending until the block.
    let _ = states[0].vote(bad, Vote::Finalize(d.clone(), wire(&schemes[1], &d)));
    let _ = states[0].vote(bad, Vote::Finalize(c.clone(), wire(&schemes[1], &other)));
    for peer in [2usize, 3, 4, 5] {
        let _ = states[0].vote(
            Participant::from_usize(peer),
            Vote::Finalize(c.clone(), wire(&schemes[peer], &c)),
        );
    }
    assert!(states[0].blocked.contains(&bad));
    assert_eq!(logs[0].lock().len(), 1);
    assert!(signature_states(&states[0], &d).contains(&(bad, SignatureState::Invalid)));

    // Q - 1 honest signatures in view 2 start no attempt. The Q-th starts one that
    // excludes the blocked sender.
    for peer in [2usize, 3, 4, 5] {
        let _ = states[0].vote(
            Participant::from_usize(peer),
            Vote::Finalize(d.clone(), wire(&schemes[peer], &d)),
        );
    }
    assert_eq!(logs[0].lock().len(), 1);
    let _ = states[0].vote(
        Participant::new(6),
        Vote::Finalize(d.clone(), wire(&schemes[6], &d)),
    );
    assert_eq!(
        logs[0].lock()[1],
        (2..=6).map(Participant::new).collect::<Vec<_>>()
    );

    // Later input from the sender is dropped unstored.
    let e = on_genesis(3, 10);
    assert!(states[0].vote(bad, Vote::Notarized(e.clone())).is_empty());
    assert!(states[0].statement(bad, Statement::Finalized(e)).is_empty());
    assert!(
        states[0]
            .views
            .get(&View::new(3))
            .is_none_or(|vs| !vs.senders.contains_key(&bad))
    );
    assert!(!states[0].sender_finalized.contains_key(&bad));
}

/// Finalizes `cand` at node 0 from the signatures of nodes 1, 2 and 3 and returns the
/// journal records of node 0.
fn finalize_at_node_zero(
    states: &mut [EdState],
    schemes: &[EdScheme],
    cand: &Candidate<Sha256Digest>,
) -> Vec<EdRecord> {
    let mut journal = Vec::new();
    for peer in [1usize, 2, 3] {
        journal.extend(records(states[0].vote(
            Participant::from_usize(peer),
            Vote::Finalize(cand.clone(), wire(&schemes[peer], cand)),
        )));
    }
    assert_eq!(states[0].highest_finalized(), cand);
    journal
}

fn assemble(
    schemes: &[EdScheme],
    signers: &[usize],
    cand: &Candidate<Sha256Digest>,
) -> Certificate<<SignedEd as Finalizer>::Certificate> {
    let signatures = signers.iter().map(|&i| {
        (
            Participant::from_usize(i),
            schemes[i].finalizer().sign(&cand.id()).unwrap(),
        )
    });
    Certificate::finalization(
        cand.parent_id,
        schemes[0].finalizer().assemble(signatures).unwrap(),
    )
}

fn restart(
    scheme: &EdScheme,
    floor: Floor<Sha256Digest, Finalization<EdScheme, Sha256Digest>>,
    journal: Vec<EdRecord>,
) -> Restarted {
    let elector = RoundRobin::<Sha256>::default().build(scheme.participants());
    // A restart seeds a generator apart from the one of the node's first start.
    let mut rng = node_rng(scheme, 1);
    let mut state = State::with_floor(EPOCH, scheme.clone(), elector, floor, &mut rng);
    for record in journal {
        state.replay(record)?;
    }
    let outputs = state.end_replay();
    Ok((state, outputs))
}

#[test]
fn test_signed_replay_reports_certificates_and_rejects_conflicts() {
    let (mut states, schemes, verifier) = ed_cluster(4);
    let c1 = on_genesis(1, 7);
    let journal = finalize_at_node_zero(&mut states, &schemes, &c1);
    let (_, cert) = journal
        .iter()
        .find_map(|r| match r {
            Record::Finalized { candidate, signers } => Some((candidate.clone(), signers.clone())),
            _ => None,
        })
        .expect("the decision is journaled");

    // Only the Finalized record survives (older sections pruned, or the report was lost
    // after the sync). The restart reports it with no input.
    let only_finalized: Vec<_> = journal
        .iter()
        .filter(|r| matches!(r, Record::Finalized { .. }))
        .cloned()
        .collect();
    let (state, out) = restart(
        &schemes[0],
        Floor::Genesis(digest(0)),
        only_finalized.clone(),
    )
    .unwrap();
    assert!(records(out.clone()).is_empty());
    let reports = finalization_reports(&out);
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].certificate, cert);
    assert_eq!(state.highest_finalized(), &c1);
    assert_eq!(state.floor_cert.as_ref(), Some(&cert));

    // Same candidate, another signer subset in the configuration: the journal's
    // certificate wins and nothing is written.
    let configured = assemble(&schemes, &[0, 2, 3], &c1);
    assert_ne!(configured, cert);
    let fin = Finalization {
        proposal: c1.proposal(),
        certificate: configured,
    };
    let (state, out) = restart(
        &schemes[0],
        Floor::Finalized(fin.clone()),
        only_finalized.clone(),
    )
    .unwrap();
    assert!(records(out.clone()).is_empty());
    let reports = finalization_reports(&out);
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].certificate, cert);
    assert_eq!(state.floor_cert.as_ref(), Some(&cert));

    // Another candidate at the configured floor view fails, also when a higher record
    // comes first.
    let rival = on_genesis(1, 8);
    let rival_record = Record::Finalized {
        candidate: rival.clone(),
        signers: assemble(&schemes, &[1, 2, 3], &rival),
    };
    assert_eq!(
        restart(
            &schemes[0],
            Floor::Finalized(fin.clone()),
            vec![rival_record.clone()]
        )
        .err(),
        Some(ReplayError::ConflictingFinalized(View::new(1)))
    );
    let c2 = Candidate::new(
        Round::new(EPOCH, View::new(2)),
        View::new(1),
        c1.id(),
        digest(9),
    );
    let higher = Record::Finalized {
        candidate: c2.clone(),
        signers: assemble(&schemes, &[1, 2, 3], &c2),
    };
    assert_eq!(
        restart(
            &schemes[0],
            Floor::Finalized(fin.clone()),
            vec![higher.clone(), rival_record.clone()]
        )
        .err(),
        Some(ReplayError::ConflictingFinalized(View::new(1)))
    );
    assert_eq!(
        restart(
            &schemes[0],
            Floor::Genesis(digest(0)),
            vec![only_finalized[0].clone(), rival_record]
        )
        .err(),
        Some(ReplayError::ConflictingFinalized(View::new(1)))
    );

    // A configured floor below the journal's floor: the journal's certificate is the
    // floor and is reported, and nothing is written.
    let (state, out) = restart(
        &schemes[0],
        Floor::Finalized(fin.clone()),
        vec![higher.clone()],
    )
    .unwrap();
    assert!(records(out.clone()).is_empty());
    let reports = finalization_reports(&out);
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].proposal, c2.proposal());
    assert_eq!(state.highest_finalized(), &c2);
    let Record::Finalized { signers, .. } = &higher else {
        unreachable!()
    };
    assert_eq!(state.floor_cert.as_ref(), Some(signers));

    // A Floor record and a receipt below the floor fail.
    assert_eq!(
        restart(
            &schemes[0],
            Floor::Genesis(digest(0)),
            vec![Record::Floor(c1.clone())]
        )
        .err(),
        Some(ReplayError::InvalidFinalized(View::new(1)))
    );
    let receipt = Record::Finalized {
        candidate: c1.clone(),
        signers: schemes[0].receipt([1, 2, 3].map(Participant::new)).unwrap(),
    };
    assert_eq!(
        restart(
            &schemes[0],
            Floor::Genesis(digest(0)),
            vec![higher, receipt]
        )
        .err(),
        Some(ReplayError::InvalidFinalized(View::new(1)))
    );

    // A certificate that names another parent id than its candidate fails.
    let Certificate::Finalization { certificate, .. } = cert.clone() else {
        unreachable!()
    };
    let mismatched = Record::Finalized {
        candidate: c1.clone(),
        signers: Certificate::finalization(Id::new(digest(99)), certificate),
    };
    assert_eq!(
        restart(&schemes[0], Floor::Genesis(digest(0)), vec![mismatched]).err(),
        Some(ReplayError::InvalidFinalized(View::new(1)))
    );

    // A configured floor above the journal is written once, first, and reported. The
    // state keeps the certificate as its floor certificate only.
    let (state, out) = restart(&schemes[0], Floor::Finalized(fin.clone()), Vec::new()).unwrap();
    assert!(state.replayed_finalized_ids.is_empty());
    assert_eq!(state.floor_cert.as_ref(), Some(&fin.certificate));
    assert!(matches!(
        &out[0],
        Output::Record(Record::Finalized { candidate, signers })
            if *candidate == c1 && *signers == fin.certificate
    ));
    let written = records(out.clone());
    assert_eq!(written.len(), 1);
    assert_eq!(finalization_reports(&out).len(), 1);
    assert!(verifies(&verifier, &c1, &fin.certificate));
    let (_, out) = restart(&schemes[0], Floor::Finalized(fin.clone()), written.clone()).unwrap();
    assert!(records(out.clone()).is_empty());
    assert_eq!(finalization_reports(&out).len(), 1);
    let (_, out) = restart(&schemes[0], Floor::Genesis(digest(0)), written).unwrap();
    assert!(records(out.clone()).is_empty());
    assert_eq!(finalization_reports(&out)[0].certificate, fin.certificate);

    // A finalization record at view 0 or with a parent at or above its view fails.
    let at_zero = Record::Finalized {
        candidate: Candidate::genesis(EPOCH, digest(0)),
        signers: cert.clone(),
    };
    assert_eq!(
        restart(&schemes[0], Floor::Genesis(digest(0)), vec![at_zero]).err(),
        Some(ReplayError::InvalidFinalized(View::zero()))
    );
    let late_parent = Candidate::new(
        Round::new(EPOCH, View::new(2)),
        View::new(2),
        c1.id(),
        digest(9),
    );
    let late_parent = Record::Finalized {
        candidate: late_parent,
        signers: cert,
    };
    assert_eq!(
        restart(&schemes[0], Floor::Genesis(digest(0)), vec![late_parent]).err(),
        Some(ReplayError::InvalidFinalized(View::new(2)))
    );

    // An empty journal at genesis writes and reports nothing.
    let (_, out) = restart(&schemes[0], Floor::Genesis(digest(0)), Vec::new()).unwrap();
    assert!(records(out.clone()).is_empty());
    assert!(finalization_reports(&out).is_empty());
}

#[test]
fn test_signed_own_signature_journaled_before_broadcast_and_replayed() {
    let (mut states, schemes, _verifier) = ed_cluster(4);
    let c1 = on_genesis(1, 7);
    let mut journal = Vec::new();
    for peer in 1..=3u32 {
        journal.extend(records(
            states[0].vote(Participant::new(peer), Vote::Notarize(c1.clone())),
        ));
    }
    let out = states[0].certified(c1.round, c1.payload, true);
    let rec = out
        .iter()
        .position(|o| matches!(o, Output::Record(Record::Vote(Vote::Finalize(..)))))
        .expect("own Finalize is journaled");
    let sent = out
        .iter()
        .position(|o| matches!(o, Output::Broadcast(Vote::Finalize(..))))
        .expect("own Finalize is broadcast");
    assert!(rec < sent);
    let Output::Broadcast(Vote::Finalize(_, sig)) = &out[sent] else {
        unreachable!()
    };
    let sig = sig.encode();
    journal.extend(records(out));

    let (restarted, _) = restart(&schemes[0], Floor::Genesis(digest(0)), journal.clone()).unwrap();
    let own = restarted.own_votes(View::new(1));
    assert!(
        own.iter()
            .any(|v| matches!(v, Vote::Finalize(c, s) if *c == c1 && s.encode() == sig))
    );

    // Replay restores the recorded bytes, not a fresh signature: a record that holds
    // other bytes yields those bytes.
    let recorded = schemes[0].finalizer().sign(&on_genesis(1, 8).id()).unwrap();
    let journal: Vec<_> = journal
        .into_iter()
        .map(|r| match r {
            Record::Vote(Vote::Finalize(c, _)) => Record::Vote(Vote::Finalize(c, recorded.clone())),
            r => r,
        })
        .collect();
    let (restarted, _) = restart(&schemes[0], Floor::Genesis(digest(0)), journal).unwrap();
    assert!(
        restarted
            .own_votes(View::new(1))
            .iter()
            .any(|v| matches!(v, Vote::Finalize(_, s) if s.encode() == recorded.encode()))
    );
}

#[test]
#[should_panic(expected = "floor finalization certificate must verify")]
fn test_signed_tampered_floor_rejected_at_startup() {
    let (_states, schemes, _verifier) = ed_cluster(4);
    let c5 = on_genesis(5, 55);
    let cert = assemble(&schemes, &[0, 1, 2], &c5);
    let Certificate::Finalization { certificate, .. } = cert else {
        unreachable!()
    };
    let tampered = Finalization {
        proposal: c5.proposal(),
        certificate: Certificate::finalization(Id::new(digest(99)), certificate),
    };
    let _ = start(schemes[0].clone(), Floor::Finalized(tampered));
}

#[test]
fn test_signed_same_proposal_with_other_parent_id_does_not_merge() {
    let (mut states, schemes, _verifier) = ed_cluster(4);
    let round = Round::new(EPOCH, View::new(2));
    let c_a = Candidate::new(round, View::new(1), Id::new(digest(1)), digest(99));
    let c_b = Candidate::new(round, View::new(1), Id::new(digest(2)), digest(99));
    assert_eq!(c_a.proposal(), c_b.proposal());
    let mut outputs = Vec::new();
    for peer in [1usize, 2] {
        outputs.extend(states[0].vote(
            Participant::from_usize(peer),
            Vote::Finalize(c_a.clone(), wire(&schemes[peer], &c_a)),
        ));
    }
    outputs.extend(states[0].vote(
        Participant::new(3),
        Vote::Finalize(c_b.clone(), wire(&schemes[3], &c_b)),
    ));
    assert!(finalized(&outputs).is_empty());
    assert!(blocks(&outputs).is_empty());
}

fn have_outputs(outputs: &[Output<PublicKey, Sha256Digest, SignedEd>]) -> Vec<Round> {
    outputs
        .iter()
        .filter_map(|o| match o {
            Output::BroadcastHave(round, _) => Some(*round),
            _ => None,
        })
        .collect()
}

fn sent(
    outputs: &[Output<PublicKey, Sha256Digest, SignedEd>],
) -> Vec<(Participant, Finalization<EdScheme, Sha256Digest>)> {
    outputs
        .iter()
        .filter_map(|o| match o {
            Output::SendFinalization { to, finalization } => Some((*to, finalization.clone())),
            _ => None,
        })
        .collect()
}

fn handed(
    schemes: &[EdScheme],
    cand: &Candidate<Sha256Digest>,
) -> Finalization<EdScheme, Sha256Digest> {
    Finalization {
        proposal: cand.proposal(),
        certificate: assemble(schemes, &[1, 2, 3], cand),
    }
}

/// Returns the one floor advertisement of a signed member's periodic tick.
fn tick(node: &mut EdState) -> (Round, Option<Participant>) {
    let outputs = node.summary_tick();
    let mut hints = outputs.iter().filter_map(|output| match output {
        Output::BroadcastHave(round, target) => Some((*round, *target)),
        _ => None,
    });
    let hint = hints.next().unwrap();
    assert!(hints.next().is_none());
    assert!(sent(&outputs).is_empty());
    hint
}

#[test]
fn test_signed_skew_then_lost_reply_from_the_only_holder() {
    let (mut nodes, schemes, _) = ed_cluster(4);
    let lagging = Participant::new(0);
    let holder = Participant::new(1);
    let source = Participant::new(2);
    let c1 = on_genesis(1, 7);
    let c2 = Candidate::new(
        Round::new(EPOCH, View::new(2)),
        c1.view(),
        c1.id(),
        digest(8),
    );

    // Node 1 advertises each decision just before node 0's tick. Live votes let node 0
    // catch up to the previous sample, so the fresh hint for view 2 draws no request.
    let _ = nodes[1].finalization(source, handed(&schemes, &c1));
    let (round, target) = tick(&mut nodes[1]);
    assert!(nodes[0].have(holder, round, target).is_empty());
    assert_eq!(tick(&mut nodes[0]), (Round::new(EPOCH, View::zero()), None));
    let _ = finalize_at_node_zero(&mut nodes, &schemes, &c1);
    let journal = records(nodes[1].finalization(source, handed(&schemes, &c2)));
    let (round, target) = tick(&mut nodes[1]);
    assert!(nodes[0].have(holder, round, target).is_empty());
    let cv = nodes[0].current_view();
    let _ = nodes[0].timeout(cv, TimeoutReason::Certification);
    assert_eq!(tick(&mut nodes[0]), (c1.round, None));

    // No more votes or hints arrive. The holder restarts after advertising view 2.
    // Its durable proof can answer the outstanding request before the first new tick.
    let request = (c1.round, Some(holder));
    assert_eq!(tick(&mut nodes[0]), request);
    let (mut restarted, _) = restart(&schemes[1], Floor::Genesis(digest(0)), journal).unwrap();
    let (round, target) = request;
    let lost = sent(&restarted.have(lagging, round, target));
    assert_eq!(lost.len(), 1);
    assert!(restarted.have(lagging, round, target).is_empty());

    // A lost answer does not consume the hint. Deliver the retry on the next interval.
    let _ = tick(&mut restarted);
    let (round, target) = tick(&mut nodes[0]);
    assert_eq!((round, target), request);
    let reply = sent(&restarted.have(lagging, round, target));
    assert_eq!(reply, lost);
    assert_eq!(reply[0].0, lagging);
    let outputs = nodes[0].finalization(holder, reply[0].1.clone());
    assert_eq!(finalized(&outputs).len(), 1);
    assert_eq!(nodes[0].highest_finalized(), &c2);
    assert_eq!(tick(&mut nodes[0]), (c2.round, None));
}

#[test]
fn test_signed_rotation_reaches_holder_despite_f_liars_and_partial_progress() {
    let (mut nodes, schemes, _) = ed_cluster(7);
    let me = Participant::new(0);
    let holder = Participant::new(3);
    let c1 = on_genesis(1, 7);
    let c2 = Candidate::new(
        Round::new(EPOCH, View::new(2)),
        c1.view(),
        c1.id(),
        digest(8),
    );
    let proof = |c: &Candidate<Sha256Digest>| Finalization {
        proposal: c.proposal(),
        certificate: assemble(&schemes, &[1, 2, 3, 4, 5], c),
    };
    let _ = nodes[3].finalization(Participant::new(4), proof(&c2));
    let (round, target) = tick(&mut nodes[3]);
    assert!(nodes[0].have(holder, round, target).is_empty());

    // Peers 1 and 2 claim ever higher views. They ignore requests and cannot move
    // the floor or send the cursor back to the start.
    for step in 0..=3 {
        for liar in [1, 2] {
            let high = Round::new(EPOCH, View::new(100 + step));
            assert!(nodes[0].have(Participant::new(liar), high, None).is_empty());
        }
        let (round, target) = tick(&mut nodes[0]);
        match step {
            0 => assert_eq!(target, None),
            1 => {
                assert_eq!(target, Some(Participant::new(1)));
                assert!(nodes[0].highest_finalized().view().is_zero());
                let _ = nodes[0].finalization(Participant::new(4), proof(&c1));
            }
            2 => assert_eq!(target, Some(Participant::new(2))),
            _ => {
                assert_eq!((round, target), (c1.round, Some(holder)));
                let reply = sent(&nodes[3].have(me, round, target));
                assert_eq!(reply.len(), 1);
                let _ = nodes[0].finalization(holder, reply[0].1.clone());
            }
        }
    }
    assert_eq!(nodes[0].highest_finalized(), &c2);
    assert_eq!(nodes[0].peers.len(), 7);
}

#[test]
fn test_signed_requests_are_staggered_and_only_the_named_peer_answers() {
    let (mut nodes, schemes, _) = ed_cluster(4);
    let c = on_genesis(1, 7);
    for (i, node) in nodes.iter_mut().enumerate() {
        for j in 0..4 {
            assert!(node.have(Participant::new(j), c.round, None).is_empty());
        }
        assert_eq!(tick(node).1, None);
        assert_eq!(tick(node).1, Some(Participant::from_usize((i + 1) % 4)));
        assert!(node.highest_finalized().view().is_zero());
    }

    let requester = Participant::new(0);
    let requested = Participant::new(2);
    let round = Round::new(EPOCH, View::zero());
    for (i, node) in nodes.iter_mut().enumerate().skip(1) {
        let _ = node.finalization(requester, handed(&schemes, &c));
        let _ = tick(node);
        assert!(node.have(requester, round, None).is_empty());
        let answers = sent(&node.have(requester, round, Some(requested)));
        assert_eq!(answers.len(), usize::from(i == 2));
        let _ = node.timeout(node.current_view(), TimeoutReason::Certification);
        assert!(node.have(requester, round, Some(requested)).is_empty());
    }
}

#[test]
fn test_signed_withdrawn_and_blocked_hints_do_not_trigger_requests() {
    let (mut nodes, schemes, _) = ed_cluster(4);
    let peer = Participant::new(1);
    let ahead = on_genesis(5, 7);
    let node = &mut nodes[0];
    assert!(node.have(peer, ahead.round, None).is_empty());
    assert_eq!(tick(node).1, None);
    assert!(
        node.have(peer, Round::new(EPOCH, View::zero()), None)
            .is_empty()
    );
    assert!(node.have(peer, ahead.round, None).is_empty());
    assert_eq!(tick(node).1, None);
    assert_eq!(tick(node).1, Some(peer));

    let mut forged = handed(&schemes, &ahead);
    forged.proposal.payload = digest(99);
    assert_eq!(
        blocks(&node.finalization(peer, forged)),
        vec![(peer, BlockReason::InvalidCertificate)]
    );
    assert!(node.have(peer, ahead.round, None).is_empty());
    assert_eq!(tick(node).1, None);
    assert!(node.highest_finalized().view().is_zero());
}

#[test]
fn test_signed_have_at_each_periodic_tick_from_identified_participants() {
    let (mut states, schemes, verifier) = ed_cluster(4);

    // A signer at genesis with an empty summary states view 0.
    let out = states[0].summary_tick();
    assert_eq!(have_outputs(&out), vec![Round::new(EPOCH, View::zero())]);

    // A keyless member states its floor view. A verifier-only instance states nothing.
    let member = Verifier::with_finalizer(
        verifier.participants().clone(),
        Some(Membership::Member(Participant::new(1))),
        verifier.finalizer().clone(),
    );
    let mut member = start(member, Floor::Genesis(digest(0)));
    assert_eq!(member.me(), Some(Participant::new(1)));
    assert!(member.voter.is_none());
    let out = member.summary_tick();
    assert!(out.iter().all(|o| matches!(o, Output::BroadcastHave(..))));
    assert_eq!(have_outputs(&out), vec![Round::new(EPOCH, View::zero())]);
    let mut observer = start(verifier, Floor::Genesis(digest(0)));
    assert!(observer.me().is_none());
    assert!(have_outputs(&observer.summary_tick()).is_empty());

    // A timeout summary sends no advertisement.
    let c1 = on_genesis(1, 7);
    let _ = finalize_at_node_zero(&mut states, &schemes, &c1);
    let cv = states[0].current_view();
    let out = states[0].timeout(cv, TimeoutReason::Certification);
    assert!(have_outputs(&out).is_empty());
    let out = states[0].summary_tick();
    assert_eq!(have_outputs(&out), vec![Round::new(EPOCH, View::new(1))]);
}

#[test]
fn test_signed_have_answers_once_per_peer_and_tick_with_current_floor() {
    let (mut states, schemes, verifier) = ed_cluster(4);
    let target = Some(Participant::new(0));
    let genesis = Round::new(EPOCH, View::zero());
    let c1 = on_genesis(1, 7);
    let _ = finalize_at_node_zero(&mut states, &schemes, &c1);
    let _ = states[0].summary_tick();
    let cert1 = states[0].floor_cert.clone().unwrap();

    // Each peer below the floor can receive one certificate per tick.
    let out = states[0].have(Participant::new(1), genesis, target);
    let answers = sent(&out);
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0].0, Participant::new(1));
    assert_eq!(answers[0].1.proposal, c1.proposal());
    assert_eq!(answers[0].1.certificate, cert1);
    assert!(answers[0].1.verify(&mut test_rng(), &verifier, &Sequential));
    assert!(
        states[0]
            .have(Participant::new(1), genesis, target)
            .is_empty()
    );

    // A view at or above the floor, another epoch, an unknown sender, or the node itself
    // draws nothing or a block.
    assert!(
        states[0]
            .have(Participant::new(2), c1.round, target)
            .is_empty()
    );
    assert!(
        states[0]
            .have(Participant::new(2), Round::new(EPOCH, View::new(5)), target)
            .is_empty()
    );
    assert!(
        states[0]
            .have(
                Participant::new(2),
                Round::new(Epoch::new(2), View::zero()),
                target
            )
            .is_empty()
    );
    assert!(
        states[0]
            .have(Participant::new(0), genesis, target)
            .is_empty()
    );
    assert_eq!(
        blocks(&states[0].have(Participant::new(9), genesis, target)),
        vec![(Participant::new(9), BlockReason::UnknownParticipant)]
    );

    // Answers carry the newest certificate, even if it formed after the last tick.
    let c2 = Candidate::new(
        Round::new(EPOCH, View::new(2)),
        View::new(1),
        c1.id(),
        digest(8),
    );
    let _ = finalize_at_node_zero(&mut states, &schemes, &c2);
    let answers = sent(&states[0].have(Participant::new(2), genesis, target));
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0].1.proposal, c2.proposal());
    assert_eq!(
        Some(&answers[0].1.certificate),
        states[0].floor_cert.as_ref()
    );

    // A peer at the previous floor can request the new proof.
    let answers = sent(&states[0].have(Participant::new(3), c1.round, target));
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0].1.proposal, c2.proposal());
    assert!(
        states[0]
            .have(
                Participant::new(3),
                Round::new(EPOCH, View::new(u64::MAX)),
                target
            )
            .is_empty()
    );

    // The reserved view must not leave a recovery hint.
    assert_eq!(tick(&mut states[0]).1, None);
    assert_eq!(tick(&mut states[0]).1, None);

    // A new interval lets the holder answer peer 1 again.
    let answers = sent(&states[0].have(Participant::new(1), c1.round, target));
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0].1.proposal, c2.proposal());
}

#[test]
fn test_signed_install_checks_cheap_rules_first_and_moves_floor() {
    let (mut states, schemes, verifier) = ed_cluster(4);
    let c1 = on_genesis(1, 7);
    let good = handed(&schemes, &c1);

    // A certificate from the node's own index is dropped.
    assert!(
        states[0]
            .finalization(Participant::new(0), good.clone())
            .is_empty()
    );
    assert_eq!(states[0].highest_finalized().view(), View::zero());

    // Another epoch is dropped without a fault.
    let mut other_epoch = good.clone();
    other_epoch.proposal.round = Round::new(Epoch::new(2), View::new(1));
    assert!(
        states[0]
            .finalization(Participant::new(1), other_epoch)
            .is_empty()
    );

    // A receipt and a bad structure block the sender.
    let receipt = Finalization {
        proposal: c1.proposal(),
        certificate: schemes[0].receipt([1, 2, 3].map(Participant::new)).unwrap(),
    };
    assert_eq!(
        blocks(&states[0].finalization(Participant::new(1), receipt)),
        vec![(Participant::new(1), BlockReason::InvalidCertificate)]
    );
    let mut bad_parent = good.clone();
    bad_parent.proposal.parent = View::new(1);
    assert_eq!(
        blocks(&states[0].finalization(Participant::new(2), bad_parent)),
        vec![(Participant::new(2), BlockReason::InvalidCertificate)]
    );

    // A tampered payload costs one verification and blocks the sender. Its later valid
    // certificate is dropped.
    let mut tampered = good.clone();
    tampered.proposal.payload = digest(70);
    assert_eq!(
        blocks(&states[0].finalization(Participant::new(3), tampered)),
        vec![(Participant::new(3), BlockReason::InvalidCertificate)]
    );
    assert!(
        states[0]
            .finalization(Participant::new(3), good.clone())
            .is_empty()
    );
    assert_eq!(states[0].highest_finalized().view(), View::zero());

    // A view at or below the floor is dropped unverified, also a tampered certificate and
    // a rival candidate there.
    let (mut states, schemes, _) = ed_cluster(4);
    let _ = states[0].finalization(Participant::new(1), good.clone());
    assert_eq!(states[0].highest_finalized(), &c1);
    let mut tampered = good;
    tampered.proposal.payload = digest(70);
    assert!(
        states[0]
            .finalization(Participant::new(2), tampered)
            .is_empty()
    );
    let rival = on_genesis(1, 8);
    let mut rival_bad = handed(&schemes, &rival);
    rival_bad.proposal.payload = digest(71);
    assert!(
        states[0]
            .finalization(Participant::new(2), rival_bad)
            .is_empty()
    );
    assert!(states[0].blocked.is_empty());

    // Between the floor and cv: cv stays, own votes in surviving views stay.
    let (mut states, schemes, _) = ed_cluster(4);
    for view in 1..=3u64 {
        for peer in [1u32, 2, 3] {
            let _ = states[0].vote(
                Participant::new(peer),
                Vote::Nullified(Round::new(EPOCH, View::new(view))),
            );
        }
    }
    assert_eq!(states[0].current_view(), View::new(4));
    let c2 = on_genesis(2, 9);
    let out = states[0].finalization(Participant::new(1), handed(&schemes, &c2));
    assert_eq!(states[0].highest_finalized(), &c2);
    assert_eq!(states[0].current_view(), View::new(4));
    assert!(
        states[0]
            .own_votes(View::new(3))
            .contains(&Vote::Nullified(Round::new(EPOCH, View::new(3))))
    );
    let rec = out
        .iter()
        .position(|o| matches!(o, Output::Record(Record::Finalized { candidate, .. }) if *candidate == c2))
        .expect("the install is journaled");
    let rep = out
        .iter()
        .position(|o| matches!(o, Output::Report(CertificateActivity::Finalization(_))))
        .expect("the install is reported");
    let broadcast = out
        .iter()
        .position(|o| matches!(o, Output::BroadcastFinalized(c) if *c == c2))
        .expect("a signer broadcasts the decision");
    let pruned = out
        .iter()
        .position(|o| matches!(o, Output::Pruned(v) if *v == View::new(2)))
        .expect("the install prunes below its view");
    assert!(rec < rep && rep < broadcast && broadcast < pruned);

    // Above cv: cv moves past it, R1 or R2 runs on the new floor, and the install casts
    // no vote and records no certify result.
    let c5 = Candidate::new(
        Round::new(EPOCH, View::new(5)),
        View::new(2),
        c2.id(),
        digest(10),
    );
    let leader = states[0].leader(View::new(6));
    if leader != Participant::new(0) {
        let c6 = Candidate::new(
            Round::new(EPOCH, View::new(6)),
            View::new(5),
            c5.id(),
            digest(11),
        );
        let _ = states[0].vote(leader, Vote::Notarize(c6));
    }
    let out = states[0].finalization(Participant::new(1), handed(&schemes, &c5));
    assert_eq!(states[0].highest_finalized(), &c5);
    assert_eq!(states[0].current_view(), View::new(6));
    let parent = (View::new(5), c5.payload);
    assert!(out.iter().any(|o| match o {
        Output::Propose(context) => context.parent == parent,
        Output::Verify { context, .. } => context.parent == parent,
        _ => false,
    }));
    assert!(
        !out.iter()
            .any(|o| matches!(o, Output::Record(Record::Certified { .. })))
    );
    assert!(!out.iter().any(|o| matches!(
        o,
        Output::Broadcast(vote) if vote.candidate() == Some(&c5)
    )));

    // Far above cv, below the 16 future views that the sender already fills: no vote
    // admission applies, and the floor and cv move there.
    let (mut states, schemes, _) = ed_cluster(4);
    for view in 121..121 + FUTURE_VIEW_BUDGET as u64 {
        let _ = states[0].vote(
            Participant::new(1),
            Vote::Nullified(Round::new(EPOCH, View::new(view))),
        );
    }
    assert_eq!(states[0].current_view(), View::new(1));
    assert_eq!(
        states[0].future_views[&Participant::new(1)].len(),
        FUTURE_VIEW_BUDGET
    );
    let far = on_genesis(120, 12);
    let out = states[0].finalization(Participant::new(1), handed(&schemes, &far));
    assert_eq!(states[0].highest_finalized(), &far);
    assert_eq!(states[0].current_view(), View::new(121));
    assert_eq!(finalization_reports(&out).len(), 1);

    // A verifier-only instance installs without a broadcast.
    let mut observer = start(verifier, Floor::Genesis(digest(0)));
    assert!(observer.me().is_none());
    let out = observer.finalization(Participant::new(1), handed(&schemes, &c2));
    assert_eq!(observer.highest_finalized(), &c2);
    assert!(
        !out.iter()
            .any(|o| matches!(o, Output::BroadcastFinalized(_)))
    );
}

#[test]
fn test_signed_installed_floor_takes_no_vote() {
    let (mut states, schemes, _verifier) = ed_cluster(4);
    let c1 = on_genesis(1, 7);
    let _ = states[0].finalization(Participant::new(1), handed(&schemes, &c1));
    assert_eq!(states[0].highest_finalized(), &c1);
    for peer in [1u32, 2] {
        assert!(
            states[0]
                .vote(Participant::new(peer), Vote::Notarized(c1.clone()))
                .is_empty()
        );
    }
    assert!(states[0].own_votes(View::new(1)).is_empty());
    // The votes at the floor view are not stored either.
    let stored = states[0]
        .views
        .get(&View::new(1))
        .and_then(|vs| vs.candidates.get(&c1.id()))
        .map(|cs| cs.notarized_votes.clone())
        .unwrap_or_default();
    assert!(stored.is_empty(), "{stored:?}");
}

#[test]
fn test_signed_crash_prefix_with_an_echo_keeps_the_installed_floor() {
    // The floor and the resulting Echo are in different journal sections. A crash
    // that preserves the Echo must also preserve the proof that entered its view.
    let (mut states, schemes, _verifier) = ed_cluster(4);
    let floor = on_genesis(1_023, 7);
    let child = Candidate::new(
        Round::new(EPOCH, View::new(1_024)),
        floor.view(),
        floor.id(),
        digest(8),
    );
    assert_ne!(section(floor.view()), section(child.view()));
    for peer in [1u32, 2] {
        let out = states[0].vote(Participant::new(peer), Vote::Notarize(child.clone()));
        assert!(records(out).is_empty());
    }
    let handover = handed(&schemes, &floor);
    let turn = records(states[0].finalization(Participant::new(1), handover.clone()));
    assert!(
        turn.iter()
            .any(|r| matches!(r, Record::Echo { candidate, .. } if *candidate == child))
    );

    let mut echo_kept = 0;
    for crashed in crash_prefixes(&[], &turn) {
        let echo = crashed.iter().any(|r| matches!(r, Record::Echo { .. }));
        let (node, out) = restart(&schemes[0], Floor::Genesis(digest(0)), crashed).unwrap();
        if !echo {
            continue;
        }
        echo_kept += 1;
        assert_eq!(node.highest_finalized(), &floor);
        assert_eq!(node.floor_cert.as_ref(), Some(&handover.certificate));
        assert_eq!(finalization_reports(&out).len(), 1);
        assert!(node.current_view() >= child.view());
        assert!(
            node.own_votes(child.view())
                .contains(&Vote::Echo(child.clone()))
        );
    }
    assert!(echo_kept > 0);
}

#[test]
fn test_signed_floor_keeps_the_first_certificate_across_interleaved_records() {
    // One journal section holds two certificates of c1 with an own vote of view 2 between
    // them. The floor takes the first one, which the restart reports. Fails if replay
    // keeps the last certificate of a view or orders records by view.
    let (_states, schemes, _verifier) = ed_cluster(4);
    let c1 = on_genesis(1, 7);
    let first = assemble(&schemes, &[1, 2, 3], &c1);
    let second = assemble(&schemes, &[0, 2, 3], &c1);
    assert_ne!(first, second);
    let c2 = Candidate::new(
        Round::new(EPOCH, View::new(2)),
        View::new(1),
        c1.id(),
        digest(9),
    );
    let journal = vec![
        Record::Finalized {
            candidate: c1.clone(),
            signers: first.clone(),
        },
        Record::Vote(Vote::Notarize(c2.clone())),
        Record::Finalized {
            candidate: c1.clone(),
            signers: second,
        },
    ];
    let (node, out) = restart(&schemes[0], Floor::Genesis(digest(0)), journal).unwrap();
    assert_eq!(node.highest_finalized(), &c1);
    assert_eq!(node.floor_cert.as_ref(), Some(&first));
    let reports = finalization_reports(&out);
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].certificate, first);
    assert!(node.own_votes(View::new(2)).contains(&Vote::Notarize(c2)));
}

#[test]
fn test_signed_stale_finalized_records_keep_ids_and_no_certificate() {
    // One journal section holds Finalized records of views 1 and 2, below a configured
    // floor at view 3 or below the replay floor that a later record raises. Two
    // certificates of different candidates at view 1 fail replay in both cases. Matching
    // records cause no report, and replay keeps no certificate below its floor. Fails if
    // replay skips the conflict check below its floor, reports a stale record, or keeps
    // the certificates of stale records.
    let (_states, schemes, _verifier) = ed_cluster(4);
    let c1 = on_genesis(1, 7);
    let rival = on_genesis(1, 8);
    let c2 = Candidate::new(
        Round::new(EPOCH, View::new(2)),
        View::new(1),
        c1.id(),
        digest(9),
    );
    let c3 = Candidate::new(
        Round::new(EPOCH, View::new(3)),
        View::new(2),
        c2.id(),
        digest(10),
    );
    let finalized = |c: &Candidate<Sha256Digest>, signers: &[usize]| Record::Finalized {
        candidate: c.clone(),
        signers: assemble(&schemes, signers, c),
    };
    let configured = Floor::Finalized(Finalization {
        proposal: c3.proposal(),
        certificate: assemble(&schemes, &[1, 2, 3], &c3),
    });
    let elector = RoundRobin::<Sha256>::default().build(schemes[0].participants());
    for (floor, top) in [(configured, &c3), (Floor::Genesis(digest(0)), &c2)] {
        // Conflicting certificates of view 1 fail replay.
        let conflict = vec![
            finalized(&c1, &[1, 2, 3]),
            finalized(&c2, &[1, 2, 3]),
            finalized(&rival, &[0, 2, 3]),
        ];
        assert_eq!(
            restart(&schemes[0], floor.clone(), conflict).err(),
            Some(ReplayError::ConflictingFinalized(View::new(1)))
        );

        // Matching certificates below the floor are neither kept nor reported.
        let mut state = State::with_floor(
            EPOCH,
            schemes[0].clone(),
            elector.clone(),
            floor,
            &mut node_rng(&schemes[0], 0),
        );
        for record in [
            finalized(&c1, &[1, 2, 3]),
            finalized(&c1, &[0, 2, 3]),
            finalized(&c2, &[1, 2, 3]),
        ] {
            state.replay(record).unwrap();
        }
        assert!(
            state
                .replayed_finalizations
                .keys()
                .all(|view| *view >= state.highest_finalized().view()),
            "{:?}",
            state.replayed_finalizations.keys()
        );
        let out = state.end_replay();
        assert_eq!(state.highest_finalized(), top);
        let reports = finalization_reports(&out);
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].proposal, top.proposal());
    }
}

#[test]
fn test_signed_last_real_view_decision_enters_terminal_view() {
    let last_real = on_genesis(u64::MAX - 1, 7);
    for handover in [true, false] {
        let (mut states, schemes, verifier) = ed_cluster(4);
        let out = if handover {
            states[0].finalization(Participant::new(1), handed(&schemes, &last_real))
        } else {
            let mut out = Vec::new();
            for peer in [1usize, 2, 3] {
                out.extend(states[0].vote(
                    Participant::from_usize(peer),
                    Vote::Finalize(last_real.clone(), wire(&schemes[peer], &last_real)),
                ));
            }
            out
        };
        assert_eq!(states[0].highest_finalized(), &last_real);
        assert_eq!(finalization_reports(&out).len(), 1);
        let mut restarted = assert_terminal(&mut states[0], out);
        assert_eq!(restarted.floor_cert, states[0].floor_cert);

        // Both nodes held the last real view at their last tick and answer a peer
        // behind it with its certificate.
        for node in [&mut states[0], &mut restarted] {
            let answers = sent(&node.have(
                Participant::new(2),
                Round::new(EPOCH, View::zero()),
                Some(Participant::new(0)),
            ));
            assert_eq!(answers.len(), 1);
            assert_eq!(answers[0].1.proposal, last_real.proposal());
            assert!(answers[0].1.verify(&mut test_rng(), &verifier, &Sequential));
            assert!(
                node.have(
                    Participant::new(3),
                    Round::new(EPOCH, last_real.view()),
                    Some(Participant::new(0))
                )
                .is_empty()
            );
        }
    }
}

#[test]
fn test_signed_every_inner_scheme_through_state_and_batch() {
    fn run<I>(schemes: Vec<Verifier<I::Name, Signed<I>>>)
    where
        I: Signer<Name = PublicKey>
            + UnboundedCodec
            + for<'a> commonware_cryptography::certificate::Verifier<
                Subject<'a, Sha256Digest> = FinalizeSubject<'a>,
                Faults = commonware_utils::N3f1,
            >,
        I::Certificate: 'static,
    {
        let mut node = start(schemes[0].clone(), Floor::Genesis(digest(0)));
        let verifier = schemes[3].clone();

        // Signatures decoded from wire batches assemble a certificate that verifies.
        let c1 = on_genesis(1, 42);
        let mut reported = Vec::new();
        for p in [1usize, 2, 3] {
            let sig = schemes[p].finalizer().sign(&c1.id()).unwrap();
            let bytes = Batch::new(vec![Statement::Finalize(c1.clone(), sig)])
                .unwrap()
                .encode();
            let batch =
                Batch::<Sha256Digest, Lazy<I::Signature>>::decode_cfg(bytes, &MAX_BATCH_SIZE)
                    .expect("signed batch decodes");
            reported.extend(finalization_reports(
                &node.batch(Participant::from_usize(p), batch),
            ));
        }
        assert_eq!(reported.len(), 1);
        assert!(reported[0].verify(&mut test_rng(), &verifier, &Sequential));

        // A node that missed the votes installs the certificate that a peer hands over. A
        // certificate that names another parent fails verification and blocks its sender.
        let mut peer = start(schemes[2].clone(), Floor::Genesis(digest(0)));
        let mut tampered = reported[0].clone();
        if let Certificate::Finalization { parent_id, .. } = &mut tampered.certificate {
            *parent_id = Id::new(digest(9));
        }
        assert_eq!(
            blocks(&peer.finalization(Participant::new(1), tampered)),
            vec![(Participant::new(1), BlockReason::InvalidCertificate)]
        );
        let out = peer.finalization(Participant::new(0), reported[0].clone());
        assert_eq!(finalization_reports(&out).len(), 1);
        assert_eq!(peer.highest_finalized(), &c1);

        // A signature of another signer fails at the quorum attempt.
        let c2 = Candidate::new(
            Round::new(EPOCH, View::new(2)),
            View::new(1),
            c1.id(),
            digest(43),
        );
        let mut outputs = node.vote(
            Participant::new(1),
            Vote::Finalize(c2.clone(), schemes[2].finalizer().sign(&c2.id()).unwrap()),
        );
        for p in [2usize, 3] {
            outputs.extend(node.vote(
                Participant::from_usize(p),
                Vote::Finalize(c2.clone(), schemes[p].finalizer().sign(&c2.id()).unwrap()),
            ));
        }
        assert_eq!(
            blocks(&outputs),
            vec![(Participant::new(1), BlockReason::InvalidSignature)]
        );
    }

    let mut rng = test_rng();
    let fx = crate::simplex::unsigned::verifier::secp256r1::fixture(&mut rng, NS, 4);
    run(fx.schemes.into_iter().map(Verifier::signed).collect());
    let fx = crate::simplex::unsigned::verifier::bls12381_multisig::fixture::<
        commonware_cryptography::bls12381::primitives::variant::MinPk,
        _,
    >(&mut rng, NS, 4);
    run(fx.schemes.into_iter().map(Verifier::signed).collect());
    let fx = crate::simplex::unsigned::verifier::bls12381_threshold::fixture::<
        commonware_cryptography::bls12381::primitives::variant::MinSig,
        _,
    >(&mut rng, NS, 4);
    run(fx.schemes.into_iter().map(Verifier::signed).collect());
    let fx = crate::simplex::unsigned::verifier::ml_dsa::fixture::<
        commonware_cryptography_ml_dsa::MlDsa65,
        _,
    >(&mut rng, NS, 4);
    run(fx.schemes.into_iter().map(Verifier::signed).collect());
    let fx = crate::simplex::unsigned::verifier::fn_dsa::fixture::<
        commonware_cryptography_fn_dsa::FnDsa512,
        _,
    >(&mut rng, NS, 4);
    run(fx.schemes.into_iter().map(Verifier::signed).collect());
}

/// The check of the configured floor, a quorum attempt and a hand-over check draw from the
/// one generator of the engine, in this order, and their coins depend on its seed.
/// Wrong rules: a check seeds a generator of its own (from a constant or from the
/// statement), the state keeps a generator other than the one that checked the floor, or
/// the generator ignores the seed that the engine draws from its runtime.
#[test]
fn test_signed_checks_draw_from_the_engine_generator() {
    use crate::simplex::unsigned::verifier::drawing::{Drawing, take_draws};
    type DrawSigned = Signed<Drawing<u_ed25519::Scheme<PublicKey>>>;

    let fx = u_ed25519::fixture(&mut test_rng(), NS, 4);
    let schemes: Vec<Verifier<PublicKey, DrawSigned>> = fx
        .schemes
        .into_iter()
        .map(|s| Verifier::signed(Drawing(s)))
        .collect();
    let finalization = |cand: &Candidate<Sha256Digest>| {
        let signatures = [1usize, 2, 3].map(|i| {
            (
                Participant::from_usize(i),
                schemes[i].finalizer().sign(&cand.id()).unwrap(),
            )
        });
        Finalization {
            proposal: cand.proposal(),
            certificate: Certificate::finalization(
                cand.parent_id,
                schemes[0]
                    .finalizer()
                    .assemble(signatures.into_iter())
                    .unwrap(),
            ),
        }
    };
    let c1 = on_genesis(1, 7);
    let c2 = Candidate::new(
        Round::new(EPOCH, View::new(2)),
        View::new(1),
        c1.id(),
        digest(8),
    );
    let c3 = Candidate::new(
        Round::new(EPOCH, View::new(3)),
        View::new(2),
        c2.id(),
        digest(9),
    );
    let floor = finalization(&c1);
    let handover = finalization(&c3);
    let votes: Vec<_> = [1usize, 2, 3]
        .map(|i| (Participant::from_usize(i), wire(&schemes[i], &c2)))
        .into();

    // Runs the three checks on a node whose engine draws its generator from a runtime
    // seeded with `seed`, and returns the first coins of each check.
    let run = |seed: u64| {
        let _ = take_draws();
        let elector = RoundRobin::<Sha256>::default().build(schemes[0].participants());
        let mut node = State::with_floor(
            EPOCH,
            schemes[0].clone(),
            elector,
            Floor::Finalized(floor.clone()),
            &mut ChaCha8Rng::seed_from_u64(seed),
        );
        let _ = node.end_replay();
        for (sender, signature) in &votes {
            let _ = node.vote(*sender, Vote::Finalize(c2.clone(), signature.clone()));
        }
        assert_eq!(node.highest_finalized(), &c2);
        let _ = node.finalization(Participant::new(1), handover.clone());
        assert_eq!(node.highest_finalized(), &c3);
        <[[u8; 32]; 3]>::try_from(take_draws()).expect("one draw for each check")
    };
    let coins = run(7);

    // A twin generator from the same seed, passed through the same three checks in order,
    // draws the same coins.
    let finalizer = schemes[0].finalizer();
    let mut twin = DrawSigned::generator(&mut ChaCha8Rng::seed_from_u64(7));
    let _ = finalizer.resolve_floor_anchor::<PublicKey, Sha256Digest>(&mut twin, EPOCH, &floor);
    assert_eq!(take_draws(), [coins[0]]);
    let pending: Vec<_> = votes.iter().map(|(p, s)| (*p, s)).collect();
    assert!(
        finalizer
            .optimistic_assemble(&mut twin, &c2.id(), &pending, &[])
            .is_ok()
    );
    assert_eq!(take_draws(), [coins[1]]);
    let Certificate::Finalization { certificate, .. } = &handover.certificate else {
        panic!("a handed-over certificate is a finalization");
    };
    assert!(finalizer.verify_handover_certificate(&mut twin, &c3.id(), certificate));
    assert_eq!(take_draws(), [coins[2]]);

    // No check repeats the coins of another. Another seed gives other coins at every
    // check, and the same seed gives the same coins.
    assert_ne!(coins[0], coins[1]);
    assert_ne!(coins[1], coins[2]);
    assert_ne!(coins[0], coins[2]);
    for (a, b) in coins.iter().zip(run(8).iter()) {
        assert_ne!(a, b);
    }
    assert_eq!(run(7), coins);
}

/// Restarts a signed node over a journal whose floor section holds stale certificates, two
/// certificates of one view, an own vote and a floor advance. The configured floor is
/// below, at and above the journal floor. The restored floor keeps the first journaled
/// certificate of its view and is reported once. A stale record with a matching id keeps no
/// certificate and causes no report. A conflicting id at a stale view fails replay. The
/// floor check and then the first quorum attempt draw from the generator of the engine.
/// Fails if replay keeps the last certificate of a view or the certificates of stale views,
/// if a configured floor at the view of the journal floor replaces the journaled
/// certificate, if the state keeps a generator other than the one that checked the floor,
/// or if replay checks a journaled certificate.
fn signed_replay_with_engine_generator<I>(inner: Vec<I>)
where
    I: Signer<Name = PublicKey>
        + UnboundedCodec
        + for<'a> commonware_cryptography::certificate::Verifier<
            Subject<'a, Sha256Digest> = FinalizeSubject<'a>,
            Faults = commonware_utils::N3f1,
        >,
    I::Certificate: 'static,
{
    use crate::simplex::unsigned::verifier::drawing::{Drawing, take_draws};
    type DrawScheme<I> = Verifier<PublicKey, Signed<Drawing<I>>>;

    let schemes: Vec<DrawScheme<I>> = inner
        .into_iter()
        .map(|s| Verifier::signed(Drawing(s)))
        .collect();
    let cert = |c: &Candidate<Sha256Digest>, signers: &[usize]| {
        let signatures = signers.iter().map(|&i| {
            (
                Participant::from_usize(i),
                schemes[i].finalizer().sign(&c.id()).unwrap(),
            )
        });
        Certificate::finalization(
            c.parent_id,
            schemes[0].finalizer().assemble(signatures).unwrap(),
        )
    };
    let child = |parent: &Candidate<Sha256Digest>, view: u64, byte: u8| {
        Candidate::new(
            Round::new(EPOCH, View::new(view)),
            parent.view(),
            parent.id(),
            digest(byte),
        )
    };
    let c1 = on_genesis(1, 11);
    let rival = on_genesis(1, 12);
    let c2 = child(&c1, 2, 13);
    let c3 = child(&c2, 3, 14);
    let c5 = child(&c3, 5, 15);
    let c6 = child(&c5, 6, 16);
    let c7 = child(&c6, 7, 17);
    let fin = |c: &Candidate<Sha256Digest>, signers: &[usize]| Record::Finalized {
        candidate: c.clone(),
        signers: cert(c, signers),
    };
    let floor = |c: &Candidate<Sha256Digest>| {
        Floor::Finalized(Finalization {
            proposal: c.proposal(),
            certificate: cert(c, &[0, 1, 3]),
        })
    };
    // Section 0: stale certificates of views 1 and 2, two certificates of view 3, an own
    // vote of view 4, a floor advance to view 5 with two certificates, then a certificate
    // of view 3 again.
    let journal = vec![
        fin(&c1, &[1, 2, 3]),
        fin(&c2, &[1, 2, 3]),
        fin(&c3, &[0, 1, 2]),
        fin(&c3, &[1, 2, 3]),
        Record::Vote(Vote::Nullify(Round::new(EPOCH, View::new(4)))),
        fin(&c5, &[0, 1, 2]),
        fin(&c5, &[1, 2, 3]),
        fin(&c3, &[0, 1, 2]),
    ];
    let elector = RoundRobin::<Sha256>::default().build(schemes[0].participants());
    for (configured, top, next) in [(&c2, &c5, &c6), (&c5, &c5, &c6), (&c6, &c6, &c7)] {
        // A conflicting id at a stale view fails replay.
        let mut state = State::with_floor(
            EPOCH,
            schemes[0].clone(),
            elector.clone(),
            floor(configured),
            &mut node_rng(&schemes[0], 0),
        );
        state.replay(fin(&c1, &[1, 2, 3])).unwrap();
        assert_eq!(
            state.replay(fin(&rival, &[0, 2, 3])),
            Err(ReplayError::ConflictingFinalized(View::new(1)))
        );

        take_draws();
        let mut state = State::with_floor(
            EPOCH,
            schemes[0].clone(),
            elector.clone(),
            floor(configured),
            &mut node_rng(&schemes[0], 1),
        );
        for record in journal.clone() {
            state.replay(record).unwrap();
        }
        assert!(
            state
                .replayed_finalizations
                .keys()
                .all(|view| *view >= top.view()),
            "stale certificates kept: {:?}",
            state.replayed_finalizations.keys()
        );
        let out = state.end_replay();
        assert_eq!(state.highest_finalized(), top);
        // Only a configured floor above the journal keeps its own certificate.
        let expected = if configured.view() > c5.view() {
            cert(top, &[0, 1, 3])
        } else {
            cert(top, &[0, 1, 2])
        };
        assert_eq!(state.floor_cert.as_ref(), Some(&expected));
        let reports = finalization_reports(&out);
        assert_eq!(reports.len(), 1, "{reports:?}");
        assert_eq!(reports[0].proposal, top.proposal());
        assert_eq!(reports[0].certificate, expected);

        // The first quorum attempt after the restart draws from the same generator.
        let mut pending = Vec::new();
        for peer in [1usize, 2, 3] {
            let signature = wire(&schemes[peer], next);
            pending.push((Participant::from_usize(peer), signature.clone()));
            let _ = state.vote(
                Participant::from_usize(peer),
                Vote::Finalize(next.clone(), signature),
            );
        }
        assert_eq!(state.highest_finalized(), next);
        let draws = take_draws();
        assert_eq!(draws.len(), 2, "one floor check and one quorum attempt");
        assert_ne!(draws[0], draws[1]);

        // A twin of the generator draws the same coins for the same two checks.
        let mut twin = Signed::<Drawing<I>>::generator(&mut node_rng(&schemes[0], 1));
        let Floor::Finalized(anchor) = floor(configured) else {
            unreachable!()
        };
        let finalizer = schemes[0].finalizer();
        let _ =
            finalizer.resolve_floor_anchor::<PublicKey, Sha256Digest>(&mut twin, EPOCH, &anchor);
        let pending: Vec<_> = pending.iter().map(|(p, s)| (*p, s)).collect();
        assert!(
            finalizer
                .optimistic_assemble(&mut twin, &next.id(), &pending, &[])
                .is_ok()
        );
        assert_eq!(take_draws(), draws);
    }
}

#[test]
fn test_signed_replay_with_engine_generator_ed25519() {
    let fx = u_ed25519::fixture(&mut test_rng(), NS, 4);
    signed_replay_with_engine_generator(fx.schemes);
}

#[test]
fn test_signed_replay_with_engine_generator_ml_dsa() {
    let fx = crate::simplex::unsigned::verifier::ml_dsa::fixture::<
        commonware_cryptography_ml_dsa::MlDsa65,
        _,
    >(&mut test_rng(), NS, 4);
    signed_replay_with_engine_generator(fx.schemes);
}

/// Measures the journal cost of signed finalize with ML-DSA-65 and 100 validators. Every
/// decision journals a `Finalized` record with its certificate of 67 signatures, so one
/// journal section holds 1,024 of them. Replay of that section keeps the id of each view
/// and the certificate of the last view only. The test checks the exact size of a record
/// and of the section, and what replay keeps. Fails if a record is not 221,835 bytes, or
/// if replay keeps the certificate of a view below the floor.
#[test]
fn test_signed_ml_dsa_65_journal_section_cost() {
    use crate::simplex::unsigned::actor::section;
    use commonware_codec::EncodeSize as _;

    let fx = crate::simplex::unsigned::verifier::ml_dsa::fixture::<
        commonware_cryptography_ml_dsa::MlDsa65,
        _,
    >(&mut test_rng(), NS, 100);
    let schemes: Vec<_> = fx.schemes.into_iter().map(Verifier::signed).collect();
    let quorum = schemes[0].participants().quorum::<N3f1>() as usize;
    assert_eq!(quorum, 67);

    // The views of section 1, each a child of the one before. The records share one
    // certificate: replay does not verify it. Every view encodes in two bytes.
    let first = Candidate::new(
        Round::new(EPOCH, View::new(1_024)),
        View::new(1_023),
        Id::new(digest(2)),
        digest(1),
    );
    let signatures = schemes.iter().take(quorum).enumerate().map(|(i, s)| {
        (
            Participant::from_usize(i),
            s.finalizer().sign(&first.id()).unwrap(),
        )
    });
    let inner = schemes[0].finalizer().assemble(signatures).unwrap();
    let record = |candidate: &Candidate<Sha256Digest>| Record::Finalized {
        candidate: candidate.clone(),
        signers: Certificate::finalization(candidate.parent_id, inner.clone()),
    };
    let size = record(&first).encode().len();
    // The record and candidate take 70 bytes. The proof adds an empty bitmap, a parent ID,
    // a 100-bit signer bitmap and a length-prefixed vector of 67 signatures.
    assert_eq!(size, 70 + 8 + 32 + 21 + 1 + 67 * 3_309);
    // The views 1,024 to 2,047 fill journal section 1.
    assert_eq!(section(View::new(1_024)), 1);
    assert_eq!(section(View::new(2_047)), 1);
    assert_eq!(section(View::new(2_048)), 2);

    let elector = RoundRobin::<Sha256>::default().build(schemes[0].participants());
    let mut state = State::with_floor(
        EPOCH,
        schemes[0].clone(),
        elector,
        Floor::Genesis(digest(0)),
        &mut node_rng(&schemes[0], 0),
    );
    let mut candidate = first;
    let mut section = 0;
    for view in 1_025..=2_048u64 {
        let next = Candidate::new(
            Round::new(EPOCH, View::new(view)),
            candidate.view(),
            candidate.id(),
            digest(1),
        );
        let record = record(&candidate);
        section += record.encode_size();
        state.replay(record).unwrap();
        candidate = next;
    }
    assert_eq!(section, 1_024 * size);
    assert_eq!(section, 227_159_040);
    assert_eq!(state.replayed_finalized_ids.len(), 1_024);
    assert_eq!(
        state.replayed_finalizations.keys().collect::<Vec<_>>(),
        [&View::new(2_047)]
    );
    assert_eq!(state.highest_finalized().view(), View::new(2_047));
}

/// Assembles a Counting certificate over `cand` from signers 1 to 5.
fn counting_finalization(
    schemes: &[CountScheme],
    cand: &Candidate<Sha256Digest>,
) -> Finalization<CountScheme, Sha256Digest> {
    let signatures = (1..=5usize).map(|i| {
        (
            Participant::from_usize(i),
            schemes[i].finalizer().sign(&cand.id()).unwrap(),
        )
    });
    Finalization {
        proposal: cand.proposal(),
        certificate: Certificate::finalization(
            cand.parent_id,
            schemes[0].finalizer().assemble(signatures).unwrap(),
        ),
    }
}

#[test]
fn test_signed_quorum_attempt_over_q_plus_one_claims_blocks_and_decides_in_one_step() {
    let (mut states, schemes, logs, verifier) = counting_cluster(7, true);
    let c = on_genesis(1, 7);
    let other = on_genesis(1, 8);

    // Six claims, one invalid, are stored before one evaluation runs.
    let cs = states[0]
        .views
        .entry(View::new(1))
        .or_default()
        .candidates
        .entry(c.id())
        .or_insert_with(|| CandidateState::new(c.clone()));
    cs.finalize.insert(
        Participant::new(1),
        (wire(&schemes[1], &other), SignatureState::Pending),
    );
    for peer in [2usize, 3, 4, 5, 6] {
        cs.finalize.insert(
            Participant::from_usize(peer),
            (wire(&schemes[peer], &c), SignatureState::Pending),
        );
    }

    // One attempt blocks the invalid sender and the verified quorum it leaves assembles
    // in the same step.
    let mut outputs = Vec::new();
    let decided = states[0].certificate_from_signatures(View::new(1), &mut outputs);
    assert_eq!(logs[0].lock().len(), 1);
    assert_eq!(
        blocks(&outputs),
        vec![(Participant::new(1), BlockReason::InvalidSignature)]
    );
    let (cand, cert) = decided.expect("the verified quorum assembles at once");
    assert_eq!(cand, c);
    assert!(verifies(&verifier, &c, &cert));
}

#[test]
fn test_signed_retries_decode_each_signature_once() {
    let c = on_genesis(1, 7);
    let other = on_genesis(1, 8);
    let (mut states, schemes, logs, _verifier) = counting_cluster(7, true);
    let before = decodes();

    // First attempt: five claims, one invalid. Each pending signature is decoded once.
    let _ = states[0].vote(
        Participant::new(1),
        Vote::Finalize(c.clone(), wire(&schemes[1], &other)),
    );
    for peer in [2usize, 3, 4, 5] {
        let _ = states[0].vote(
            Participant::from_usize(peer),
            Vote::Finalize(c.clone(), wire(&schemes[peer], &c)),
        );
    }
    assert_eq!(decodes(), before + 5);

    // Second attempt: one new invalid claim. The four verified signatures are passed again
    // without a new decode.
    let _ = states[0].vote(
        Participant::new(6),
        Vote::Finalize(c.clone(), wire(&schemes[6], &other)),
    );
    assert_eq!(logs[0].lock().len(), 2);
    assert_eq!(decodes(), before + 6);

    // The own signature completes a verified quorum. The assembly decodes nothing again.
    let out = states[0].certified(c.round, c.payload, true);
    assert_eq!(finalized(&out).len(), 1);
    assert_eq!(logs[0].lock().len(), 2);
    assert_eq!(decodes(), before + 6);
}

#[test]
fn test_signed_install_verifies_once_and_only_after_cheap_checks() {
    let (mut states, schemes, _logs, _verifier) = counting_cluster(7, true);
    let checks = || HANDOVERS.with(Cell::get);
    let c1 = on_genesis(1, 7);
    let good = counting_finalization(&schemes, &c1);
    let before = checks();

    // Another epoch drops without a check.
    let mut other_epoch = good.clone();
    other_epoch.proposal.round = Round::new(Epoch::new(2), View::new(1));
    assert!(
        states[0]
            .finalization(Participant::new(1), other_epoch)
            .is_empty()
    );

    // A receipt, view 0, the last view, and a parent at or above the view block the
    // sender without a check.
    let receipt = Finalization {
        proposal: c1.proposal(),
        certificate: schemes[0]
            .receipt([1, 2, 3, 4, 5].map(Participant::new))
            .unwrap(),
    };
    let mut zero = good.clone();
    zero.proposal.round = Round::new(EPOCH, View::zero());
    let mut last = good.clone();
    last.proposal.round = Round::new(EPOCH, View::new(u64::MAX));
    let mut bad_parent = good.clone();
    bad_parent.proposal.parent = View::new(1);
    for (peer, malformed) in [(1u32, receipt), (2, zero), (3, last), (4, bad_parent)] {
        assert_eq!(
            blocks(&states[0].finalization(Participant::new(peer), malformed)),
            vec![(Participant::new(peer), BlockReason::InvalidCertificate)]
        );
    }

    // A blocked sender is dropped without a check.
    assert!(
        states[0]
            .finalization(Participant::new(1), good.clone())
            .is_empty()
    );
    assert_eq!(checks(), before);

    // A good install costs one check. The same view again, and a lower view after the
    // floor moved, cost none.
    let _ = states[0].finalization(Participant::new(5), good.clone());
    assert_eq!(states[0].highest_finalized(), &c1);
    assert_eq!(checks(), before + 1);
    assert!(
        states[0]
            .finalization(Participant::new(5), good.clone())
            .is_empty()
    );
    let c2 = Candidate::new(
        Round::new(EPOCH, View::new(2)),
        View::new(1),
        c1.id(),
        digest(8),
    );
    let _ = states[0].finalization(Participant::new(5), counting_finalization(&schemes, &c2));
    assert_eq!(states[0].highest_finalized(), &c2);
    assert_eq!(checks(), before + 2);
    assert!(states[0].finalization(Participant::new(5), good).is_empty());
    assert_eq!(checks(), before + 2);

    // A tampered certificate above the floor costs one check and blocks the sender.
    let c3 = Candidate::new(
        Round::new(EPOCH, View::new(3)),
        View::new(2),
        c2.id(),
        digest(9),
    );
    let mut tampered = counting_finalization(&schemes, &c3);
    tampered.proposal.payload = digest(70);
    assert_eq!(
        blocks(&states[0].finalization(Participant::new(6), tampered)),
        vec![(Participant::new(6), BlockReason::InvalidCertificate)]
    );
    assert_eq!(checks(), before + 3);
}
