//! Compact Simplex decisions with assigned WOTS+C keys.
//!
//! This adaptation of [QUASI](https://arxiv.org/abs/2612.06526) compresses
//! finalizations and nullifications. Each voter signs the full decision with
//! WOTS+C and contributes one share. The certificate keeps only the shares.
//!
//! ```text
//! vote         assigned slot    individual evidence      certificate
//! Notarize     2(v-1)           WOTS+C                   WOTS+C signatures
//! Finalize     2(v-1)+1         WOTS+C + share           shares for the proposal
//! Nullify      2(v-1)+1         WOTS+C + share           shares for timeout
//! past window  none             fallback                 fallback signatures
//! ```
//!
//! A leader can show different proposals to honest notarizers. Full notarizations
//! intersect in an honest signer, so only one proposal can be notarized. Simplex
//! requires that notarization and successful local certification before Finalize.
//! This gives every honest finalizer the same proposal. The full signed vote
//! remains independently verifiable as fault evidence.
//!
//! For Finalize, each signer encodes the proposal digest as a polynomial and
//! signs its value at the signer's roster index. For Nullify, it signs 255.
//!
//! ```text
//! proposal -> 32-byte digest -> 33 base-251 coefficients -> g(x)
//!
//! decision key for view v    Finalize    g(signer index) in 0..=250
//!                            Nullify     255
//! ```
//!
//! Any 33 distinct honest evaluations determine the digest. Assigned spends
//! the same slot for either decision, so each signer can release only one.
//! [Config] requires at most 251 members and at least 33 honest signers per quorum.
//! A collector accepts any valid quorum and retains exactly a quorum in roster order.
//!
//! # Setup and recovery
//!
//! ```text
//! ordered identities + fallback keys + epoch + suites
//!                         |
//!                    Config::new
//!                         |
//!      fresh seed -> prepare -> register -> signed Registration
//!                         |                       |
//!                    SigningKeys       collect every registration
//!                         |                       |
//!                         |                Config::committee
//!                         |                       |
//!                         +-----> signer <--------+----> verifier
//! ```
//!
//! Authenticate the roster and distribute all registrations before activation.
//! The application namespace identifies the network and fallback suite. Use a
//! fresh seed and voter partition per epoch. Restore the same keys on restart
//! and replay retained local votes before signing. One journaled vote covers
//! both signatures. The voter syncs it before release and retries the same bytes.
//!
//! # Choosing the two [TreeLayout](commonware_cryptography_wots_c::TreeLayout)s
//!
//! ```text
//! 65,536 views       WOTS+C E     decisions Q     roots per signer (16-byte nodes)
//! split              <2048, 6>    <2048, 5>       32 KiB + 32 KiB
//! flat               <4096, 5>    <65536, 0>      64 KiB + 1 MiB
//!
//! split, view 42     WOTS+C slot 82 or 83    decision key 41
//!                    row 1, leaf 18 or 19    row 1, leaf 9
//! ```
//!
//! With 67 of 100 signers, a split decision certificate carries 67 shares of
//! 112 bytes each. Flat registration removes the five 16-byte siblings from
//! each share. A checkpoint can authenticate the tables distributed off chain.
//! Full validators need the tables themselves. [Prover] supplies the missing
//! roots and a single shared path to a [LightVerifier].
//! Size transport buffers for the larger fallback certificates.

mod light;
mod proof;
mod registration;
mod scheme;

use super::fallback::{Policy, Route};
#[cfg(feature = "mocks")]
pub use super::mocks::quasi as fixture;
use crate::{simplex::types::Subject, types::Epoch};
use commonware_cryptography::{
    Digest, Hasher as _, Sha256,
    certificate::{Signers, Subject as _},
};
use commonware_cryptography_wots_c::{
    Label, Variant,
    consensus::{EpochCommitment, EpochConfig, consensus_suite_id, quasi::Share},
};
use commonware_utils::{Faults, N3f1, Participant};
use core::num::NonZeroU32;
pub use light::{DecisionProof, LightCertificate, LightVerifier, Prover};
pub use proof::{Certificate, Decision, Proof, SignedDecision};
pub use registration::{Committee, Config, Registration, SigningKeys};
pub use scheme::Scheme;

const FIELD: u16 = 251;
const DIGITS: usize = 33;

/// Authenticate the WOTS+C committee, decision rows and fallback keys together
/// with the epoch and suites.
pub type Checkpoint = (EpochCommitment, [u8; 32], [u8; 32]);

fn valid_profile<E: EpochConfig, Q: EpochConfig>(n: NonZeroU32) -> bool {
    n.get() <= u32::from(FIELD)
        && N3f1::quorum(n) - N3f1::max_faults(n) >= DIGITS as u32
        && E::SLOTS / 2 == Q::SLOTS
}

// The roster and both layouts are fixed before anyone derives a key.
// The final namespace also commits to the two resulting tables.
fn profile<V: Variant, E: EpochConfig, Q: EpochConfig>(
    base: &[u8],
    epoch: Epoch,
    keys: &[u8; 32],
) -> [u8; 32] {
    Sha256::hash(&[
        b"_COMMONWARE_CONSENSUS_SIMPLEX_QUASI_PROFILE",
        &epoch.get().to_be_bytes(),
        &consensus_suite_id::<V, E>(),
        &consensus_suite_id::<V, Q>(),
        keys,
        base,
    ])
    .0
}

fn label(profile: &[u8; 32], signer: Participant, role: u8) -> Label {
    let digest = Sha256::hash(&[
        b"_COMMONWARE_CONSENSUS_SIMPLEX_QUASI_LABEL",
        profile,
        &signer.get().to_be_bytes(),
        &[role],
    ]);
    digest.0[..16].try_into().expect("label is 16 bytes")
}

#[derive(Clone, Debug)]
struct Context {
    epoch: Epoch,
    participants: NonZeroU32,
    profile: [u8; 32],
    namespace: [u8; 32],
}

impl Context {
    fn new(epoch: Epoch, profile: [u8; 32], checkpoint: Checkpoint) -> Self {
        let namespace = Sha256::hash(&[
            b"_COMMONWARE_CONSENSUS_SIMPLEX_QUASI_EPOCH",
            &profile,
            checkpoint.0.root.as_ref(),
            &checkpoint.1,
        ])
        .0;
        Self {
            epoch,
            participants: checkpoint.0.participants,
            profile,
            namespace,
        }
    }

    fn quorum(&self, signers: &Signers) -> bool {
        signers.len() == self.participants.get() as usize
            && signers.count() == N3f1::quorum(self.participants) as usize
    }

    fn route<E: EpochConfig, D: Digest>(&self, subject: Subject<'_, D>) -> Option<Vote> {
        let route = Route::new::<E, _>(Policy::Assigned, self.epoch, subject)?;
        Some(match (route.assigned, subject) {
            (None, _) => Vote::Fallback,
            (Some(slot), Subject::Notarize { .. }) => Vote::Notarize(slot),
            (Some(slot), Subject::Nullify { .. }) => Vote::Decision(slot / 2, Statement::Timeout),
            (Some(slot), Subject::Finalize { .. }) => {
                // Every honest finalizer uses the same proposal, even with different
                // notarization signer sets. The signer index only selects a coordinate.
                let digest = Sha256::hash(&[
                    b"_COMMONWARE_CONSENSUS_SIMPLEX_QUASI_FINALIZE",
                    &self.namespace,
                    &subject.message(),
                ]);
                Vote::Decision(slot / 2, Statement::proposal(digest.0))
            }
        })
    }

    fn recover<V: Variant, Q: EpochConfig>(
        &self,
        slot: u32,
        statement: &Statement,
        decision: &Decision<V, Q>,
    ) -> Option<Vec<commonware_cryptography_wots_c::PublicKey<V>>> {
        if decision.slot != slot
            || !self.quorum(&decision.signers)
            || decision.shares.len() != decision.signers.count()
        {
            return None;
        }
        Share::recover(
            slot,
            decision
                .signers
                .iter()
                .zip(&decision.shares)
                .map(|(i, share)| (label(&self.profile, i, 1), statement.byte(i), share)),
        )
    }
}

enum Vote {
    Notarize(u32),
    Decision(u32, Statement),
    Fallback,
}

enum Statement {
    Proposal([u8; DIGITS]),
    Timeout,
}

impl Statement {
    fn proposal(digest: [u8; 32]) -> Self {
        // Repeatedly append a big-endian byte to the base-251 integer.
        //
        //   next = 256 * previous + byte
        //   251^32 < 2^256 < 251^33
        let mut digits = [0; DIGITS];
        for byte in digest {
            let mut carry = u16::from(byte);
            for digit in &mut digits {
                let value = u16::from(*digit) * 256 + carry;
                *digit = (value % FIELD) as u8;
                carry = value / FIELD;
            }
            debug_assert_eq!(carry, 0);
        }
        Self::Proposal(digits)
    }

    fn byte(&self, signer: Participant) -> u8 {
        let Self::Proposal(digits) = self else {
            return 255;
        };
        let x = signer.get() as u16;
        digits
            .iter()
            .rev()
            .fold(0u16, |y, &a| (y * x + u16::from(a)) % FIELD) as u8
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        simplex::{
            max_payload_size,
            types::{
                Certificate as Packet, Finalization, Finalize, Notarization, Notarize,
                Nullification, Nullify, Proposal, Vote as Message,
            },
        },
        types::{Round, View},
    };
    use bytes::Bytes;
    use commonware_codec::{Decode, DecodeExt, Encode, EncodeSize, FixedSize, MaxEncodeSize};
    use commonware_cryptography::{
        Signer,
        certificate::{
            AssemblyError, Attestation, Attester, Signer as _, StatefulSigner as _, Verifier,
        },
        ed25519::{PrivateKey, PublicKey},
        sha256::Digest as Hash,
    };
    use commonware_cryptography_wots_c::{
        PublicKey as Node, TreeLayout, WotsCBlake3W16, WotsCBlake3W512,
        consensus::{self, EpochRoots, VoteSignature, quasi::RowPath},
    };
    use commonware_parallel::Sequential;
    use commonware_utils::{
        NZU32, TestRng, non_empty,
        ordered::{BiMap, Map},
        test_rng,
    };

    const EPOCH: Epoch = Epoch::new(7);
    const NS: &[u8] = b"_COMMONWARE_CONSENSUS_SIMPLEX_QUASI_TEST";
    const N: usize = 100;
    const QUORUM: usize = 67;
    type Fast = WotsCBlake3W16;
    type Votes = TreeLayout<2, 2>;
    type Split = TreeLayout<2, 1>;
    type Flat = TreeLayout<4, 0>;
    type Full<Q = Split> = Scheme<PublicKey, Fast, Votes, Q, PrivateKey>;
    type Light<Q = Split> = LightVerifier<PublicKey, Fast, Votes, Q, PublicKey>;

    fn proposal(view: u64) -> Proposal<Hash> {
        Proposal::new(
            Round::new(EPOCH, View::new(view)),
            View::new(view - 1),
            Hash([1; 32]),
        )
    }

    fn timeout(view: u64) -> Subject<'static, Hash> {
        Subject::Nullify {
            round: Round::new(EPOCH, View::new(view)),
        }
    }

    #[test]
    fn distinct_coordinates_and_committee_limits() {
        // Reference evaluations for big-endian integers 0x000102...1f and 2^256 - 1.
        let evaluate = |digest| {
            let statement = Statement::proposal(digest);
            [0, 1, 17, 66, 99, 250].map(|i| statement.byte(Participant::new(i)))
        };
        assert_eq!(
            evaluate(std::array::from_fn(|i| i as u8)),
            [43, 159, 250, 4, 171, 105]
        );
        assert_eq!(evaluate([255; 32]), [63, 167, 131, 168, 123, 12]);
        assert_eq!(Statement::Timeout.byte(Participant::new(250)), 255);

        // A quorum must contain at least 33 honest, distinct evaluation points.
        let checkpoint = |n| {
            let votes = EpochCommitment {
                participants: NZU32!(n),
                root: Default::default(),
            };
            (votes, [0; 32], [0; 32])
        };
        for n in [1, 94, 252] {
            assert!(Light::<Split>::new(NS, EPOCH, checkpoint(n)).is_none());
        }
        for n in [95, 96, 97, 100, 251] {
            assert!(Light::<Flat>::new(NS, EPOCH, checkpoint(n)).is_some());
        }
        assert!(Light::<TreeLayout<2, 0>>::new(NS, EPOCH, checkpoint(100)).is_none());
    }

    #[test]
    fn registration_binds_both_trees_and_the_epoch() {
        type Setup = Config<PublicKey, Fast, Votes, Split, PrivateKey>;
        type Record = Registration<PublicKey, Fast, Votes, Split>;
        let identities: Vec<_> = (0..100).map(PrivateKey::from_seed).collect();
        let fallback: Vec<_> = (100..200).map(PrivateKey::from_seed).collect();
        let keys = BiMap::try_from(
            identities
                .iter()
                .zip(&fallback)
                .map(|(id, sk)| (id.public_key(), sk.public_key()))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert!(Setup::new(NS, EPOCH, BiMap::default()).is_none());
        let config = Setup::new(NS, EPOCH, keys.clone()).unwrap();
        let name = identities[0].public_key();
        let local = config.prepare(&name, [13; 32], &Sequential).unwrap();
        let record = config.register(&identities[0], &local).unwrap();
        assert_eq!(Record::decode(record.encode()).unwrap(), record);
        assert!(config.verify(&name, &record));

        // A valid signature for one role, roster or epoch cannot enroll a different one.
        assert!(config.register(&identities[1], &local).is_none());
        assert!(!config.verify(&identities[1].public_key(), &record));
        assert!(
            !Setup::new(NS, EPOCH.next(), keys.clone())
                .unwrap()
                .verify(&name, &record)
        );
        assert!(
            !Setup::new(b"other", EPOCH, keys)
                .unwrap()
                .verify(&name, &record)
        );
        for offset in [16, EpochRoots::<Fast, Votes>::SIZE + 16] {
            let mut changed = record.encode().to_vec();
            changed[offset] ^= 1;
            let changed = Record::decode(Bytes::from(changed)).unwrap();
            assert!(!config.verify(&name, &changed));
        }
        assert!(
            config
                .clone()
                .committee(
                    Map::try_from(vec![(name.clone(), record)]).unwrap(),
                    &Sequential
                )
                .is_none()
        );

        // Rebuilding with the wrong seed must fail even at the correct roster position.
        let mut records = vec![(
            name.clone(),
            config.register(&identities[0], &local).unwrap(),
        )];
        for (i, id) in identities.iter().enumerate().skip(1) {
            let name = id.public_key();
            let trees = config
                .prepare(&name, [i as u8 + 32; 32], &Sequential)
                .unwrap();
            records.push((name, config.register(id, &trees).unwrap()));
        }
        let wrong = config.prepare(&name, [14; 32], &Sequential).unwrap();
        let committee = config
            .committee(Map::try_from(records).unwrap(), &Sequential)
            .unwrap();
        assert!(
            committee
                .clone()
                .signer(wrong, fallback[0].clone())
                .is_none()
        );
        assert!(committee.signer(local, fallback[1].clone()).is_none());
    }

    fn check_quorums<Q: EpochConfig>() {
        let committee =
            || fixture::<Fast, Votes, Q, PrivateKey, _>(&mut TestRng::new(9), NS, EPOCH, N as u32);
        let fixture = committee();
        let mut rng = test_rng();
        let members = fixture.schemes;
        let full = fixture.verifier;
        let prover = full.prover();
        let checkpoint = prover.checkpoint();
        let light = Light::<Q>::new(NS, EPOCH, checkpoint).unwrap();
        assert_eq!(light.certificate_codec_config(), N);
        let p = proposal(3);
        let notarize = Subject::Notarize { proposal: &p };
        let finalize = Subject::Finalize { proposal: &p };
        let signer = &members[0];
        assert!(Full::<Q>::is_attributable());
        assert!(full.sign_after(notarize, 0).is_none());
        assert!(signer.sign_after(timeout(0), 0).is_none());

        // Two different notarization quorums identify the same proposal.
        let cast = |subject| {
            members
                .iter()
                .map(|s| s.sign_after(subject, 0).unwrap())
                .collect::<Vec<_>>()
        };
        let assemble = |votes: &[Attestation<Full<Q>>]| {
            full.assemble(non_empty![@votes.iter().rev().cloned()], &Sequential)
                .unwrap()
        };
        let notarizes = cast(notarize);
        let first = assemble(&notarizes[..QUORUM]);
        let second = assemble(&notarizes[N - QUORUM..]);
        assert_ne!(first, second);
        assert_eq!(first, assemble(&notarizes));
        assert!(full.verify_certificate(&mut rng, notarize, &first, &Sequential));
        assert!(full.verify_certificate(&mut rng, notarize, &second, &Sequential));

        // A jump and a fallback vote leave the earlier decision key available.
        let nullifies = cast(timeout(4));
        let fallback = cast(timeout(5));
        let finalizes = cast(finalize);
        assert!(signer.clone().sign_after(timeout(3), 0).is_none());
        assert!(
            signer
                .sign_after(
                    Subject::Finalize {
                        proposal: &proposal(4)
                    },
                    0
                )
                .is_none()
        );
        assert!(signer.sign_after(timeout(u64::MAX), 0).is_some());
        assert!(
            matches!(finalizes[0].signature.get(), Some(Proof::Decision(d)) if d.vote.slot == 5)
        );
        assert!(matches!(
            fallback[0].signature.get(),
            Some(Proof::Fallback(_))
        ));

        // Both votes in view 3 remain spent after replay, even across a later fallback.
        let restarted = committee().schemes.remove(0);
        for vote in [&finalizes[0], &fallback[0], &notarizes[0]] {
            assert_eq!(restarted.apply_signature(&vote.signature), None);
        }
        assert!(restarted.sign_after(notarize, 0).is_none());
        assert!(restarted.sign_after(timeout(3), 0).is_none());
        assert!(restarted.sign_after(timeout(2), 0).is_some());

        // Standalone proofs cover every route, including gaps in the signer bitmap.
        let mut sparse = finalizes.clone();
        sparse.rotate_left(47);
        let decision = assemble(&sparse[..QUORUM]);
        let nullification = assemble(&nullifies[..QUORUM]);
        let late = assemble(&fallback[..QUORUM]);
        let cases = [
            (timeout(5), &late, &fallback),
            (timeout(4), &nullification, &nullifies),
            (finalize, &decision, &finalizes),
            (notarize, &first, &notarizes),
        ];
        for (subject, cert, votes) in cases {
            let checked = full.verify_attestations(
                &mut rng,
                subject,
                votes[..QUORUM].iter().cloned(),
                &Sequential,
            );
            assert!(checked.invalid.is_empty());
            assert_eq!(checked.verified, votes[..QUORUM]);
            let vote = Attestation::<Full<Q>>::decode(votes[0].encode()).unwrap();
            assert_eq!(vote.signature.encode_inline_size(), 0);
            assert!(full.verify_attestation(&mut rng, subject, &vote, &Sequential));
            let decoded =
                <Full<Q> as Verifier>::Certificate::decode_cfg(cert.encode(), &N).unwrap();
            assert_eq!(&decoded, cert);
            assert!(decoded.encode_size() <= Full::<Q>::max_certificate_size(N as u32));
            assert!(full.verify_certificate(&mut rng, subject, &decoded, &Sequential));
            let proof = prover.prove(decoded).unwrap();
            assert!(proof.encode_size() <= Light::<Q>::max_certificate_size(N as u32));
            let bytes = proof.encode();
            let decoded =
                <Light<Q> as Verifier>::Certificate::decode_cfg(bytes.clone(), &N).unwrap();
            assert_eq!(decoded, proof);
            assert!(light.verify_certificate(&mut rng, subject, &decoded, &Sequential));
            assert!(
                <Light<Q> as Verifier>::Certificate::decode_cfg(bytes.slice(..bytes.len() - 1), &N)
                    .is_err()
            );
            assert!(<Light<Q> as Verifier>::Certificate::decode_cfg(bytes, &(N - 1)).is_err());
        }

        // Isolate wrong phase, parent, epoch, slot and early fallback next to valid proofs.
        let mut changed = p.clone();
        changed.parent = View::new(1);
        let wrong_parent = Subject::Finalize { proposal: &changed };
        let foreign = Subject::Nullify {
            round: Round::new(EPOCH.next(), View::new(4)),
        };
        let batch = [
            (notarize, &first),
            (finalize, &first),
            (timeout(4), &late),
            (timeout(4), &nullification),
            (foreign, &nullification),
            (timeout(3), &nullification),
            (timeout(3), &decision),
            (wrong_parent, &decision),
            (finalize, &decision),
            (notarize, &decision),
            (timeout(5), &late),
        ];
        let expected = [
            true, false, false, true, false, false, false, false, true, false, true,
        ];
        assert_eq!(
            full.verify_certificates(&mut rng, &batch, &Sequential),
            expected
        );
        for ((subject, cert), expected) in batch.into_iter().zip(expected) {
            let proof = prover.prove(cert.clone()).unwrap();
            assert_eq!(
                light.verify_certificate(&mut rng, subject, &proof, &Sequential),
                expected
            );
        }

        // Even an extra valid share cannot enlarge the certificate.
        let mut surplus = assemble(&finalizes);
        let Proof::Decision(c) = &mut surplus else {
            panic!("missing decision")
        };
        let Proof::Decision(extra) = finalizes[QUORUM].signature.get().unwrap() else {
            panic!("missing share")
        };
        c.shares.push(extra.share.clone());
        c.signers = Signers::new(N as u32, (0..=QUORUM).map(Participant::from_usize)).unwrap();
        assert!(!full.verify_certificate(&mut rng, finalize, &surplus, &Sequential));
        assert!(prover.prove(surplus).is_none());

        // The shared upper path and all non-signer entries are authenticated.
        let mut proof = prover.prove(decision.clone()).unwrap();
        let Proof::Decision(opening) = &mut proof else {
            panic!("missing decision")
        };
        assert_eq!(opening.missing.len(), N - QUORUM);
        assert_eq!(
            opening.encode_size(),
            opening.certificate.encode_size()
                + (N - QUORUM) * Fast::N
                + 32 * Q::NUM_ROOTS.ilog2() as usize
        );
        opening.missing.swap(0, 1);
        assert!(!light.verify_certificate(&mut rng, finalize, &proof, &Sequential));
        let mut altered = prover.prove(decision.clone()).unwrap().encode().to_vec();
        *altered.last_mut().unwrap() ^= 1;
        let proof =
            <Light<Q> as Verifier>::Certificate::decode_cfg(Bytes::from(altered), &N).unwrap();
        assert!(!light.verify_certificate(&mut rng, finalize, &proof, &Sequential));
        let wrong = Light::<Q>::new(b"wrong", EPOCH, checkpoint).unwrap();
        for (subject, cert, _) in cases {
            let proof = prover.prove(cert.clone()).unwrap();
            assert!(!wrong.verify_certificate(&mut rng, subject, &proof, &Sequential));
        }
    }

    #[test]
    fn split_and_flat_quorums() {
        check_quorums::<Split>();
        check_quorums::<Flat>();
    }

    #[test]
    fn junk_cannot_replace_either_half_of_a_verified_vote() {
        let mut rng = test_rng();
        let fixture = fixture::<Fast, Votes, Split, PrivateKey, _>(&mut rng, NS, EPOCH, N as u32);
        let verifier = fixture.verifier;
        let subject = timeout(1);
        let mut votes: Vec<_> = fixture
            .schemes
            .iter()
            .map(|s| s.sign_after(subject, 0).unwrap())
            .collect();
        let good = votes[..QUORUM].to_vec();
        let Proof::Decision(reference) = good[0].signature.get().unwrap() else {
            panic!("expected a signed decision")
        };

        // Even genuine fallback signatures cannot certify an in-window timeout.
        let early: Vec<Attestation<Full>> = fixture.schemes[..QUORUM]
            .iter()
            .map(|s| {
                let att = s.inner.fallback.sign(subject).unwrap();
                assert!(verifier.inner.fallback.verify_attestation(
                    &mut rng,
                    subject,
                    &att,
                    &Sequential
                ));
                Attestation {
                    signer: att.signer,
                    signature: Proof::Fallback(att.signature.get().unwrap().clone()).into(),
                }
            })
            .collect();
        assert!(!verifier.verify_attestation(&mut rng, subject, &early[0], &Sequential));
        let candidate = verifier.assemble(non_empty![@early], &Sequential).unwrap();
        assert!(!verifier.verify_certificate(&mut rng, subject, &candidate, &Sequential));
        let prover = verifier.prover();
        let light = Light::new(NS, EPOCH, prover.checkpoint()).unwrap();
        let proof = prover.prove(candidate).unwrap();
        assert!(!light.verify_certificate(&mut rng, subject, &proof, &Sequential));

        // All 33 faulty participants send one correct component and one foreign component.
        for att in &mut votes[QUORUM..] {
            let Proof::Decision(d) = att.signature.get().unwrap() else {
                panic!("missing decision")
            };
            let mut d = d.clone();
            if att.signer.get() % 2 == 0 {
                d.share = reference.share.clone();
            } else {
                d.vote = reference.vote.clone();
            }
            att.signature = Proof::Decision(d).into();
            assert!(!verifier.verify_attestation(&mut rng, subject, att, &Sequential));
        }

        // Invalid senders are isolated even when a quorum can already be assembled.
        let result = verifier
            .optimistic_assemble(
                &mut rng,
                subject,
                votes.iter().rev().cloned(),
                [],
                &Sequential,
            )
            .unwrap_err();
        let bad: Vec<_> = votes[QUORUM..].iter().map(|v| v.signer).collect();
        assert_eq!(result.invalid, bad);
        assert_eq!(
            result.verified,
            good.iter().rev().cloned().collect::<Vec<_>>()
        );
        let cert = verifier
            .assemble(non_empty![@result.verified], &Sequential)
            .unwrap();
        assert!(verifier.verify_certificate(&mut rng, subject, &cert, &Sequential));
        let pending = verifier
            .optimistic_assemble(
                &mut rng,
                subject,
                good[1..].iter().cloned(),
                &good[..1],
                &Sequential,
            )
            .unwrap_or_else(|_| panic!("a verified quorum must assemble"));
        assert_eq!(cert, pending);

        // Unknown indices, mixed kinds, wrong slots and duplicate signers fail independently.
        let mut unknown = good[0].clone();
        unknown.signer = Participant::new(u32::MAX);
        assert!(!verifier.verify_attestation(&mut rng, subject, &unknown, &Sequential));
        let mut bare = good[0].clone();
        bare.signature = Proof::Wots(reference.vote.clone()).into();
        assert!(!verifier.verify_attestation(&mut rng, subject, &bare, &Sequential));
        let other = fixture.schemes[QUORUM].sign_after(timeout(2), 0).unwrap();
        let late = fixture.schemes[QUORUM].sign_after(timeout(5), 0).unwrap();
        for bad in [bare, other, late, unknown, good[1].clone()] {
            let all = good.iter().cloned().chain([bad]);
            assert!(verifier.assemble(non_empty![@all], &Sequential).is_err());
        }
        assert_eq!(
            verifier.assemble(non_empty![@good[1..].iter().cloned()], &Sequential),
            Err(AssemblyError::InsufficientAttestations(67, 66))
        );

        // A candidate certificate has to verify independently of the original votes.
        let Proof::Decision(original) = cert else {
            panic!("missing compact certificate")
        };
        let rejected = |mutated: Decision<Fast, Split>| {
            !verifier.verify_certificate(
                &mut test_rng(),
                subject,
                &Proof::Decision(mutated),
                &Sequential,
            )
        };
        let mut altered = original.clone();
        altered.slot = 1;
        assert!(rejected(altered));
        let mut altered = original.clone();
        altered.shares.swap(0, 1);
        assert!(rejected(altered));
        let mut altered = original.clone();
        altered.shares.pop();
        assert!(rejected(altered));
        let mut altered = original.clone();
        altered.signers = Signers::new(99, original.signers.iter()).unwrap();
        assert!(rejected(altered));
        let mut altered = original;
        altered.shares.remove(0);
        altered.signers = Signers::new(N as u32, altered.signers.iter().skip(1)).unwrap();
        assert!(rejected(altered));
    }

    // Size the production layouts with fixed-width stand-ins. The quorum tests
    // above exercise real signatures on small trees with the same wire types.
    fn wire_sizes<E: EpochConfig, Q: EpochConfig>() -> [usize; 8] {
        type W = WotsCBlake3W512;
        type DefaultScheme<E, Q> = Scheme<PublicKey, W, E, Q>;
        let p = proposal(42);
        let signers = Signers::new(N as u32, (0..QUORUM).map(Participant::from_usize)).unwrap();
        let signer = Participant::new(0);
        let vote = |slot: u32| {
            let mut bytes = vec![0; VoteSignature::<W, E>::SIZE];
            bytes[..4].copy_from_slice(&slot.to_be_bytes());
            VoteSignature::decode(Bytes::from(bytes)).unwrap()
        };
        let zero = |n| Bytes::from(vec![0; n]);
        let share = Share::<W, Q>::decode(zero(Share::<W, Q>::SIZE)).unwrap();
        let decision = Attestation::<DefaultScheme<E, Q>> {
            signer,
            signature: Proof::Decision(SignedDecision {
                vote: vote(83),
                share: share.clone(),
            })
            .into(),
        };

        // Include all Simplex tags, the round, the proposal and the signer index.
        let messages: [Message<DefaultScheme<E, Q>, Hash>; 3] = [
            Message::Notarize(Notarize {
                proposal: p.clone(),
                attestation: Attestation {
                    signer,
                    signature: Proof::Wots(vote(82)).into(),
                },
            }),
            Message::Finalize(Finalize {
                proposal: p.clone(),
                attestation: decision.clone(),
            }),
            Message::Nullify(Nullify {
                round: p.round,
                attestation: decision,
            }),
        ];
        let [notarize, finalize, nullify] = messages.map(|m| {
            let bytes = m.encode();
            assert_eq!(bytes.len(), m.encode_size());
            assert!(bytes.len() <= Message::<DefaultScheme<E, Q>, Hash>::MAX_ENCODE_SIZE);
            let decoded = Message::<DefaultScheme<E, Q>, Hash>::decode(bytes.clone()).unwrap();
            assert_eq!(decoded.encode(), bytes);
            assert!(
                Message::<DefaultScheme<E, Q>, Hash>::decode(bytes.slice(..bytes.len() - 1))
                    .is_err()
            );
            bytes.len()
        });

        // The compact certificate carries one slot and one bitmap for the whole quorum.
        let compact = Decision {
            slot: 41,
            signers: signers.clone(),
            shares: vec![share; QUORUM],
        };
        let certificates: [Packet<DefaultScheme<E, Q>, Hash>; 3] = [
            Packet::Notarization(Notarization {
                proposal: p.clone(),
                certificate: Proof::Wots(consensus::Certificate {
                    signers,
                    signatures: vec![vote(82); QUORUM],
                }),
            }),
            Packet::Finalization(Finalization {
                proposal: p.clone(),
                certificate: Proof::Decision(compact.clone()),
            }),
            Packet::Nullification(Nullification {
                round: p.round,
                certificate: Proof::Decision(compact.clone()),
            }),
        ];
        let [notarization, finalization, nullification] = certificates.map(|c| {
            let bytes = c.encode();
            assert!(bytes.len() <= max_payload_size::<DefaultScheme<E, Q>, Hash>(N as u32));
            assert_eq!(Packet::decode_cfg(bytes.clone(), &N).unwrap(), c);
            bytes.len()
        });

        // A single shared path and the absent roots complete the light proof.
        let light = Packet::<LightVerifier<PublicKey, W, E, Q>, Hash>::Finalization(Finalization {
            proposal: p,
            certificate: Proof::Decision(DecisionProof {
                certificate: compact,
                missing: vec![Node::decode(zero(W::N)).unwrap(); N - QUORUM],
                path: RowPath::decode(zero(RowPath::<Q>::SIZE)).unwrap(),
            }),
        });
        let roots = (E::NUM_ROOTS + Q::NUM_ROOTS) * W::N;
        [
            roots,
            notarize,
            finalize,
            nullify,
            notarization,
            finalization,
            nullification,
            light.encode().len(),
        ]
    }

    #[test]
    fn split_and_flat_packet_sizes() {
        assert_eq!(
            wire_sizes::<TreeLayout<2048, 6>, TreeLayout<2048, 5>>(),
            [65_536, 378, 490, 457, 22_838, 7_566, 7_533, 8_446]
        );
        assert_eq!(
            wire_sizes::<TreeLayout<4096, 5>, TreeLayout<65536, 0>>(),
            [1_114_112, 362, 394, 361, 21_766, 2_206, 2_173, 3_246]
        );
        assert!(<Full as Attester>::Signature::decode(Bytes::from_static(&[3])).is_err());
        assert!(<Full as Verifier>::Certificate::decode_cfg(Bytes::from_static(&[3]), &N).is_err());
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use crate::simplex::types::Artifact;
        use commonware_codec::conformance::CodecConformance;

        type Signature = <Full as Attester>::Signature;
        type FullCertificate = <Full as Verifier>::Certificate;
        type CompactProof = <Light as Verifier>::Certificate;

        commonware_conformance::conformance_tests! {
            CodecConformance<Registration<PublicKey, Fast, Votes, Split>> => 64,
            CodecConformance<SignedDecision<Fast, Votes, Split>> => 64,
            CodecConformance<Decision<Fast, Split>> => 64,
            CodecConformance<DecisionProof<Fast, Split>> => 64,
            CodecConformance<Signature> => 64,
            CodecConformance<FullCertificate> => 64,
            CodecConformance<CompactProof> => 64,
            CodecConformance<Artifact<Full, Hash>> => 64,
        }
    }
}
