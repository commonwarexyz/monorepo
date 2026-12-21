//! Self-contained proofs for one shared slot, including light-client catch-up.
//!
//! ```text
//! signer position       0        1        2        3
//! decision bitmap       1        0        1        1
//! source of root      share    proof    share    share
//!                       +--------+--------+--------+
//!                                      |
//!                                hash ordered row
//!                                      |
//!                          one shared path to checkpoint
//! ```

use super::{
    Certificate, Checkpoint, Context, Decision, Proof, Scheme, Vote, profile,
    registration::Registry, valid_profile,
};
use crate::{
    simplex::{
        scheme::{
            Namespace,
            wots_c::{
                Scheme as Wots,
                fallback::{self, FallbackProof, Policy},
            },
        },
        types::Subject,
    },
    types::Epoch,
};
use bytes::BufMut;
use commonware_codec::{
    Buf, EncodeSize, Error, FixedSize, Read, ReadExt, Write, util::read_fixed_vec,
};
use commonware_cryptography::{
    Digest, PublicKey, Signer,
    certificate::{Signers, UnboundedCodec, Verifier},
};
use commonware_cryptography_slh_dsa::{PublicKey as SlhDsaPublicKey, SlhDsaSha2_128s};
use commonware_cryptography_wots_c::{
    PublicKey as Node, Variant,
    consensus::{
        EpochConfig, LightClientVerifier,
        quasi::{DecisionRows, RowCertificate, RowPath},
    },
};
use commonware_parallel::Strategy;
use commonware_utils::{N3f1, ordered::BiMap};
use rand_core::CryptoRng;
use std::{fmt::Debug, marker::PhantomData, sync::Arc};

/// A decision quorum, the non-signers' registered roots and one shared row path.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct DecisionProof<V: Variant, Q: EpochConfig> {
    pub(super) certificate: Decision<V, Q>,
    pub(super) missing: Vec<Node<V>>,
    pub(super) path: RowPath<Q>,
}

impl<V: Variant, Q: EpochConfig> Write for DecisionProof<V, Q> {
    fn write(&self, buf: &mut impl BufMut) {
        self.certificate.write(buf);
        for node in &self.missing {
            node.write(buf);
        }
        self.path.write(buf);
    }
}

impl<V: Variant, Q: EpochConfig> EncodeSize for DecisionProof<V, Q> {
    fn encode_size(&self) -> usize {
        self.certificate.encode_size() + self.missing.len() * Node::<V>::SIZE + RowPath::<Q>::SIZE
    }
}

impl<V: Variant, Q: EpochConfig> Read for DecisionProof<V, Q> {
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, max: &usize) -> Result<Self, Error> {
        let certificate = Decision::read_cfg(buf, max)?;
        let signers = &certificate.signers;
        let missing = read_fixed_vec(buf, signers.len() - signers.count(), &())?;
        let path = RowPath::read(buf)?;
        Ok(Self {
            certificate,
            missing,
            path,
        })
    }
}

#[cfg(feature = "arbitrary")]
impl<V: Variant, Q: EpochConfig> arbitrary::Arbitrary<'_> for DecisionProof<V, Q> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let certificate = Decision::arbitrary(u)?;
        let signers = &certificate.signers;
        let missing = (signers.count()..signers.len())
            .map(|_| u.arbitrary())
            .collect::<Result<_, _>>()?;
        Ok(Self {
            certificate,
            missing,
            path: u.arbitrary()?,
        })
    }
}

fn positions(signers: &Signers) -> impl Iterator<Item = (usize, bool)> + '_ {
    let mut signed = signers.iter().peekable();
    (0..signers.len()).map(move |i| (i, signed.next_if(|p| usize::from(*p) == i).is_some()))
}

/// One quorum with all the public openings needed at a trusted checkpoint.
pub type LightCertificate<P, V, E, Q, F> =
    Proof<RowCertificate<P, V, E>, DecisionProof<V, Q>, FallbackProof<P, F>>;

/// Supplies light proofs using public registrations only.
pub struct Prover<P: PublicKey, V: Variant, E: EpochConfig, Q: EpochConfig, F: PublicKey> {
    registry: Arc<Registry<V, E, Q>>,
    wots: Wots<P, V, E>,
    keys: BiMap<P, F>,
}

impl<P: PublicKey, V: Variant, E: EpochConfig, Q: EpochConfig, K: Signer + Debug>
    Scheme<P, V, E, Q, K>
{
    /// Shares the public row commitments without retaining either signing tree.
    pub fn prover(&self) -> Prover<P, V, E, Q, K::PublicKey> {
        Prover {
            registry: self.registry.clone(),
            wots: self.inner.wots.clone(),
            keys: self.inner.fallback.keys().clone(),
        }
    }
}

impl<P: PublicKey, V: Variant, E: EpochConfig, Q: EpochConfig, F: PublicKey> Prover<P, V, E, Q, F> {
    /// Authenticate the complete checkpoint with the epoch and suites.
    pub fn checkpoint(&self) -> Checkpoint {
        (
            self.registry.votes.commitment(),
            self.registry.decisions.root(),
            fallback::key_commitment(&self.keys),
        )
    }

    /// Attaches membership evidence. The recipient must verify the result against its subject.
    pub fn prove(
        &self,
        certificate: Certificate<V, E, Q, F::Signature>,
    ) -> Option<LightCertificate<P, V, E, Q, F>> {
        Some(match certificate {
            Proof::Wots(c) => Proof::Wots(self.registry.votes.prove(&self.wots.generic, c)?),
            Proof::Decision(c) => {
                if !self.registry.context.quorum(&c.signers) || c.shares.len() != c.signers.count()
                {
                    return None;
                }
                let rows = &self.registry.decisions;
                let path = rows.path(c.slot)?;
                let missing = positions(&c.signers)
                    .filter(|(_, signed)| !signed)
                    .map(|(i, _)| rows.get(i, c.slot).cloned())
                    .collect::<Option<_>>()?;
                Proof::Decision(DecisionProof {
                    certificate: c,
                    missing,
                    path,
                })
            }
            Proof::Fallback(certificate) => Proof::Fallback(FallbackProof {
                keys: self.keys.clone(),
                certificate,
            }),
        })
    }
}

/// Verifies standalone proofs without retaining the registered tables.
#[derive(Clone, Debug)]
pub struct LightVerifier<
    P: PublicKey,
    V: Variant,
    E: EpochConfig,
    Q: EpochConfig,
    F: PublicKey = SlhDsaPublicKey<SlhDsaSha2_128s>,
> {
    context: Context,
    inner: fallback::LightVerifier<P, V, E, F>,
    decisions: [u8; 32],
    _marker: PhantomData<Q>,
}

impl<P: PublicKey, V: Variant, E: EpochConfig, Q: EpochConfig, F: PublicKey>
    LightVerifier<P, V, E, Q, F>
{
    /// Opens the authenticated output of [Prover::checkpoint] for this epoch.
    /// Returns `None` for an unsupported committee size or incompatible tree layouts.
    pub fn new(base: &[u8], epoch: Epoch, checkpoint: Checkpoint) -> Option<Self> {
        if !valid_profile::<E, Q>(checkpoint.0.participants) {
            return None;
        }
        let profile = profile::<V, E, Q>(base, epoch, &checkpoint.2);
        let context = Context::new(epoch, profile, checkpoint);
        let inner = fallback::LightVerifier::new(
            &context.namespace,
            epoch,
            Policy::Assigned,
            (checkpoint.0, checkpoint.2),
        )?;
        Some(Self {
            context,
            inner,
            decisions: checkpoint.1,
            _marker: PhantomData,
        })
    }
}

impl<P: PublicKey, V: Variant, E: EpochConfig, Q: EpochConfig, F: PublicKey> UnboundedCodec
    for LightVerifier<P, V, E, Q, F>
{
    fn certificate_codec_config_unbounded() -> usize {
        super::FIELD.into()
    }
}

impl<P: PublicKey, V: Variant, E: EpochConfig, Q: EpochConfig, F: PublicKey> Verifier
    for LightVerifier<P, V, E, Q, F>
{
    type Subject<'a, D: Digest> = Subject<'a, D>;
    type Faults = N3f1;
    type Certificate = LightCertificate<P, V, E, Q, F>;

    fn verify_certificate<R: CryptoRng, D: Digest>(
        &self,
        _rng: &mut R,
        subject: Subject<'_, D>,
        proof: &Self::Certificate,
        strategy: &impl Strategy,
    ) -> bool {
        let ctx = &self.context;
        match (ctx.route::<E, _>(subject), proof) {
            (Some(Vote::Notarize(slot)), Proof::Wots(p)) => {
                ctx.quorum(&p.certificate.signers)
                    && p.certificate
                        .signatures
                        .first()
                        .is_some_and(|s| s.slot == slot)
                    && self
                        .inner
                        .wots
                        .generic
                        .verify_row::<N3f1>(subject, p, strategy)
            }
            (Some(Vote::Fallback), Proof::Fallback(p)) => {
                ctx.quorum(p.certificate.signers()) && self.inner.verify_fallback(subject, p)
            }
            (Some(Vote::Decision(slot, statement)), Proof::Decision(p)) => {
                // The bitmap fixes which positions come from authenticated shares.
                let c = &p.certificate;
                let Some(roots) = ctx.recover(slot, &statement, c) else {
                    return false;
                };
                if roots.len() + p.missing.len() != ctx.participants.get() as usize {
                    return false;
                }

                // Merge both ordered streams before opening the one path for this slot.
                let mut recovered = roots.iter();
                let mut missing = p.missing.iter();
                let row = positions(&c.signers)
                    .map(|(_, signed)| {
                        if signed {
                            recovered.next()
                        } else {
                            missing.next()
                        }
                    })
                    .collect::<Option<Vec<_>>>();
                row.is_some_and(|r| DecisionRows::verify(&self.decisions, slot, &r, &p.path))
            }
            _ => false,
        }
    }

    fn max_certificate_size(n: u32) -> usize {
        let wots = LightClientVerifier::<P, V, E, Namespace>::max_row_certificate_size(n);
        let decision =
            Decision::<V, Q>::max_size(n) + n as usize * Node::<V>::SIZE + RowPath::<Q>::SIZE;
        let fallback = FallbackProof::<P, F>::max_encode_size(n);
        1 + wots.max(decision).max(fallback)
    }

    fn certificate_codec_config(&self) -> usize {
        self.context.participants.get() as usize
    }
}
