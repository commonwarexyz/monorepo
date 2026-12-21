//! A shared assigned slot selects one row of public roots across the committee.
//!
//! ```text
//!             signer 0   signer 1   ...   signer n-1
//! row 0          R00        R01               R0n      ->  hash 0  --+
//! row 1          R10        R11               R1n      ->  hash 1  --+--> root
//! ```
//!
//! WOTS+C opens signer identities with a multiproof. Decision keys have
//! deterministic labels, so a proof supplies just the missing roots.

use super::super::{
    Certificate, CertificateProof, CodecError, DOMAIN_LC_SUPER_NODE, EpochCommitment, EpochConfig,
    EpochRoots, EpochSuperRoot, Generic, IdentityPublicKey, LightClientVerifier, Namespace,
    SignerProof, build_binary_tree, consensus_suite_id, eval_single_proof, extract_single_proof,
    hash_empty_validator_leaf, hash_root_leaf, hash_validator_leaf, map_vote_batches,
    prove_validator_multiproof, recover_validator_leaves_chunk, roots_tree_depth, slots_per_root,
    validator_tree_depth, verify_validator_multiproof,
};
use crate::{PublicKey, TreeLayout, Variant, scheme::private::HashSuite};
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use bytes::BufMut;
use commonware_codec::{Buf, EncodeSize, FixedSize, Read, Write, util::read_fixed_vec};
use commonware_cryptography::certificate::Subject;
use commonware_parallel::Strategy;
use commonware_utils::{Faults, ordered::BiMap};
use core::{marker::PhantomData, num::NonZeroU32};

const VOTE_NODE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_QUASI_VOTE_NODE";
const VOTE_ROOT: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_QUASI_VOTE_ROOT";
const DECISION_NODE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_QUASI_DECISION_NODE";
const DECISION_ROW: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_WOTS_C_QUASI_DECISION_ROW";

/// One sibling per level above the registered subtree roots.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RowPath<E: EpochConfig>(Vec<[u8; 32]>, PhantomData<E>);

impl<E: EpochConfig> FixedSize for RowPath<E> {
    const SIZE: usize = 32 * roots_tree_depth::<E>();
}

impl<E: EpochConfig> Write for RowPath<E> {
    fn write(&self, buf: &mut impl BufMut) {
        for sibling in &self.0 {
            sibling.write(buf);
        }
    }
}

impl<E: EpochConfig> Read for RowPath<E> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self(
            read_fixed_vec(buf, roots_tree_depth::<E>(), &())?,
            PhantomData,
        ))
    }
}

#[cfg(feature = "arbitrary")]
impl<E: EpochConfig> arbitrary::Arbitrary<'_> for RowPath<E> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let path = (0..roots_tree_depth::<E>())
            .map(|_| u.arbitrary())
            .collect::<Result<_, _>>()?;
        Ok(Self(path, PhantomData))
    }
}

fn decision_row<V: Variant, Q: EpochConfig>(row: usize, roots: &[&PublicKey<V>]) -> [u8; 32] {
    // All entries have the same fixed width. Their order is the roster order.
    let mut bytes = Vec::with_capacity(V::N * roots.len());
    for root in roots {
        root.write(&mut bytes);
    }
    V::Suite::hash_32(&[
        DECISION_ROW,
        &consensus_suite_id::<V, Q>(),
        &(row as u32).to_be_bytes(),
        &bytes,
    ])
}

/// An ordered decision registry and one commitment per row.
#[derive(Debug)]
pub struct DecisionRows<V: Variant, Q: EpochConfig> {
    roots: Vec<EpochRoots<V, Q>>,
    tree: Vec<[u8; 32]>,
}

impl<V: Variant, Q: EpochConfig> DecisionRows<V, Q> {
    /// Commits to the registered roots in signer order.
    pub fn new(roots: Vec<EpochRoots<V, Q>>, strategy: &impl Strategy) -> Option<Self> {
        if roots.is_empty() {
            return None;
        }
        let rows = strategy.map_collect_vec(0..Q::NUM_ROOTS, |r| {
            let row: Vec<_> = roots.iter().map(|column| &column.roots[r]).collect();
            decision_row::<V, Q>(r, &row)
        });
        Some(Self {
            roots,
            tree: build_binary_tree::<V>(DECISION_NODE, &rows),
        })
    }

    /// Commitment to authenticate in the epoch checkpoint.
    pub fn root(&self) -> [u8; 32] {
        self.tree[1]
    }

    /// The commitments assigned to one signer.
    pub fn registration(&self, signer: usize) -> Option<&EpochRoots<V, Q>> {
        self.roots.get(signer)
    }

    /// Returns the registered subtree root at a particular signer and decision slot.
    pub fn get(&self, signer: usize, slot: u32) -> Option<&PublicKey<V>> {
        self.registration(signer)?
            .roots
            .get(slot as usize / slots_per_root::<Q>())
    }

    /// Supplies the single shared path for the slot's row.
    pub fn path(&self, slot: u32) -> Option<RowPath<Q>> {
        let row = slot as usize / slots_per_root::<Q>();
        (row < Q::NUM_ROOTS).then(|| RowPath(extract_single_proof(&self.tree, row), PhantomData))
    }

    /// Checks a complete row of recovered and supplied roots in roster order.
    pub fn verify(root: &[u8; 32], slot: u32, row: &[&PublicKey<V>], path: &RowPath<Q>) -> bool {
        let index = slot as usize / slots_per_root::<Q>();
        index < Q::NUM_ROOTS
            && !row.is_empty()
            && eval_single_proof::<V>(
                DECISION_NODE,
                decision_row::<V, Q>(index, row),
                index as u32,
                &path.0,
            ) == *root
    }
}

// Only the shared path climbs the tree of rows. Per-signer paths have depth zero.
type Single = TreeLayout<1, 0>;

/// A same-slot WOTS+C quorum with a validator multiproof and one shared upper path.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct RowCertificate<P: IdentityPublicKey, V: Variant, E: EpochConfig> {
    /// The ordinary full-node certificate.
    pub certificate: Certificate<V, E>,
    validators: CertificateProof<P, Single>,
    path: RowPath<E>,
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> Write for RowCertificate<P, V, E> {
    fn write(&self, buf: &mut impl BufMut) {
        self.certificate.write(buf);
        self.validators.write(buf);
        self.path.write(buf);
    }
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> EncodeSize for RowCertificate<P, V, E> {
    fn encode_size(&self) -> usize {
        self.certificate.encode_size() + self.validators.encode_size() + RowPath::<E>::SIZE
    }
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> Read for RowCertificate<P, V, E> {
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, max: &usize) -> Result<Self, CodecError> {
        let certificate = Certificate::read_cfg(buf, max)?;
        let validators =
            CertificateProof::read_cfg_inner(buf, *max, Some(certificate.signatures.len()))?;
        let path = RowPath::read_cfg(buf, &())?;
        Ok(Self {
            certificate,
            validators,
            path,
        })
    }
}

#[cfg(feature = "arbitrary")]
impl<'a, P: IdentityPublicKey + arbitrary::Arbitrary<'a>, V: Variant, E: EpochConfig>
    arbitrary::Arbitrary<'a> for RowCertificate<P, V, E>
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let certificate = Certificate::<V, E>::arbitrary(u)?;
        let signers = (0..certificate.signatures.len())
            .map(|_| u.arbitrary())
            .collect::<Result<_, _>>()?;
        Ok(Self {
            certificate,
            validators: CertificateProof {
                signers,
                validator_proof: Vec::new(),
            },
            path: u.arbitrary()?,
        })
    }
}

fn vote_row<P: IdentityPublicKey, V: Variant, E: EpochConfig>(
    registrations: &BiMap<P, EpochRoots<V, E>>,
    row: usize,
) -> Vec<[u8; 32]> {
    let n = registrations.len();
    let mut leaves = Vec::with_capacity(n.next_power_of_two());
    for (i, (identity, roots)) in registrations.into_iter().enumerate() {
        let root = hash_root_leaf::<V>(row as u32, roots.roots[row].as_ref());
        leaves.push(hash_validator_leaf::<P, V>(
            i as u32,
            identity,
            &roots.label,
            &root,
        ));
    }
    for i in n..n.next_power_of_two() {
        leaves.push(hash_empty_validator_leaf::<V>(i as u32));
    }
    build_binary_tree::<V>(DOMAIN_LC_SUPER_NODE, &leaves)
}

fn vote_root<V: Variant, E: EpochConfig>(n: NonZeroU32, root: &[u8; 32]) -> EpochSuperRoot {
    EpochSuperRoot(V::Suite::hash_32(&[
        VOTE_ROOT,
        &consensus_suite_id::<V, E>(),
        &n.get().to_be_bytes(),
        root,
    ]))
}

/// Upper tree for WOTS+C quorums whose signers all use the same slot.
#[derive(Debug)]
pub struct VoteRows<V: Variant, E: EpochConfig> {
    tree: Vec<[u8; 32]>,
    commitment: EpochCommitment,
    _marker: PhantomData<(V, E)>,
}

impl<V: Variant, E: EpochConfig> VoteRows<V, E> {
    /// Builds the tree of row roots without retaining a validator tree per row.
    pub fn new<P: IdentityPublicKey>(
        registrations: &BiMap<P, EpochRoots<V, E>>,
        strategy: &impl Strategy,
    ) -> Option<Self> {
        let participants = NonZeroU32::new(registrations.len().try_into().ok()?)?;
        registrations
            .len()
            .checked_next_power_of_two()?
            .checked_mul(64)?;
        let leaves = strategy.map_collect_vec(0..E::NUM_ROOTS, |r| vote_row(registrations, r)[1]);
        let tree = build_binary_tree::<V>(VOTE_NODE, &leaves);
        Some(Self {
            commitment: EpochCommitment {
                participants,
                root: vote_root::<V, E>(participants, &tree[1]),
            },
            tree,
            _marker: PhantomData,
        })
    }

    /// Commitment to authenticate in the epoch checkpoint.
    pub const fn commitment(&self) -> EpochCommitment {
        self.commitment
    }

    /// Adds a proof for one shared slot. The recipient still checks quorum and signatures.
    pub fn prove<P: IdentityPublicKey, N: Namespace>(
        &self,
        verifier: &Generic<P, V, E, N>,
        certificate: Certificate<V, E>,
    ) -> Option<RowCertificate<P, V, E>> {
        // The signed slot selects a single row for all participants.
        let slot = certificate.signatures.first()?.slot;
        let registered = &verifier.participants;
        if slot as usize >= E::SLOTS
            || certificate.signers.len() != registered.len()
            || certificate.signers.count() != certificate.signatures.len()
            || certificate.signatures.iter().any(|s| s.slot != slot)
        {
            return None;
        }
        let row = slot as usize / slots_per_root::<E>();

        // Rebuild just this row and check it belongs to the committed registry.
        let tree = vote_row(registered, row);
        if tree[1] != self.tree[E::NUM_ROOTS + row] {
            return None;
        }
        let indices: Vec<_> = certificate.signers.iter().map(|p| p.get()).collect();
        let validator_proof = prove_validator_multiproof(&tree, &indices);
        let signers = indices
            .into_iter()
            .map(|i| {
                let i = i as usize;
                SignerProof::new(
                    registered.get(i)?.clone(),
                    registered.value(i)?.label,
                    Vec::new(),
                )
            })
            .collect::<Option<_>>()?;
        Some(RowCertificate {
            certificate,
            validators: CertificateProof {
                signers,
                validator_proof,
            },
            path: RowPath(extract_single_proof(&self.tree, row), PhantomData),
        })
    }
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig, N: Namespace>
    LightClientVerifier<P, V, E, N>
{
    /// Maximum encoded same-slot certificate including both layers of evidence.
    pub fn max_row_certificate_size(participants: u32) -> usize {
        Generic::<P, V, E, N>::max_certificate_size(participants)
            + LightClientVerifier::<P, V, Single, N>::max_proof_size(participants)
            + RowPath::<E>::SIZE
    }

    /// Checks a same-slot quorum against a trusted [VoteRows] commitment.
    pub fn verify_row<F: Faults>(
        &self,
        subject: impl Subject<Namespace = N>,
        proof: &RowCertificate<P, V, E>,
        strategy: &impl Strategy,
    ) -> bool {
        // Require the same slot before sharing an upper path across voters.
        let Some(first) = proof.certificate.signatures.first() else {
            return false;
        };
        let mut items = Vec::new();
        if proof
            .certificate
            .signatures
            .iter()
            .any(|vote| vote.slot != first.slot)
            || !self.collect_light_votes::<F, Single>(
                subject,
                &proof.certificate,
                &proof.validators,
                &mut items,
            )
        {
            return false;
        }

        // Recover each signer leaf, then authenticate the row and its position.
        let leaves = map_vote_batches::<V, _, _>(&items, recover_validator_leaves_chunk, strategy);
        let Some(row) = verify_validator_multiproof::<V>(
            validator_tree_depth(self.commitment.participants.get()),
            &leaves,
            &proof.validators.validator_proof,
        ) else {
            return false;
        };
        let index = first.slot as usize / slots_per_root::<E>();
        let root = eval_single_proof::<V>(VOTE_NODE, row, index as u32, &proof.path.0);
        vote_root::<V, E>(self.commitment.participants, &root) == self.commitment.root
    }
}
