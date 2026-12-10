//! Epoch-registered Merkle-tree WOTS+C consensus signatures (without fallback).
//!
//! Each validator commits to an epoch of `E::VIEWS` views divided across `E::NUM_ROOTS`
//! binary Merkle subtrees (`EpochRoots<V, E>`). Every view `v` owns two adjacent leaves:
//!
//! ```text
//!   leaf 2*v     = K_notarize(v)                          (WOTS+C public key at counter 2*v)
//!   leaf 2*v + 1 = H_leaf_b(label, ns_nullify, v,         (Nullify / Finalize preimage leaf)
//!                           H(N(v)), H(F(v)), K_fin(v))
//! ```
//!
//! - **Notarize**: WOTS+C signature under `K_notarize(v)` + Merkle path (448 B with `W256` +
//!   `Epoch2p16Roots64`).
//! - **Nullify**: Reveals `N(v), H(F(v)), K_fin(v)` + Merkle path (224 B, zero WOTS+C hashes).
//! - **Finalize**: Reveals `F(v), H(N(v))` + WOTS+C signature under `K_fin(v)` + Merkle path
//!   (480 B). In a recovered certificate, only `f + 1` signers retain the full WOTS+C signature
//!   (binding the exact block digest), while the remaining `f` signers compact to reveal-only
//!   entries `(F(v), H(N(v)), K_fin(v), path)` (224 B each), yielding 23.7 KB self-contained
//!   finalization certificates for 67/100 validators.

use crate::{
    scheme::{
        Label, PreparedKey, PublicKey, SEED_LEN, Signature, Variant, hash_message_digest,
        private::HashSuite, recover_public_keys_batch_digests,
    },
    simd::MAX_N,
};
#[cfg(not(feature = "std"))]
use alloc::{collections::BTreeSet, sync::Arc, vec, vec::Vec};
use bytes::BufMut;
use commonware_codec::{
    Buf, Copying, DecodeExt as _, Encode as _, EncodeSize, Error as CodecError, FixedSize, Read,
    ReadExt, ReadRangeExt, Write, util::max_items_size, varint::UInt,
};
use commonware_cryptography::{
    PublicKey as IdentityPublicKey, Secret, Signer as IdentitySigner,
    certificate::{
        AssemblyError, Attestation, Namespace, Scheme as CertificateScheme, Signers, Subject,
        Verification,
    },
};
use commonware_parallel::Strategy;
#[cfg(feature = "std")]
use commonware_utils::sync::Mutex;
use commonware_utils::{
    Faults, Participant,
    iter::NonEmpty,
    ordered::{BiMap, Quorum, Set},
};
use core::{fmt::Debug, hash::Hash, marker::PhantomData};
use rand_core::CryptoRng;
#[cfg(feature = "std")]
use std::{collections::BTreeSet, sync::Arc, vec, vec::Vec};

const DOMAIN_PREIMAGE: &[u8] = b"_COMMONWARE_WOTS_C_CONSENSUS_PREIMAGE";
const DOMAIN_PREIMAGE_HASH: &[u8] = b"_COMMONWARE_WOTS_C_CONSENSUS_PREIMAGE_HASH";
const DOMAIN_LEAF_B: &[u8] = b"_COMMONWARE_WOTS_C_CONSENSUS_LEAF_B";
const DOMAIN_NODE: &[u8] = b"_COMMONWARE_WOTS_C_CONSENSUS_NODE";
const DOMAIN_REGISTRATION: &[u8] = b"_COMMONWARE_WOTS_C_CONSENSUS_REGISTRATION";

const TAG_NOTARIZE: u8 = 0;
const TAG_NULLIFY: u8 = 1;
const TAG_FINALIZE: u8 = 2;

/// Epoch Merkle-tree geometry configuration.
///
/// Sealed to the workspace's power-of-two epoch profiles.
pub trait EpochConfig:
    Copy + Debug + Default + Hash + Ord + Send + Sync + 'static + sealed::SealedEpoch
{
    /// Number of consensus views covered by one epoch tree (power of two).
    const VIEWS: usize;

    /// Number of Merkle subtree roots published per validator (power of two, `<= VIEWS`).
    const NUM_ROOTS: usize;

    /// Height of each Merkle subtree (`log2(2 * VIEWS / NUM_ROOTS)`), equal to the Merkle path
    /// length in hashes.
    const SUBTREE_HEIGHT: usize;
}

mod sealed {
    pub trait SealedEpoch {}
}

/// Production multi-root profile: 65,536 views across 64 roots (height 11 -> 176 B Merkle path).
///
/// With `W256` (`N = 16, sig = 272 B`), vote payloads are 448 B notarize, 224 B nullify,
/// and 480 B finalize.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Epoch2p16Roots64;
impl sealed::SealedEpoch for Epoch2p16Roots64 {}
impl EpochConfig for Epoch2p16Roots64 {
    const VIEWS: usize = 65_536;
    const NUM_ROOTS: usize = 64;
    const SUBTREE_HEIGHT: usize = 11;
}

/// Single-root 16,384-view epoch profile (height 15 -> 240 B Merkle path).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Epoch2p14Root1;
impl sealed::SealedEpoch for Epoch2p14Root1 {}
impl EpochConfig for Epoch2p14Root1 {
    const VIEWS: usize = 16_384;
    const NUM_ROOTS: usize = 1;
    const SUBTREE_HEIGHT: usize = 15;
}

/// Single-root 65,536-view epoch profile (height 17 -> 272 B Merkle path).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Epoch2p16Root1;
impl sealed::SealedEpoch for Epoch2p16Root1 {}
impl EpochConfig for Epoch2p16Root1 {
    const VIEWS: usize = 65_536;
    const NUM_ROOTS: usize = 1;
    const SUBTREE_HEIGHT: usize = 17;
}

/// Compact 256-view single-root profile (height 9 -> 144 B Merkle path).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Epoch2p8Root1;
impl sealed::SealedEpoch for Epoch2p8Root1 {}
impl EpochConfig for Epoch2p8Root1 {
    const VIEWS: usize = 256;
    const NUM_ROOTS: usize = 1;
    const SUBTREE_HEIGHT: usize = 9;
}

/// Small multi-root profile: 64 views across 4 roots (height 5 -> 80 B Merkle path).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Epoch2p6Roots4;
impl sealed::SealedEpoch for Epoch2p6Roots4 {}
impl EpochConfig for Epoch2p6Roots4 {
    const VIEWS: usize = 64;
    const NUM_ROOTS: usize = 4;
    const SUBTREE_HEIGHT: usize = 5;
}

/// Minimal multi-root profile: 16 views across 2 roots (height 4 -> 64 B Merkle path).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Epoch2p4Roots2;
impl sealed::SealedEpoch for Epoch2p4Roots2 {}
impl EpochConfig for Epoch2p4Roots2 {
    const VIEWS: usize = 16;
    const NUM_ROOTS: usize = 2;
    const SUBTREE_HEIGHT: usize = 4;
}

/// Classification of consensus vote slots for WOTS+C two-leaf views.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum VoteKind {
    /// Notarize vote (authenticated by leaf `2*v`, WOTS+C key `K_notarize(v)`).
    Notarize,
    /// Nullify vote (authenticated by leaf `2*v + 1`, preimage `N(v)` reveal).
    Nullify,
    /// Finalize vote (authenticated by leaf `2*v + 1`, preimage `F(v)` + `K_fin(v)` WOTS+C).
    Finalize,
}

/// Extension of [Subject] exposing the view number, vote kind, and nullify namespace needed
/// to bind consensus WOTS+C votes to their Merkle leaves.
pub trait ViewSubject: Subject {
    /// Consensus view number covered by this subject.
    fn view(&self) -> u64;

    /// Vote kind (notarize, nullify, or finalize).
    fn vote_kind(&self) -> VoteKind;

    /// Derived nullify namespace used to domain-separate `leaf_B` across protocols and instances.
    fn nullify_namespace<'a>(&self, derived: &'a Self::Namespace) -> &'a [u8];
}

// ============================================================================
// Merkle & Leaf Derivation Helpers
// ============================================================================

#[inline]
fn derive_preimage<V: Variant>(
    seed: &[u8; SEED_LEN],
    label: &Label,
    view: u64,
    is_finalize: bool,
) -> PublicKey<V> {
    let tag = [u8::from(is_finalize)];
    let raw = <V::Suite as HashSuite>::hash_n(
        &[DOMAIN_PREIMAGE, seed, label, &view.to_le_bytes(), &tag],
        V::N,
    );
    PublicKey::decode(Copying(&raw[..V::N])).expect("hash output matches PublicKey size")
}

#[inline]
fn hash_preimage<V: Variant>(
    label: &Label,
    view: u64,
    is_finalize: bool,
    preimage: &PublicKey<V>,
) -> PublicKey<V> {
    let tag = [u8::from(is_finalize)];
    let raw = <V::Suite as HashSuite>::hash_n(
        &[
            DOMAIN_PREIMAGE_HASH,
            label,
            &view.to_le_bytes(),
            &tag,
            preimage.as_ref(),
        ],
        V::N,
    );
    PublicKey::decode(Copying(&raw[..V::N])).expect("hash output matches PublicKey size")
}

#[inline]
fn hash_leaf_b<V: Variant>(
    label: &Label,
    nullify_ns: &[u8],
    view: u64,
    h_n: &PublicKey<V>,
    h_f: &PublicKey<V>,
    k_fin: &PublicKey<V>,
) -> [u8; MAX_N] {
    let ns_len = (nullify_ns.len() as u64).to_le_bytes();
    <V::Suite as HashSuite>::hash_n(
        &[
            DOMAIN_LEAF_B,
            label,
            &ns_len,
            nullify_ns,
            &view.to_le_bytes(),
            h_n.as_ref(),
            h_f.as_ref(),
            k_fin.as_ref(),
        ],
        V::N,
    )
}

#[inline]
fn hash_merkle_node<V: Variant>(
    label: &Label,
    root_idx: u32,
    height: u8,
    node_idx: u32,
    left: &[u8],
    right: &[u8],
) -> [u8; MAX_N] {
    <V::Suite as HashSuite>::hash_n(
        &[
            DOMAIN_NODE,
            label,
            &root_idx.to_le_bytes(),
            &[height],
            &node_idx.to_le_bytes(),
            &left[..V::N],
            &right[..V::N],
        ],
        V::N,
    )
}

#[inline]
fn verify_merkle_path<V: Variant, E: EpochConfig>(
    roots: &EpochRoots<V, E>,
    view: u64,
    is_leaf_b: bool,
    leaf: &[u8],
    path: &[PublicKey<V>],
) -> bool {
    let Some(local_view_u64) = view.checked_sub(roots.start_view) else {
        return false;
    };
    if local_view_u64 >= E::VIEWS as u64 || path.len() != E::SUBTREE_HEIGHT {
        return false;
    }
    let local_view = local_view_u64 as usize;
    let views_per_root = E::VIEWS / E::NUM_ROOTS;
    let root_idx = local_view / views_per_root;
    let view_in_subtree = local_view % views_per_root;
    let mut idx = (view_in_subtree * 2 + usize::from(is_leaf_b)) as u32;

    let mut cur = [0u8; MAX_N];
    cur[..V::N].copy_from_slice(&leaf[..V::N]);
    for (h, sib) in path.iter().enumerate() {
        let is_right = (idx & 1) == 1;
        idx >>= 1;
        cur = if is_right {
            hash_merkle_node::<V>(
                &roots.label,
                root_idx as u32,
                (h + 1) as u8,
                idx,
                sib.as_ref(),
                &cur[..V::N],
            )
        } else {
            hash_merkle_node::<V>(
                &roots.label,
                root_idx as u32,
                (h + 1) as u8,
                idx,
                &cur[..V::N],
                sib.as_ref(),
            )
        };
    }
    cur[..V::N] == *roots.roots[root_idx].as_ref()
}

// ============================================================================
// EpochRoots, EpochRegistration, EpochTree
// ============================================================================

/// Published per-validator epoch Merkle roots (`E::NUM_ROOTS` roots + label + `start_view`).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct EpochRoots<V: Variant, E: EpochConfig> {
    /// Validator's per-epoch randomizer label.
    pub label: Label,
    /// First consensus view covered by this epoch tree.
    pub start_view: u64,
    /// `E::NUM_ROOTS` Merkle subtree roots.
    pub roots: Vec<PublicKey<V>>,
    _epoch: PhantomData<E>,
}

impl<V: Variant, E: EpochConfig> EpochRoots<V, E> {
    /// Constructs `EpochRoots` after verifying the root count matches `E::NUM_ROOTS`.
    pub fn new(label: Label, start_view: u64, roots: Vec<PublicKey<V>>) -> Option<Self> {
        if roots.len() != E::NUM_ROOTS {
            return None;
        }
        Some(Self {
            label,
            start_view,
            roots,
            _epoch: PhantomData,
        })
    }
}

impl<V: Variant, E: EpochConfig> Write for EpochRoots<V, E> {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.label);
        self.start_view.write(buf);
        for root in &self.roots {
            root.write(buf);
        }
    }
}

impl<V: Variant, E: EpochConfig> Read for EpochRoots<V, E> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let label = Label::read(buf)?;
        let start_view = u64::read(buf)?;
        let mut roots = Vec::with_capacity(E::NUM_ROOTS);
        for _ in 0..E::NUM_ROOTS {
            roots.push(PublicKey::read(buf)?);
        }
        Ok(Self {
            label,
            start_view,
            roots,
            _epoch: PhantomData,
        })
    }
}

impl<V: Variant, E: EpochConfig> FixedSize for EpochRoots<V, E> {
    const SIZE: usize = crate::scheme::LABEL_LEN + u64::SIZE + E::NUM_ROOTS * PublicKey::<V>::SIZE;
}

/// Signed epoch registration binding a validator's `EpochRoots<V, E>` to its long-term
/// identity key (for example, an `SLH-DSA-B-128s` signing key).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EpochRegistration<P: IdentityPublicKey, V: Variant, E: EpochConfig> {
    /// Epoch identifier.
    pub epoch_id: u64,
    /// Validator's published Merkle roots for the epoch.
    pub roots: EpochRoots<V, E>,
    /// Signature from the validator's persistent identity key.
    pub signature: P::Signature,
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> EpochRegistration<P, V, E> {
    fn registration_payload(epoch_id: u64, roots: &EpochRoots<V, E>) -> Vec<u8> {
        let mut payload =
            Vec::with_capacity(DOMAIN_REGISTRATION.len() + 8 + EpochRoots::<V, E>::SIZE);
        payload.extend_from_slice(DOMAIN_REGISTRATION);
        payload.extend_from_slice(&epoch_id.to_le_bytes());
        payload.extend_from_slice(&roots.encode());
        payload
    }

    /// Signs `(epoch_id, roots)` using `signer` under `namespace`.
    pub fn sign<S: IdentitySigner<PublicKey = P, Signature = P::Signature>>(
        signer: &S,
        namespace: &[u8],
        epoch_id: u64,
        roots: EpochRoots<V, E>,
    ) -> Self {
        let payload = Self::registration_payload(epoch_id, &roots);
        let signature = signer.sign(namespace, &payload);
        Self {
            epoch_id,
            roots,
            signature,
        }
    }

    /// Verifies the identity signature over `(epoch_id, roots)` under `namespace`.
    pub fn verify(&self, public_key: &P, namespace: &[u8]) -> bool {
        let payload = Self::registration_payload(self.epoch_id, &self.roots);
        public_key.verify(namespace, &payload, &self.signature)
    }
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> Write for EpochRegistration<P, V, E> {
    fn write(&self, buf: &mut impl BufMut) {
        self.epoch_id.write(buf);
        self.roots.write(buf);
        self.signature.write(buf);
    }
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> Read for EpochRegistration<P, V, E> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let epoch_id = u64::read(buf)?;
        let roots = EpochRoots::read(buf)?;
        let signature = P::Signature::read(buf)?;
        Ok(Self {
            epoch_id,
            roots,
            signature,
        })
    }
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig> FixedSize for EpochRegistration<P, V, E> {
    const SIZE: usize = u64::SIZE + EpochRoots::<V, E>::SIZE + P::Signature::SIZE;
}

/// Validator's secret epoch tree supporting O(log V) Merkle proofs and 2-table lookahead signing.
pub struct EpochTree<V: Variant, E: EpochConfig> {
    seed: Secret<[u8; SEED_LEN]>,
    label: Label,
    start_view: u64,
    nullify_namespace: Vec<u8>,
    /// `E::NUM_ROOTS` complete binary trees in 1-indexed heap layout (`nodes[r][1]` is root).
    subtrees: Vec<Vec<[u8; MAX_N]>>,
    /// Cached `K_fin(v)` public keys (`E::VIEWS * V::N` bytes) for O(1) `Nullify` signing.
    k_fins: Vec<u8>,
    roots: EpochRoots<V, E>,
}

impl<V: Variant, E: EpochConfig> Debug for EpochTree<V, E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EpochTree")
            .field("seed", &self.seed)
            .field("roots", &self.roots)
            .finish()
    }
}

impl<V: Variant, E: EpochConfig> EpochTree<V, E> {
    /// Builds all `E::NUM_ROOTS` Merkle subtrees covering `start_view .. start_view + E::VIEWS`.
    ///
    /// `nullify_namespace` must match the derived nullify namespace of the protocol instance
    /// (for example `Namespace::new(base).nullify` in Simplex) so `leaf_B` binds to the
    /// protocol namespace.
    pub fn build(
        seed: [u8; SEED_LEN],
        label: Label,
        start_view: u64,
        nullify_namespace: Vec<u8>,
    ) -> Self {
        let views_per_root = E::VIEWS / E::NUM_ROOTS;
        let leaves_per_root = views_per_root * 2;
        debug_assert_eq!(1usize << E::SUBTREE_HEIGHT, leaves_per_root);

        let mut subtrees = Vec::with_capacity(E::NUM_ROOTS);
        let mut root_pks = Vec::with_capacity(E::NUM_ROOTS);
        let mut k_fins = vec![0u8; E::VIEWS * V::N];

        for root_idx in 0..E::NUM_ROOTS {
            let base_local_view = root_idx * views_per_root;
            let start_counter = (base_local_view * 2) as u64;
            let pks =
                PreparedKey::<V>::public_keys_batch(&seed, label, start_counter, leaves_per_root);

            let mut tree = vec![[0u8; MAX_N]; 2 * leaves_per_root];
            for v_off in 0..views_per_root {
                let local_view = base_local_view + v_off;
                let view = start_view.wrapping_add(local_view as u64);
                let k_not = &pks[v_off * 2];
                let k_fin = &pks[v_off * 2 + 1];
                let kf_off = local_view * V::N;
                k_fins[kf_off..kf_off + V::N].copy_from_slice(k_fin.as_ref());

                let n_pre = derive_preimage::<V>(&seed, &label, view, false);
                let f_pre = derive_preimage::<V>(&seed, &label, view, true);
                let h_n = hash_preimage::<V>(&label, view, false, &n_pre);
                let h_f = hash_preimage::<V>(&label, view, true, &f_pre);

                let leaf_a_pos = leaves_per_root + v_off * 2;
                tree[leaf_a_pos][..V::N].copy_from_slice(k_not.as_ref());
                tree[leaf_a_pos + 1] =
                    hash_leaf_b::<V>(&label, &nullify_namespace, view, &h_n, &h_f, k_fin);
            }

            // Build internal nodes bottom-up.
            let mut level_size = leaves_per_root >> 1;
            let mut height = 1u8;
            while level_size > 0 {
                for i in 0..level_size {
                    let pos = level_size + i;
                    let left = tree[pos * 2];
                    let right = tree[pos * 2 + 1];
                    tree[pos] = hash_merkle_node::<V>(
                        &label,
                        root_idx as u32,
                        height,
                        i as u32,
                        &left[..V::N],
                        &right[..V::N],
                    );
                }
                level_size >>= 1;
                height += 1;
            }

            let root_pk = PublicKey::decode(Copying(&tree[1][..V::N]))
                .expect("Merkle root matches PublicKey size");
            root_pks.push(root_pk);
            subtrees.push(tree);
        }

        let roots = EpochRoots {
            label,
            start_view,
            roots: root_pks,
            _epoch: PhantomData,
        };

        Self {
            seed: Secret::new(seed),
            label,
            start_view,
            nullify_namespace,
            subtrees,
            k_fins,
            roots,
        }
    }

    /// Returns the public `EpochRoots<V, E>` for this tree.
    pub fn roots(&self) -> EpochRoots<V, E> {
        self.roots.clone()
    }

    /// Returns the authentication path of length `E::SUBTREE_HEIGHT` for `(view, is_leaf_b)`.
    pub fn merkle_path(&self, view: u64, is_leaf_b: bool) -> Option<Vec<PublicKey<V>>> {
        let local_view_u64 = view.checked_sub(self.start_view)?;
        if local_view_u64 >= E::VIEWS as u64 {
            return None;
        }
        let local_view = local_view_u64 as usize;
        let views_per_root = E::VIEWS / E::NUM_ROOTS;
        let leaves_per_root = views_per_root * 2;
        let root_idx = local_view / views_per_root;
        let view_in_subtree = local_view % views_per_root;
        let mut pos = leaves_per_root + view_in_subtree * 2 + usize::from(is_leaf_b);

        let tree = &self.subtrees[root_idx];
        let mut path = Vec::with_capacity(E::SUBTREE_HEIGHT);
        for _ in 0..E::SUBTREE_HEIGHT {
            let sib = &tree[pos ^ 1][..V::N];
            path.push(PublicKey::decode(Copying(sib)).expect("node matches PublicKey size"));
            pos >>= 1;
        }
        Some(path)
    }

    fn local_counter(&self, view: u64, is_finalize: bool) -> Option<u64> {
        let local = view.checked_sub(self.start_view)?;
        if local >= E::VIEWS as u64 {
            return None;
        }
        Some(local * 2 + u64::from(is_finalize))
    }

    #[cfg(feature = "std")]
    fn prepare_key(&self, counter: u64) -> PreparedKey<V> {
        self.seed
            .expose(|s| PreparedKey::generate(s, self.label, counter))
    }

    fn preimage(&self, view: u64, is_finalize: bool) -> PublicKey<V> {
        self.seed
            .expose(|s| derive_preimage::<V>(s, &self.label, view, is_finalize))
    }

    fn k_fin(&self, view: u64) -> Option<PublicKey<V>> {
        let local = view.checked_sub(self.start_view)?;
        if local >= E::VIEWS as u64 {
            return None;
        }
        let off = (local as usize) * V::N;
        Some(
            PublicKey::decode(Copying(&self.k_fins[off..off + V::N]))
                .expect("cached k_fin matches PublicKey size"),
        )
    }
}

// ============================================================================
// Lookahead Table Cache (2 tables per view: K_notarize + K_fin)
// ============================================================================

#[cfg(feature = "std")]
struct CachedView<V: Variant> {
    view: u64,
    notarize: PreparedKey<V>,
    finalize: PreparedKey<V>,
}

#[cfg(feature = "std")]
struct Lookahead<V: Variant> {
    slots: [Option<CachedView<V>>; 2],
}

#[cfg(feature = "std")]
impl<V: Variant> Default for Lookahead<V> {
    fn default() -> Self {
        Self {
            slots: [None, None],
        }
    }
}

struct SignerState<V: Variant, E: EpochConfig> {
    tree: EpochTree<V, E>,
    #[cfg(feature = "std")]
    cache: Mutex<Lookahead<V>>,
}

impl<V: Variant, E: EpochConfig> Debug for SignerState<V, E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SignerState")
            .field("tree", &self.tree)
            .finish()
    }
}

impl<V: Variant, E: EpochConfig> SignerState<V, E> {
    fn new(tree: EpochTree<V, E>) -> Self {
        Self {
            tree,
            #[cfg(feature = "std")]
            cache: Mutex::new(Lookahead::default()),
        }
    }

    /// Precomputes both `K_notarize(view)` and `K_fin(view)` tables into the 2-view lookahead cache.
    fn prepare_view(&self, view: u64) {
        #[cfg(feature = "std")]
        {
            let Some(c_not) = self.tree.local_counter(view, false) else {
                return;
            };
            let c_fin = c_not + 1;
            {
                let guard = self.cache.lock();
                if guard
                    .slots
                    .iter()
                    .any(|s| s.as_ref().is_some_and(|c| c.view == view))
                {
                    return;
                }
            }
            let notarize = self.tree.prepare_key(c_not);
            let finalize = self.tree.prepare_key(c_fin);
            let mut guard = self.cache.lock();
            if guard
                .slots
                .iter()
                .any(|s| s.as_ref().is_some_and(|c| c.view == view))
            {
                return;
            }
            let slot = if guard.slots[0].is_none() {
                0
            } else if guard.slots[1].is_none() {
                1
            } else if guard.slots[0].as_ref().unwrap().view <= guard.slots[1].as_ref().unwrap().view
            {
                0
            } else {
                1
            };
            guard.slots[slot] = Some(CachedView {
                view,
                notarize,
                finalize,
            });
        }
        #[cfg(not(feature = "std"))]
        {
            let _ = view;
        }
    }

    fn sign_wots(
        &self,
        view: u64,
        is_finalize: bool,
        msg_digest: &[u8; 32],
    ) -> Option<Signature<V>> {
        let counter = self.tree.local_counter(view, is_finalize)?;
        #[cfg(feature = "std")]
        {
            let guard = self.cache.lock();
            for slot in guard.slots.iter().flatten() {
                if slot.view == view {
                    let key = if is_finalize {
                        &slot.finalize
                    } else {
                        &slot.notarize
                    };
                    return Some(key.sign_digest(msg_digest));
                }
            }
        }
        Some(self.tree.seed.expose(|s| {
            PreparedKey::<V>::sign_stateless_digest(s, self.tree.label, counter, msg_digest)
        }))
    }
}

// ============================================================================
// Wire Payloads: VoteSignature (CodecFixed) & Certificate (compact Codec)
// ============================================================================

/// Unpadded notarize vote payload (`sig + path`, 448 B with `W256` + `Epoch2p16Roots64`).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct NotarizePayload<V: Variant, E: EpochConfig> {
    /// One-time WOTS+C signature under `K_notarize(view)`.
    pub signature: Signature<V>,
    /// Merkle authentication path of length `E::SUBTREE_HEIGHT`.
    pub path: Vec<PublicKey<V>>,
    _epoch: PhantomData<E>,
}

impl<V: Variant, E: EpochConfig> NotarizePayload<V, E> {
    pub const SIZE: usize = Signature::<V>::SIZE + E::SUBTREE_HEIGHT * PublicKey::<V>::SIZE;
}

impl<V: Variant, E: EpochConfig> Write for NotarizePayload<V, E> {
    fn write(&self, buf: &mut impl BufMut) {
        self.signature.write(buf);
        for node in &self.path {
            node.write(buf);
        }
    }
}

impl<V: Variant, E: EpochConfig> Read for NotarizePayload<V, E> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let signature = Signature::read(buf)?;
        let mut path = Vec::with_capacity(E::SUBTREE_HEIGHT);
        for _ in 0..E::SUBTREE_HEIGHT {
            path.push(PublicKey::read(buf)?);
        }
        Ok(Self {
            signature,
            path,
            _epoch: PhantomData,
        })
    }
}

impl<V: Variant, E: EpochConfig> FixedSize for NotarizePayload<V, E> {
    const SIZE: usize = Self::SIZE;
}

/// Unpadded nullify vote payload (`n_preimage + h_f + k_fin + path`, 224 B with `N=16` + height 11).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct NullifyPayload<V: Variant, E: EpochConfig> {
    /// Secret nullify preimage `N(view)`.
    pub n_preimage: PublicKey<V>,
    /// Commitment `H(F(view))`.
    pub h_f: PublicKey<V>,
    /// Commitment `K_fin(view)`.
    pub k_fin: PublicKey<V>,
    /// Merkle authentication path of length `E::SUBTREE_HEIGHT`.
    pub path: Vec<PublicKey<V>>,
    _epoch: PhantomData<E>,
}

impl<V: Variant, E: EpochConfig> NullifyPayload<V, E> {
    pub const SIZE: usize = (3 + E::SUBTREE_HEIGHT) * PublicKey::<V>::SIZE;
}

impl<V: Variant, E: EpochConfig> Write for NullifyPayload<V, E> {
    fn write(&self, buf: &mut impl BufMut) {
        self.n_preimage.write(buf);
        self.h_f.write(buf);
        self.k_fin.write(buf);
        for node in &self.path {
            node.write(buf);
        }
    }
}

impl<V: Variant, E: EpochConfig> Read for NullifyPayload<V, E> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let n_preimage = PublicKey::read(buf)?;
        let h_f = PublicKey::read(buf)?;
        let k_fin = PublicKey::read(buf)?;
        let mut path = Vec::with_capacity(E::SUBTREE_HEIGHT);
        for _ in 0..E::SUBTREE_HEIGHT {
            path.push(PublicKey::read(buf)?);
        }
        Ok(Self {
            n_preimage,
            h_f,
            k_fin,
            path,
            _epoch: PhantomData,
        })
    }
}

impl<V: Variant, E: EpochConfig> FixedSize for NullifyPayload<V, E> {
    const SIZE: usize = Self::SIZE;
}

/// Unpadded full finalize payload (`f_preimage + h_n + sig + path`, 480 B with `W256` + height 11).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct FinalizePayload<V: Variant, E: EpochConfig> {
    /// Secret finalize preimage `F(view)`.
    pub f_preimage: PublicKey<V>,
    /// Commitment `H(N(view))`.
    pub h_n: PublicKey<V>,
    /// One-time WOTS+C signature under `K_fin(view)`.
    pub signature: Signature<V>,
    /// Merkle authentication path of length `E::SUBTREE_HEIGHT`.
    pub path: Vec<PublicKey<V>>,
    _epoch: PhantomData<E>,
}

impl<V: Variant, E: EpochConfig> FinalizePayload<V, E> {
    pub const SIZE: usize =
        2 * PublicKey::<V>::SIZE + Signature::<V>::SIZE + E::SUBTREE_HEIGHT * PublicKey::<V>::SIZE;
}

impl<V: Variant, E: EpochConfig> Write for FinalizePayload<V, E> {
    fn write(&self, buf: &mut impl BufMut) {
        self.f_preimage.write(buf);
        self.h_n.write(buf);
        self.signature.write(buf);
        for node in &self.path {
            node.write(buf);
        }
    }
}

impl<V: Variant, E: EpochConfig> Read for FinalizePayload<V, E> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let f_preimage = PublicKey::read(buf)?;
        let h_n = PublicKey::read(buf)?;
        let signature = Signature::read(buf)?;
        let mut path = Vec::with_capacity(E::SUBTREE_HEIGHT);
        for _ in 0..E::SUBTREE_HEIGHT {
            path.push(PublicKey::read(buf)?);
        }
        Ok(Self {
            f_preimage,
            h_n,
            signature,
            path,
            _epoch: PhantomData,
        })
    }
}

impl<V: Variant, E: EpochConfig> FixedSize for FinalizePayload<V, E> {
    const SIZE: usize = Self::SIZE;
}

/// Compact reveal-only finalize entry carried for the remaining `f` signers in a
/// self-contained finalization certificate (`f_preimage + h_n + k_fin + path`, 224 B).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct CompactFinalizePayload<V: Variant, E: EpochConfig> {
    /// Secret finalize preimage `F(view)`.
    pub f_preimage: PublicKey<V>,
    /// Commitment `H(N(view))`.
    pub h_n: PublicKey<V>,
    /// Commitment `K_fin(view)`.
    pub k_fin: PublicKey<V>,
    /// Merkle authentication path of length `E::SUBTREE_HEIGHT`.
    pub path: Vec<PublicKey<V>>,
    _epoch: PhantomData<E>,
}

impl<V: Variant, E: EpochConfig> CompactFinalizePayload<V, E> {
    pub const SIZE: usize = (3 + E::SUBTREE_HEIGHT) * PublicKey::<V>::SIZE;
}

impl<V: Variant, E: EpochConfig> Write for CompactFinalizePayload<V, E> {
    fn write(&self, buf: &mut impl BufMut) {
        self.f_preimage.write(buf);
        self.h_n.write(buf);
        self.k_fin.write(buf);
        for node in &self.path {
            node.write(buf);
        }
    }
}

impl<V: Variant, E: EpochConfig> Read for CompactFinalizePayload<V, E> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let f_preimage = PublicKey::read(buf)?;
        let h_n = PublicKey::read(buf)?;
        let k_fin = PublicKey::read(buf)?;
        let mut path = Vec::with_capacity(E::SUBTREE_HEIGHT);
        for _ in 0..E::SUBTREE_HEIGHT {
            path.push(PublicKey::read(buf)?);
        }
        Ok(Self {
            f_preimage,
            h_n,
            k_fin,
            path,
            _epoch: PhantomData,
        })
    }
}

impl<V: Variant, E: EpochConfig> FixedSize for CompactFinalizePayload<V, E> {
    const SIZE: usize = Self::SIZE;
}

/// Fixed-size individual vote signature implementing `CodecFixed<Cfg = ()>` for
/// [`commonware_cryptography::certificate::Scheme`].
///
/// `Notarize` and `Nullify` variants are canonically zero-padded to the `Finalize` wire width
/// (`1 + FinalizePayload::SIZE` = 481 B for `W256` + `Epoch2p16Roots64`). Decoding rejects
/// non-zero padding bytes.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum VoteSignature<V: Variant, E: EpochConfig> {
    /// Notarize vote.
    Notarize(NotarizePayload<V, E>),
    /// Nullify vote.
    Nullify(NullifyPayload<V, E>),
    /// Finalize vote.
    Finalize(FinalizePayload<V, E>),
}

impl<V: Variant, E: EpochConfig> VoteSignature<V, E> {
    /// Returns the vote kind of this signature.
    pub const fn kind(&self) -> VoteKind {
        match self {
            Self::Notarize(_) => VoteKind::Notarize,
            Self::Nullify(_) => VoteKind::Nullify,
            Self::Finalize(_) => VoteKind::Finalize,
        }
    }
}

impl<V: Variant, E: EpochConfig> FixedSize for VoteSignature<V, E> {
    const SIZE: usize = 1 + FinalizePayload::<V, E>::SIZE;
}

impl<V: Variant, E: EpochConfig> Write for VoteSignature<V, E> {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Notarize(p) => {
                TAG_NOTARIZE.write(buf);
                p.write(buf);
                let pad = FinalizePayload::<V, E>::SIZE - NotarizePayload::<V, E>::SIZE;
                buf.put_bytes(0, pad);
            }
            Self::Nullify(p) => {
                TAG_NULLIFY.write(buf);
                p.write(buf);
                let pad = FinalizePayload::<V, E>::SIZE - NullifyPayload::<V, E>::SIZE;
                buf.put_bytes(0, pad);
            }
            Self::Finalize(p) => {
                TAG_FINALIZE.write(buf);
                p.write(buf);
            }
        }
    }
}

fn read_zero_padding(buf: &mut impl Buf, pad: usize) -> Result<(), CodecError> {
    if buf.remaining() < pad {
        return Err(CodecError::EndOfBuffer);
    }
    let mut scratch = [0u8; 64];
    let mut rem = pad;
    while rem > 0 {
        let take = rem.min(scratch.len());
        buf.copy_to_slice(&mut scratch[..take]);
        if scratch[..take].iter().any(|&b| b != 0) {
            return Err(CodecError::Invalid(
                "wots_c::consensus::VoteSignature",
                "non-zero padding",
            ));
        }
        rem -= take;
    }
    Ok(())
}

impl<V: Variant, E: EpochConfig> Read for VoteSignature<V, E> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let tag = u8::read(buf)?;
        match tag {
            TAG_NOTARIZE => {
                let p = NotarizePayload::read(buf)?;
                read_zero_padding(
                    buf,
                    FinalizePayload::<V, E>::SIZE - NotarizePayload::<V, E>::SIZE,
                )?;
                Ok(Self::Notarize(p))
            }
            TAG_NULLIFY => {
                let p = NullifyPayload::read(buf)?;
                read_zero_padding(
                    buf,
                    FinalizePayload::<V, E>::SIZE - NullifyPayload::<V, E>::SIZE,
                )?;
                Ok(Self::Nullify(p))
            }
            TAG_FINALIZE => Ok(Self::Finalize(FinalizePayload::read(buf)?)),
            _ => Err(CodecError::InvalidEnum(tag)),
        }
    }
}

#[cfg(feature = "arbitrary")]
impl<V: Variant, E: EpochConfig> arbitrary::Arbitrary<'_> for VoteSignature<V, E> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let mut path = Vec::with_capacity(E::SUBTREE_HEIGHT);
        for _ in 0..E::SUBTREE_HEIGHT {
            path.push(u.arbitrary()?);
        }
        match u.int_in_range(0u8..=2u8)? {
            0 => Ok(Self::Notarize(NotarizePayload {
                signature: u.arbitrary()?,
                path,
                _epoch: PhantomData,
            })),
            1 => Ok(Self::Nullify(NullifyPayload {
                n_preimage: u.arbitrary()?,
                h_f: u.arbitrary()?,
                k_fin: u.arbitrary()?,
                path,
                _epoch: PhantomData,
            })),
            _ => Ok(Self::Finalize(FinalizePayload {
                f_preimage: u.arbitrary()?,
                h_n: u.arbitrary()?,
                signature: u.arbitrary()?,
                path,
                _epoch: PhantomData,
            })),
        }
    }
}

/// Compact unpadded payload of a consensus WOTS+C [Certificate].
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum CertificatePayload<V: Variant, E: EpochConfig> {
    /// One unpadded notarize payload per signer.
    Notarize(Vec<NotarizePayload<V, E>>),
    /// One unpadded nullify payload per signer.
    Nullify(Vec<NullifyPayload<V, E>>),
    /// Self-contained finalization: the first `full.len()` signers (at least `f + 1`) carry
    /// full WOTS+C signatures binding the block digest, and the remaining signers carry
    /// compact reveal-only entries.
    Finalize {
        full: Vec<FinalizePayload<V, E>>,
        compact: Vec<CompactFinalizePayload<V, E>>,
    },
}

/// Compact consensus WOTS+C certificate carrying a signer bitmap and unpadded vote payloads.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Certificate<V: Variant, E: EpochConfig> {
    /// Bitmap of contributing participant indices.
    pub signers: Signers,
    /// Unpadded vote payloads aligned with the ascending indices in `signers`.
    pub payload: CertificatePayload<V, E>,
}

impl<V: Variant, E: EpochConfig> Write for Certificate<V, E> {
    fn write(&self, buf: &mut impl BufMut) {
        self.signers.write(buf);
        match &self.payload {
            CertificatePayload::Notarize(entries) => {
                TAG_NOTARIZE.write(buf);
                entries.write(buf);
            }
            CertificatePayload::Nullify(entries) => {
                TAG_NULLIFY.write(buf);
                entries.write(buf);
            }
            CertificatePayload::Finalize { full, compact } => {
                TAG_FINALIZE.write(buf);
                full.write(buf);
                compact.write(buf);
            }
        }
    }
}

impl<V: Variant, E: EpochConfig> EncodeSize for Certificate<V, E> {
    fn encode_size(&self) -> usize {
        self.signers.encode_size()
            + 1
            + match &self.payload {
                CertificatePayload::Notarize(entries) => entries.encode_size(),
                CertificatePayload::Nullify(entries) => entries.encode_size(),
                CertificatePayload::Finalize { full, compact } => {
                    full.encode_size() + compact.encode_size()
                }
            }
    }
}

impl<V: Variant, E: EpochConfig> Read for Certificate<V, E> {
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, max_participants: &usize) -> Result<Self, CodecError> {
        let signers = Signers::read_cfg(buf, max_participants)?;
        if signers.count() == 0 {
            return Err(CodecError::Invalid(
                "wots_c::consensus::Certificate",
                "certificate contains no signers",
            ));
        }
        let tag = u8::read(buf)?;
        let payload = match tag {
            TAG_NOTARIZE => {
                let entries = Vec::<NotarizePayload<V, E>>::read_range(buf, ..=*max_participants)?;
                if entries.len() != signers.count() {
                    return Err(CodecError::Invalid(
                        "wots_c::consensus::Certificate",
                        "notarize entry count differs from signer count",
                    ));
                }
                CertificatePayload::Notarize(entries)
            }
            TAG_NULLIFY => {
                let entries = Vec::<NullifyPayload<V, E>>::read_range(buf, ..=*max_participants)?;
                if entries.len() != signers.count() {
                    return Err(CodecError::Invalid(
                        "wots_c::consensus::Certificate",
                        "nullify entry count differs from signer count",
                    ));
                }
                CertificatePayload::Nullify(entries)
            }
            TAG_FINALIZE => {
                let full = Vec::<FinalizePayload<V, E>>::read_range(buf, ..=*max_participants)?;
                let remaining =
                    signers
                        .count()
                        .checked_sub(full.len())
                        .ok_or(CodecError::Invalid(
                            "wots_c::consensus::Certificate",
                            "finalize full entry count exceeds signer count",
                        ))?;
                let compact = Vec::<CompactFinalizePayload<V, E>>::read_range(buf, ..=remaining)?;
                if compact.len() != remaining {
                    return Err(CodecError::Invalid(
                        "wots_c::consensus::Certificate",
                        "finalize total entry count differs from signer count",
                    ));
                }
                CertificatePayload::Finalize { full, compact }
            }
            _ => return Err(CodecError::InvalidEnum(tag)),
        };
        Ok(Self { signers, payload })
    }
}

#[cfg(feature = "arbitrary")]
impl<V: Variant, E: EpochConfig> arbitrary::Arbitrary<'_> for Certificate<V, E> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let signers = Signers::arbitrary(u)?;
        let count = signers.count();
        let payload = match u.int_in_range(0u8..=2u8)? {
            0 => {
                let mut entries = Vec::with_capacity(count);
                for _ in 0..count {
                    let mut path = Vec::with_capacity(E::SUBTREE_HEIGHT);
                    for _ in 0..E::SUBTREE_HEIGHT {
                        path.push(u.arbitrary()?);
                    }
                    entries.push(NotarizePayload {
                        signature: u.arbitrary()?,
                        path,
                        _epoch: PhantomData,
                    });
                }
                CertificatePayload::Notarize(entries)
            }
            1 => {
                let mut entries = Vec::with_capacity(count);
                for _ in 0..count {
                    let mut path = Vec::with_capacity(E::SUBTREE_HEIGHT);
                    for _ in 0..E::SUBTREE_HEIGHT {
                        path.push(u.arbitrary()?);
                    }
                    entries.push(NullifyPayload {
                        n_preimage: u.arbitrary()?,
                        h_f: u.arbitrary()?,
                        k_fin: u.arbitrary()?,
                        path,
                        _epoch: PhantomData,
                    });
                }
                CertificatePayload::Nullify(entries)
            }
            _ => {
                let full_count = if count == 0 {
                    0
                } else {
                    u.int_in_range(1..=count)?
                };
                let compact_count = count - full_count;
                let mut full = Vec::with_capacity(full_count);
                for _ in 0..full_count {
                    let mut path = Vec::with_capacity(E::SUBTREE_HEIGHT);
                    for _ in 0..E::SUBTREE_HEIGHT {
                        path.push(u.arbitrary()?);
                    }
                    full.push(FinalizePayload {
                        f_preimage: u.arbitrary()?,
                        h_n: u.arbitrary()?,
                        signature: u.arbitrary()?,
                        path,
                        _epoch: PhantomData,
                    });
                }
                let mut compact = Vec::with_capacity(compact_count);
                for _ in 0..compact_count {
                    let mut path = Vec::with_capacity(E::SUBTREE_HEIGHT);
                    for _ in 0..E::SUBTREE_HEIGHT {
                        path.push(u.arbitrary()?);
                    }
                    compact.push(CompactFinalizePayload {
                        f_preimage: u.arbitrary()?,
                        h_n: u.arbitrary()?,
                        k_fin: u.arbitrary()?,
                        path,
                        _epoch: PhantomData,
                    });
                }
                CertificatePayload::Finalize { full, compact }
            }
        };
        Ok(Self { signers, payload })
    }
}

// ============================================================================
// Generic Consensus Scheme
// ============================================================================

/// Generic consensus WOTS+C scheme over participant identity keys `P`, WOTS+C variant `V`,
/// epoch geometry `E`, and protocol namespace `N`.
#[derive(Clone, Debug)]
pub struct Generic<P: IdentityPublicKey, V: Variant, E: EpochConfig, N: Namespace> {
    /// Ordered map from participant identity keys to their registered epoch roots.
    pub participants: BiMap<P, EpochRoots<V, E>>,
    /// Local signer index and epoch tree, when signing is enabled.
    signer: Option<(Participant, Arc<SignerState<V, E>>)>,
    /// Precomputed protocol namespaces.
    pub namespace: N,
}

impl<P: IdentityPublicKey, V: Variant, E: EpochConfig, N: Namespace> Generic<P, V, E, N> {
    /// Creates a signing instance if `tree.roots()` matches a participant in `participants`.
    pub fn signer(
        namespace: &[u8],
        participants: BiMap<P, EpochRoots<V, E>>,
        tree: EpochTree<V, E>,
    ) -> Option<Self> {
        let roots = tree.roots();
        let idx = participants.values().iter().position(|r| r == &roots)?;
        Some(Self {
            participants,
            signer: Some((
                Participant::from_usize(idx),
                Arc::new(SignerState::new(tree)),
            )),
            namespace: N::derive(namespace),
        })
    }

    /// Creates a read-only verifier instance.
    pub fn verifier(namespace: &[u8], participants: BiMap<P, EpochRoots<V, E>>) -> Self {
        Self {
            participants,
            signer: None,
            namespace: N::derive(namespace),
        }
    }

    /// Returns the ordered set of participant identity keys.
    pub const fn participants(&self) -> &Set<P> {
        self.participants.keys()
    }

    /// Returns this instance's signer index, or `None` if it cannot sign.
    pub fn signer_index(&self) -> Option<Participant> {
        self.signer.as_ref().map(|(idx, _)| *idx)
    }

    /// Precomputes both `K_notarize(view)` and `K_fin(view)` tables for `view` in the
    /// signer's 2-view lookahead cache.
    pub fn prepare_view(&self, view: u64) {
        if let Some((_, ref state)) = self.signer {
            state.prepare_view(view);
        }
    }

    /// Signs a consensus `subject` and returns its attestation.
    pub fn sign<S>(&self, subject: impl ViewSubject<Namespace = N>) -> Option<Attestation<S>>
    where
        S: CertificateScheme<Signature = VoteSignature<V, E>>,
    {
        let (index, state) = self.signer.as_ref()?;
        let view = subject.view();
        let ns = subject.namespace(&self.namespace);
        let msg = subject.message();

        let vote = match subject.vote_kind() {
            VoteKind::Notarize => {
                let path = state.tree.merkle_path(view, false)?;
                let digest = hash_message_digest::<V::Suite>(ns, &msg);
                let signature = state.sign_wots(view, false, &digest)?;
                VoteSignature::Notarize(NotarizePayload {
                    signature,
                    path,
                    _epoch: PhantomData,
                })
            }
            VoteKind::Nullify => {
                // Ensure the tree's committed nullify namespace matches this scheme's namespace.
                if state.tree.nullify_namespace.as_slice()
                    != subject.nullify_namespace(&self.namespace)
                {
                    return None;
                }
                let path = state.tree.merkle_path(view, true)?;
                let n_preimage = state.tree.preimage(view, false);
                let f_preimage = state.tree.preimage(view, true);
                let h_f = hash_preimage::<V>(&state.tree.label, view, true, &f_preimage);
                let k_fin = state.tree.k_fin(view)?;
                VoteSignature::Nullify(NullifyPayload {
                    n_preimage,
                    h_f,
                    k_fin,
                    path,
                    _epoch: PhantomData,
                })
            }
            VoteKind::Finalize => {
                if state.tree.nullify_namespace.as_slice()
                    != subject.nullify_namespace(&self.namespace)
                {
                    return None;
                }
                let path = state.tree.merkle_path(view, true)?;
                let n_preimage = state.tree.preimage(view, false);
                let f_preimage = state.tree.preimage(view, true);
                let h_n = hash_preimage::<V>(&state.tree.label, view, false, &n_preimage);
                let digest = hash_message_digest::<V::Suite>(ns, &msg);
                let signature = state.sign_wots(view, true, &digest)?;
                VoteSignature::Finalize(FinalizePayload {
                    f_preimage,
                    h_n,
                    signature,
                    path,
                    _epoch: PhantomData,
                })
            }
        };

        Some(Attestation {
            signer: *index,
            signature: vote.into(),
        })
    }

    /// Verifies a single attestation against the signer's registered `EpochRoots`.
    pub fn verify_attestation<S>(
        &self,
        subject: impl ViewSubject<Namespace = N>,
        attestation: &Attestation<S>,
    ) -> bool
    where
        S: CertificateScheme<Signature = VoteSignature<V, E>>,
    {
        let Some(roots) = self.participants.value(attestation.signer.into()) else {
            return false;
        };
        let Some(vote) = attestation.signature.get() else {
            return false;
        };
        let view = subject.view();
        let Some(local) = view.checked_sub(roots.start_view) else {
            return false;
        };
        if local >= E::VIEWS as u64 {
            return false;
        }
        let nullify_ns = subject.nullify_namespace(&self.namespace);

        match (subject.vote_kind(), vote) {
            (VoteKind::Notarize, VoteSignature::Notarize(p)) => {
                let counter = local * 2;
                let ns = subject.namespace(&self.namespace);
                let msg = subject.message();
                let Some(k_not) = p
                    .signature
                    .recover_public_key(roots.label, counter, ns, &msg)
                else {
                    return false;
                };
                verify_merkle_path(roots, view, false, k_not.as_ref(), &p.path)
            }
            (VoteKind::Nullify, VoteSignature::Nullify(p)) => {
                let h_n = hash_preimage::<V>(&roots.label, view, false, &p.n_preimage);
                let leaf_b =
                    hash_leaf_b::<V>(&roots.label, nullify_ns, view, &h_n, &p.h_f, &p.k_fin);
                verify_merkle_path(roots, view, true, &leaf_b, &p.path)
            }
            (VoteKind::Finalize, VoteSignature::Finalize(p)) => {
                let counter = local * 2 + 1;
                let ns = subject.namespace(&self.namespace);
                let msg = subject.message();
                let Some(k_fin) = p
                    .signature
                    .recover_public_key(roots.label, counter, ns, &msg)
                else {
                    return false;
                };
                let h_f = hash_preimage::<V>(&roots.label, view, true, &p.f_preimage);
                let leaf_b = hash_leaf_b::<V>(&roots.label, nullify_ns, view, &p.h_n, &h_f, &k_fin);
                verify_merkle_path(roots, view, true, &leaf_b, &p.path)
            }
            _ => false,
        }
    }

    /// Batch-verifies attestations in a single cross-signature SIMD pass.
    pub fn verify_attestations<S, R, I>(
        &self,
        _rng: &mut R,
        subject: impl ViewSubject<Namespace = N>,
        attestations: I,
        _strategy: &impl Strategy,
    ) -> Verification<S>
    where
        S: CertificateScheme<Signature = VoteSignature<V, E>>,
        R: CryptoRng,
        I: IntoIterator<Item = Attestation<S>>,
    {
        let items: Vec<Attestation<S>> = attestations.into_iter().collect();
        if items.is_empty() {
            return Verification::new(Vec::new(), Vec::new());
        }

        let view = subject.view();
        let kind = subject.vote_kind();
        let ns = subject.namespace(&self.namespace);
        let msg = subject.message();
        let nullify_ns = subject.nullify_namespace(&self.namespace);

        // Nullify requires no WOTS+C verification, only fast leaf_B + Merkle path checks.
        if kind == VoteKind::Nullify {
            let mut verified = Vec::with_capacity(items.len());
            let mut invalid = BTreeSet::new();
            for att in items {
                let ok = self
                    .participants
                    .value(att.signer.into())
                    .zip(att.signature.get())
                    .is_some_and(|(roots, vote)| match vote {
                        VoteSignature::Nullify(p) => {
                            let h_n = hash_preimage::<V>(&roots.label, view, false, &p.n_preimage);
                            let leaf_b = hash_leaf_b::<V>(
                                &roots.label,
                                nullify_ns,
                                view,
                                &h_n,
                                &p.h_f,
                                &p.k_fin,
                            );
                            verify_merkle_path(roots, view, true, &leaf_b, &p.path)
                        }
                        _ => false,
                    });
                if ok {
                    verified.push(att);
                } else {
                    invalid.insert(att.signer);
                }
            }
            return Verification::new(verified, invalid.into_iter().collect());
        }

        // Collect all WOTS+C signatures into one cross-signature SIMD batch.
        let msg_digest = hash_message_digest::<V::Suite>(ns, &msg);
        let mut batch_indices = Vec::with_capacity(items.len());
        let mut batch_inputs = Vec::with_capacity(items.len());
        for (i, att) in items.iter().enumerate() {
            let Some(roots) = self.participants.value(att.signer.into()) else {
                continue;
            };
            let Some(local) = view.checked_sub(roots.start_view) else {
                continue;
            };
            if local >= E::VIEWS as u64 {
                continue;
            }
            let Some(vote) = att.signature.get() else {
                continue;
            };
            match (kind, vote) {
                (VoteKind::Notarize, VoteSignature::Notarize(p)) => {
                    batch_indices.push(i);
                    batch_inputs.push((roots.label, local * 2, msg_digest, &p.signature));
                }
                (VoteKind::Finalize, VoteSignature::Finalize(p)) => {
                    batch_indices.push(i);
                    batch_inputs.push((roots.label, local * 2 + 1, msg_digest, &p.signature));
                }
                _ => {}
            }
        }

        let recovered = recover_public_keys_batch_digests::<V>(&batch_inputs);
        let mut ok_flags = vec![false; items.len()];
        for (slot, &item_idx) in batch_indices.iter().enumerate() {
            let Some(ref pk) = recovered[slot] else {
                continue;
            };
            let att = &items[item_idx];
            let roots = self.participants.value(att.signer.into()).unwrap();
            let vote = att.signature.get().unwrap();
            ok_flags[item_idx] = match vote {
                VoteSignature::Notarize(p) => {
                    verify_merkle_path(roots, view, false, pk.as_ref(), &p.path)
                }
                VoteSignature::Finalize(p) => {
                    let h_f = hash_preimage::<V>(&roots.label, view, true, &p.f_preimage);
                    let leaf_b = hash_leaf_b::<V>(&roots.label, nullify_ns, view, &p.h_n, &h_f, pk);
                    verify_merkle_path(roots, view, true, &leaf_b, &p.path)
                }
                VoteSignature::Nullify(_) => false,
            };
        }

        let mut verified = Vec::with_capacity(items.len());
        let mut invalid = BTreeSet::new();
        for (att, ok) in items.into_iter().zip(ok_flags) {
            if ok {
                verified.push(att);
            } else {
                invalid.insert(att.signer);
            }
        }
        Verification::new(verified, invalid.into_iter().collect())
    }

    /// Assembles a candidate certificate without needing `subject` (finalize certificates keep
    /// all full entries; use [Self::assemble_compact] or [Self::optimistic_assemble] to emit
    /// `f + 1` full + `f` reveal-only finalize certificates).
    pub fn assemble<S, F, I>(
        &self,
        attestations: NonEmpty<I>,
    ) -> Result<Certificate<V, E>, AssemblyError>
    where
        S: CertificateScheme<Signature = VoteSignature<V, E>>,
        F: Faults,
        I: Iterator<Item = Attestation<S>>,
    {
        let mut entries: Vec<(Participant, VoteSignature<V, E>)> = Vec::new();
        let mut seen = BTreeSet::new();
        let mut expected_kind: Option<VoteKind> = None;

        for att in attestations {
            if self.participants.value(att.signer.into()).is_none() {
                return Err(AssemblyError::UnknownSigner(att.signer));
            }
            if !seen.insert(att.signer) {
                return Err(AssemblyError::DuplicateSigner(att.signer));
            }
            let Some(vote) = att.signature.get().cloned() else {
                return Err(AssemblyError::MalformedSignature(att.signer));
            };
            match expected_kind {
                None => expected_kind = Some(vote.kind()),
                Some(k) if k != vote.kind() => return Err(AssemblyError::RecoveryFailed),
                Some(_) => {}
            }
            entries.push((att.signer, vote));
        }

        let quorum = self.participants.quorum::<F>() as usize;
        if entries.len() < quorum {
            return Err(AssemblyError::InsufficientAttestations(
                quorum as u32,
                entries.len() as u32,
            ));
        }

        entries.sort_by_key(|(signer, _)| *signer);
        let signers = Signers::new(
            self.participants.len() as u32,
            entries.iter().map(|(s, _)| *s),
        )?;

        let payload = match expected_kind.expect("non-empty attestations") {
            VoteKind::Notarize => CertificatePayload::Notarize(
                entries
                    .into_iter()
                    .map(|(_, v)| match v {
                        VoteSignature::Notarize(p) => p,
                        _ => unreachable!(),
                    })
                    .collect(),
            ),
            VoteKind::Nullify => CertificatePayload::Nullify(
                entries
                    .into_iter()
                    .map(|(_, v)| match v {
                        VoteSignature::Nullify(p) => p,
                        _ => unreachable!(),
                    })
                    .collect(),
            ),
            VoteKind::Finalize => CertificatePayload::Finalize {
                full: entries
                    .into_iter()
                    .map(|(_, v)| match v {
                        VoteSignature::Finalize(p) => p,
                        _ => unreachable!(),
                    })
                    .collect(),
                compact: Vec::new(),
            },
        };

        Ok(Certificate { signers, payload })
    }

    /// Assembles a certificate for `subject`, compacting `Finalize` certificates to `f + 1`
    /// full WOTS+C entries plus `f` reveal-only entries (`23.7 KB` for 67/100 validators).
    pub fn assemble_compact<S, F, I>(
        &self,
        subject: impl ViewSubject<Namespace = N>,
        attestations: NonEmpty<I>,
    ) -> Result<Certificate<V, E>, AssemblyError>
    where
        S: CertificateScheme<Signature = VoteSignature<V, E>>,
        F: Faults,
        I: Iterator<Item = Attestation<S>>,
    {
        let mut cert = self.assemble::<S, F, _>(attestations)?;
        if let CertificatePayload::Finalize {
            ref mut full,
            ref mut compact,
        } = cert.payload
        {
            let total = full.len();
            let n_part = self.participants.len() as u32;
            let full_needed =
                ((F::max_faults(n_part) + 1).min(F::quorum(n_part)) as usize).min(total);
            if total > full_needed {
                let tail: Vec<FinalizePayload<V, E>> = full.drain(full_needed..).collect();
                let tail_signers: Vec<Participant> =
                    cert.signers.iter().skip(full_needed).collect();
                let view = subject.view();
                let ns = subject.namespace(&self.namespace);
                let msg = subject.message();
                let msg_digest = hash_message_digest::<V::Suite>(ns, &msg);

                let mut batch_inputs = Vec::with_capacity(tail.len());
                for (signer, p) in tail_signers.iter().zip(tail.iter()) {
                    let roots = self
                        .participants
                        .value((*signer).into())
                        .ok_or(AssemblyError::UnknownSigner(*signer))?;
                    let local = view
                        .checked_sub(roots.start_view)
                        .ok_or(AssemblyError::RecoveryFailed)?;
                    batch_inputs.push((roots.label, local * 2 + 1, msg_digest, &p.signature));
                }
                let recovered = recover_public_keys_batch_digests::<V>(&batch_inputs);
                for (p, k_fin_opt) in tail.into_iter().zip(recovered) {
                    let k_fin = k_fin_opt.ok_or(AssemblyError::RecoveryFailed)?;
                    compact.push(CompactFinalizePayload {
                        f_preimage: p.f_preimage,
                        h_n: p.h_n,
                        k_fin,
                        path: p.path,
                        _epoch: PhantomData,
                    });
                }
            }
        }
        Ok(cert)
    }

    /// Optimistically verifies `pending` in a SIMD batch and assembles a compact certificate.
    pub fn optimistic_assemble<'a, S, F, R, I, J>(
        &self,
        rng: &mut R,
        subject: impl ViewSubject<Namespace = N>,
        pending: I,
        verified: J,
        strategy: &impl Strategy,
    ) -> Result<Certificate<V, E>, Verification<S>>
    where
        S: CertificateScheme<Signature = VoteSignature<V, E>>,
        F: Faults,
        R: CryptoRng,
        I: IntoIterator<Item = Attestation<S>>,
        J: IntoIterator<Item = &'a Attestation<S>>,
    {
        let result = self.verify_attestations(rng, subject.clone(), pending, strategy);
        if !result.invalid.is_empty() {
            return Err(result);
        }
        let Some(all) = NonEmpty::try_new(
            result
                .verified
                .iter()
                .cloned()
                .chain(verified.into_iter().cloned()),
        ) else {
            return Err(result);
        };
        self.assemble_compact::<S, F, _>(subject, all)
            .map_err(|_| result)
    }

    /// Verifies a recovered certificate in a single cross-signature SIMD pass.
    pub fn verify_certificate<F: Faults>(
        &self,
        subject: impl ViewSubject<Namespace = N>,
        certificate: &Certificate<V, E>,
    ) -> bool {
        if certificate.signers.len() != self.participants.len() {
            return false;
        }
        let quorum = self.participants.quorum::<F>() as usize;
        if certificate.signers.count() < quorum {
            return false;
        }

        let view = subject.view();
        let ns = subject.namespace(&self.namespace);
        let msg = subject.message();
        let nullify_ns = subject.nullify_namespace(&self.namespace);
        let signers: Vec<Participant> = certificate.signers.iter().collect();

        match (subject.vote_kind(), &certificate.payload) {
            (VoteKind::Notarize, CertificatePayload::Notarize(entries)) => {
                if entries.len() != signers.len() {
                    return false;
                }
                let msg_digest = hash_message_digest::<V::Suite>(ns, &msg);
                let mut batch = Vec::with_capacity(entries.len());
                for (&signer, entry) in signers.iter().zip(entries.iter()) {
                    let Some(roots) = self.participants.value(signer.into()) else {
                        return false;
                    };
                    let Some(local) = view.checked_sub(roots.start_view) else {
                        return false;
                    };
                    if local >= E::VIEWS as u64 {
                        return false;
                    }
                    batch.push((roots.label, local * 2, msg_digest, &entry.signature));
                }
                let recovered = recover_public_keys_batch_digests::<V>(&batch);
                for ((&signer, entry), pk_opt) in signers.iter().zip(entries.iter()).zip(recovered)
                {
                    let Some(pk) = pk_opt else {
                        return false;
                    };
                    let roots = self.participants.value(signer.into()).unwrap();
                    if !verify_merkle_path(roots, view, false, pk.as_ref(), &entry.path) {
                        return false;
                    }
                }
                true
            }
            (VoteKind::Nullify, CertificatePayload::Nullify(entries)) => {
                if entries.len() != signers.len() {
                    return false;
                }
                for (&signer, entry) in signers.iter().zip(entries.iter()) {
                    let Some(roots) = self.participants.value(signer.into()) else {
                        return false;
                    };
                    let h_n = hash_preimage::<V>(&roots.label, view, false, &entry.n_preimage);
                    let leaf_b = hash_leaf_b::<V>(
                        &roots.label,
                        nullify_ns,
                        view,
                        &h_n,
                        &entry.h_f,
                        &entry.k_fin,
                    );
                    if !verify_merkle_path(roots, view, true, &leaf_b, &entry.path) {
                        return false;
                    }
                }
                true
            }
            (VoteKind::Finalize, CertificatePayload::Finalize { full, compact }) => {
                if full.len() + compact.len() != signers.len() {
                    return false;
                }
                let n_part = self.participants.len() as u32;
                let min_full = (F::max_faults(n_part) + 1).min(F::quorum(n_part)) as usize;
                if full.len() < min_full {
                    return false;
                }
                let msg_digest = hash_message_digest::<V::Suite>(ns, &msg);
                let mut batch = Vec::with_capacity(full.len());
                for (&signer, entry) in signers[..full.len()].iter().zip(full.iter()) {
                    let Some(roots) = self.participants.value(signer.into()) else {
                        return false;
                    };
                    let Some(local) = view.checked_sub(roots.start_view) else {
                        return false;
                    };
                    if local >= E::VIEWS as u64 {
                        return false;
                    }
                    batch.push((roots.label, local * 2 + 1, msg_digest, &entry.signature));
                }
                let recovered = recover_public_keys_batch_digests::<V>(&batch);
                for ((&signer, entry), pk_opt) in
                    signers[..full.len()].iter().zip(full.iter()).zip(recovered)
                {
                    let Some(k_fin) = pk_opt else {
                        return false;
                    };
                    let roots = self.participants.value(signer.into()).unwrap();
                    let h_f = hash_preimage::<V>(&roots.label, view, true, &entry.f_preimage);
                    let leaf_b =
                        hash_leaf_b::<V>(&roots.label, nullify_ns, view, &entry.h_n, &h_f, &k_fin);
                    if !verify_merkle_path(roots, view, true, &leaf_b, &entry.path) {
                        return false;
                    }
                }
                for (&signer, entry) in signers[full.len()..].iter().zip(compact.iter()) {
                    let Some(roots) = self.participants.value(signer.into()) else {
                        return false;
                    };
                    let h_f = hash_preimage::<V>(&roots.label, view, true, &entry.f_preimage);
                    let leaf_b = hash_leaf_b::<V>(
                        &roots.label,
                        nullify_ns,
                        view,
                        &entry.h_n,
                        &h_f,
                        &entry.k_fin,
                    );
                    if !verify_merkle_path(roots, view, true, &leaf_b, &entry.path) {
                        return false;
                    }
                }
                true
            }
            _ => false,
        }
    }

    /// Returns whether signatures are individually attributable.
    pub const fn is_attributable() -> bool {
        true
    }

    /// Returns whether this scheme benefits from cross-signature SIMD batch verification.
    pub const fn is_batchable() -> bool {
        true
    }

    /// Returns an upper bound on the encoded size of a certificate for at most `participants`
    /// participants.
    pub fn max_certificate_size(participants: u32) -> usize {
        commonware_utils::bitmap::BitMap::<1>::max_encode_size(u64::from(participants))
            + 1
            + max_items_size(participants as usize, FinalizePayload::<V, E>::SIZE)
            + UInt(participants).encode_size()
    }

    /// Encoding configuration for bounded-size certificate decoding on network payloads.
    pub const fn certificate_codec_config(&self) -> usize {
        self.participants.len()
    }

    /// Unbounded certificate codec configuration for trusted local storage only.
    pub const fn certificate_codec_config_unbounded() -> usize {
        u32::MAX as usize
    }
}

/// Generates a protocol-specific consensus WOTS+C signing scheme wrapper named `Scheme`.
#[macro_export]
macro_rules! impl_certificate_wots_c {
    ($subject:ty, $namespace:ty, $faults:ty) => {
        /// Consensus WOTS+C signing scheme.
        #[derive(Clone, Debug)]
        pub struct Scheme<
            P: commonware_cryptography::PublicKey,
            V: $crate::Variant = $crate::WotsCBlake3W256,
            E: $crate::consensus::EpochConfig = $crate::consensus::Epoch2p16Roots64,
        > {
            generic: $crate::consensus::Generic<P, V, E, $namespace>,
        }

        impl<
            P: commonware_cryptography::PublicKey,
            V: $crate::Variant,
            E: $crate::consensus::EpochConfig,
        > Scheme<P, V, E>
        {
            /// Creates a signing scheme if `tree` matches a registered participant.
            pub fn signer(
                namespace: &[u8],
                participants: commonware_utils::ordered::BiMap<
                    P,
                    $crate::consensus::EpochRoots<V, E>,
                >,
                tree: $crate::consensus::EpochTree<V, E>,
            ) -> Option<Self> {
                Some(Self {
                    generic: $crate::consensus::Generic::signer(namespace, participants, tree)?,
                })
            }

            /// Creates a read-only verifier scheme.
            pub fn verifier(
                namespace: &[u8],
                participants: commonware_utils::ordered::BiMap<
                    P,
                    $crate::consensus::EpochRoots<V, E>,
                >,
            ) -> Self {
                Self {
                    generic: $crate::consensus::Generic::verifier(namespace, participants),
                }
            }

            /// Precomputes both `K_notarize(view)` and `K_fin(view)` tables for `view` into
            /// the signer's lookahead cache.
            pub fn prepare_view(&self, view: u64) {
                self.generic.prepare_view(view);
            }

            /// Assembles a self-contained compact certificate for `subject`.
            pub fn assemble_compact<'a, D: commonware_cryptography::Digest, I>(
                &self,
                subject: $subject,
                attestations: commonware_utils::iter::NonEmpty<I>,
            ) -> Result<
                $crate::consensus::Certificate<V, E>,
                commonware_cryptography::certificate::AssemblyError,
            >
            where
                I: Iterator<Item = commonware_cryptography::certificate::Attestation<Self>>,
            {
                self.generic
                    .assemble_compact::<Self, $faults, _>(subject, attestations)
            }
        }

        impl<
            P: commonware_cryptography::PublicKey,
            V: $crate::Variant,
            E: $crate::consensus::EpochConfig,
        > commonware_cryptography::certificate::Verifier for Scheme<P, V, E>
        {
            type Subject<'a, D: commonware_cryptography::Digest> = $subject;
            type Faults = $faults;
            type PublicKey = P;
            type Certificate = $crate::consensus::Certificate<V, E>;

            fn verify_certificate<R, D>(
                &self,
                _rng: &mut R,
                subject: Self::Subject<'_, D>,
                certificate: &Self::Certificate,
                _strategy: &impl commonware_parallel::Strategy,
            ) -> bool
            where
                R: rand_core::CryptoRng,
                D: commonware_cryptography::Digest,
            {
                self.generic.verify_certificate::<$faults>(subject, certificate)
            }

            fn is_batchable() -> bool {
                $crate::consensus::Generic::<P, V, E, $namespace>::is_batchable()
            }

            fn max_certificate_size(participants: u32) -> usize {
                $crate::consensus::Generic::<P, V, E, $namespace>::max_certificate_size(
                    participants,
                )
            }

            fn certificate_codec_config(&self) -> usize {
                self.generic.certificate_codec_config()
            }

            fn certificate_codec_config_unbounded() -> usize {
                $crate::consensus::Generic::<P, V, E, $namespace>::certificate_codec_config_unbounded()
            }
        }

        impl<
            P: commonware_cryptography::PublicKey,
            V: $crate::Variant,
            E: $crate::consensus::EpochConfig,
        > commonware_cryptography::certificate::Scheme for Scheme<P, V, E>
        {
            type Signature = $crate::consensus::VoteSignature<V, E>;

            fn me(&self) -> Option<commonware_cryptography::certificate::Membership> {
                self.generic
                    .signer_index()
                    .map(commonware_cryptography::certificate::Membership::Signer)
            }

            fn participants(&self) -> &commonware_utils::ordered::Set<Self::PublicKey> {
                self.generic.participants()
            }

            fn sign<D: commonware_cryptography::Digest>(
                &self,
                subject: Self::Subject<'_, D>,
            ) -> Option<commonware_cryptography::certificate::Attestation<Self>> {
                self.generic.sign::<Self>(subject)
            }

            fn verify_attestation<R, D>(
                &self,
                _rng: &mut R,
                subject: Self::Subject<'_, D>,
                attestation: &commonware_cryptography::certificate::Attestation<Self>,
                _strategy: &impl commonware_parallel::Strategy,
            ) -> bool
            where
                R: rand_core::CryptoRng,
                D: commonware_cryptography::Digest,
            {
                self.generic.verify_attestation::<Self>(subject, attestation)
            }

            fn verify_attestations<R, D, I>(
                &self,
                rng: &mut R,
                subject: Self::Subject<'_, D>,
                attestations: I,
                strategy: &impl commonware_parallel::Strategy,
            ) -> commonware_cryptography::certificate::Verification<Self>
            where
                R: rand_core::CryptoRng,
                D: commonware_cryptography::Digest,
                I: IntoIterator<Item = commonware_cryptography::certificate::Attestation<Self>>,
                I::IntoIter: Send,
            {
                self.generic
                    .verify_attestations::<Self, _, _>(rng, subject, attestations, strategy)
            }

            fn optimistic_assemble<'a, R, D, I, J>(
                &self,
                rng: &mut R,
                subject: Self::Subject<'_, D>,
                pending: I,
                verified: J,
                strategy: &impl commonware_parallel::Strategy,
            ) -> Result<
                Self::Certificate,
                commonware_cryptography::certificate::Verification<Self>,
            >
            where
                R: rand_core::CryptoRng,
                D: commonware_cryptography::Digest,
                I: IntoIterator<Item = commonware_cryptography::certificate::Attestation<Self>>,
                I::IntoIter: ExactSizeIterator + Send,
                J: IntoIterator<Item = &'a commonware_cryptography::certificate::Attestation<Self>>,
                J::IntoIter: Send,
            {
                self.generic.optimistic_assemble::<Self, $faults, _, _, _>(
                    rng, subject, pending, verified, strategy,
                )
            }

            fn assemble<I>(
                &self,
                attestations: commonware_utils::iter::NonEmpty<I>,
                _strategy: &impl commonware_parallel::Strategy,
            ) -> Result<Self::Certificate, commonware_cryptography::certificate::AssemblyError>
            where
                I: Iterator<Item = commonware_cryptography::certificate::Attestation<Self>> + Send,
            {
                self.generic.assemble::<Self, $faults, _>(attestations)
            }

            fn is_attributable() -> bool {
                $crate::consensus::Generic::<P, V, E, $namespace>::is_attributable()
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{WotsCBlake3W16, WotsCBlake3W256, WotsCSha3W16, WotsCSha256W256};
    use bytes::Bytes;
    use commonware_codec::Decode as _;
    use commonware_cryptography::{
        Digest, certificate::Verifier as _, ed25519, sha256::Digest as Sha256Digest,
    };
    use commonware_cryptography_slh_dsa::{PrivateKey as SlhKey, SlhDsaBlake3_128f};
    use commonware_math::algebra::Random as _;
    use commonware_parallel::Sequential;
    use commonware_utils::{N3f1, TestRng, non_empty};
    use rand_core::Rng as _;
    use rstest::rstest;

    #[derive(Clone, Debug)]
    pub struct TestNs {
        notarize: Vec<u8>,
        nullify: Vec<u8>,
        finalize: Vec<u8>,
    }

    impl Namespace for TestNs {
        fn derive(namespace: &[u8]) -> Self {
            Self {
                notarize: [namespace, b"_NOT"].concat(),
                nullify: [namespace, b"_NUL"].concat(),
                finalize: [namespace, b"_FIN"].concat(),
            }
        }
    }

    #[derive(Clone, Debug)]
    pub struct TestSubject<'a, D: Digest> {
        view: u64,
        kind: VoteKind,
        digest: &'a D,
    }

    impl<D: Digest> Subject for TestSubject<'_, D> {
        type Namespace = TestNs;

        fn namespace<'a>(&self, derived: &'a Self::Namespace) -> &'a [u8] {
            match self.kind {
                VoteKind::Notarize => &derived.notarize,
                VoteKind::Nullify => &derived.nullify,
                VoteKind::Finalize => &derived.finalize,
            }
        }

        fn message(&self) -> Bytes {
            let mut out = self.view.to_le_bytes().to_vec();
            if self.kind != VoteKind::Nullify {
                out.extend_from_slice(self.digest.as_ref());
            }
            Bytes::from(out)
        }
    }

    impl<D: Digest> ViewSubject for TestSubject<'_, D> {
        fn view(&self) -> u64 {
            self.view
        }

        fn vote_kind(&self) -> VoteKind {
            self.kind
        }

        fn nullify_namespace<'a>(&self, derived: &'a Self::Namespace) -> &'a [u8] {
            &derived.nullify
        }
    }

    impl_certificate_wots_c!(TestSubject<'a, D>, TestNs, N3f1);

    type TestCommittee<V, E> = (
        Vec<Scheme<ed25519::PublicKey, V, E>>,
        Scheme<ed25519::PublicKey, V, E>,
    );

    fn build_committee<V: Variant, E: EpochConfig>(
        n: usize,
        ns: &[u8],
        start_view: u64,
    ) -> TestCommittee<V, E> {
        let mut rng = TestRng::new(42);
        let derived = TestNs::derive(ns);
        let mut pairs = Vec::with_capacity(n);
        let mut trees = Vec::with_capacity(n);
        for _ in 0..n {
            let id = ed25519::PrivateKey::random(&mut rng).public_key();
            let mut seed = [0u8; SEED_LEN];
            let mut label = [0u8; crate::scheme::LABEL_LEN];
            rng.fill_bytes(&mut seed);
            rng.fill_bytes(&mut label);
            let tree = EpochTree::<V, E>::build(seed, label, start_view, derived.nullify.clone());
            pairs.push((id, tree.roots()));
            trees.push(tree);
        }
        let participants = BiMap::try_from(pairs).unwrap();
        let schemes = trees
            .into_iter()
            .map(|t| Scheme::signer(ns, participants.clone(), t).unwrap())
            .collect();
        let verifier = Scheme::verifier(ns, participants);
        (schemes, verifier)
    }

    #[rstest]
    #[case::blake3_w256(PhantomData::<WotsCBlake3W256>)]
    #[case::blake3_w16(PhantomData::<WotsCBlake3W16>)]
    #[case::sha256_w256(PhantomData::<WotsCSha256W256>)]
    #[case::sha3_w16(PhantomData::<WotsCSha3W16>)]
    fn consensus_notarize_nullify_finalize_and_compact_cert<V: Variant>(
        #[case] _v: PhantomData<V>,
    ) {
        let mut rng = TestRng::new(7);
        let ns = b"test-consensus";
        let (schemes, verifier) = build_committee::<V, Epoch2p4Roots2>(7, ns, 100);
        let digest = Sha256Digest::random(&mut rng);

        // Precompute lookahead tables for view 105 (spans into subtree 0) and view 112 (subtree 1).
        for s in &schemes {
            s.prepare_view(105);
            s.prepare_view(112);
        }

        for view in [105u64, 112u64] {
            for kind in [VoteKind::Notarize, VoteKind::Nullify, VoteKind::Finalize] {
                let subj = TestSubject {
                    view,
                    kind,
                    digest: &digest,
                };
                let atts: Vec<_> = schemes[..5]
                    .iter()
                    .map(|s| s.sign(subj.clone()).unwrap())
                    .collect();

                // Individual & batch attestation verification
                for att in &atts {
                    assert!(verifier.verify_attestation(&mut rng, subj.clone(), att, &Sequential));
                }
                let batch =
                    verifier.verify_attestations(&mut rng, subj.clone(), atts.clone(), &Sequential);
                assert_eq!(batch.verified.len(), 5);
                assert!(batch.invalid.is_empty());

                // Optimistic assembly compacts Finalize into f+1=3 full + 2 compact entries.
                let cert = verifier
                    .optimistic_assemble(&mut rng, subj.clone(), atts, [], &Sequential)
                    .ok()
                    .expect("optimistic_assemble should succeed");
                if kind == VoteKind::Finalize {
                    match &cert.payload {
                        CertificatePayload::Finalize { full, compact } => {
                            assert_eq!(full.len(), 3);
                            assert_eq!(compact.len(), 2);
                        }
                        _ => panic!("expected Finalize certificate"),
                    }
                }

                // Codec round-trip & certificate verification
                let encoded = cert.encode();
                let decoded = Certificate::<V, Epoch2p4Roots2>::decode_cfg(
                    encoded,
                    &verifier.certificate_codec_config(),
                )
                .unwrap();
                assert_eq!(decoded, cert);
                assert!(verifier.verify_certificate(&mut rng, subj.clone(), &decoded, &Sequential));

                // Wrong digest fails for Notarize & Finalize; wrong view fails for all three.
                let other_digest = Sha256Digest::random(&mut rng);
                if kind != VoteKind::Nullify {
                    let wrong_d = TestSubject {
                        view,
                        kind,
                        digest: &other_digest,
                    };
                    assert!(!verifier.verify_certificate(&mut rng, wrong_d, &decoded, &Sequential));
                }
                let wrong_v = TestSubject {
                    view: view + 1,
                    kind,
                    digest: &digest,
                };
                assert!(!verifier.verify_certificate(&mut rng, wrong_v, &decoded, &Sequential));
            }
        }

        // Cross-namespace rejection for all three vote kinds (including Nullify!).
        let wrong_ns_verifier = Scheme::<ed25519::PublicKey, V, Epoch2p4Roots2>::verifier(
            b"other-namespace",
            verifier.generic.participants.clone(),
        );
        for kind in [VoteKind::Notarize, VoteKind::Nullify, VoteKind::Finalize] {
            let subj = TestSubject {
                view: 105,
                kind,
                digest: &digest,
            };
            let att = schemes[0].sign(subj.clone()).unwrap();
            assert!(!wrong_ns_verifier.verify_attestation(&mut rng, subj, &att, &Sequential));
        }

        // Out-of-range view returns None on sign.
        let oob = TestSubject {
            view: 116,
            kind: VoteKind::Notarize,
            digest: &digest,
        };
        assert!(schemes[0].sign(oob).is_none());
    }

    #[test]
    fn epoch_registration_with_slh_dsa_blake3() {
        let mut rng = TestRng::new(99);
        let id_sk = SlhKey::<SlhDsaBlake3_128f>::random(&mut rng);
        let id_pk = id_sk.public_key();
        let tree = EpochTree::<WotsCBlake3W256, Epoch2p4Roots2>::build(
            [0x55; SEED_LEN],
            [0x66; crate::scheme::LABEL_LEN],
            0,
            b"reg-ns_NUL".to_vec(),
        );
        let reg = EpochRegistration::sign(&id_sk, b"epoch-reg", 7, tree.roots());
        let encoded = reg.encode();
        let decoded = EpochRegistration::<
            commonware_cryptography_slh_dsa::PublicKey<SlhDsaBlake3_128f>,
            WotsCBlake3W256,
            Epoch2p4Roots2,
        >::decode(encoded)
        .unwrap();
        assert_eq!(decoded, reg);
        assert!(decoded.verify(&id_pk, b"epoch-reg"));
        assert!(!decoded.verify(&id_pk, b"wrong-ns"));
    }

    #[test]
    fn exact_production_wire_sizes() {
        // Verify exact #6022 sizes for W256 (N=16, sig=272 B) + Epoch2p16Roots64 (H=11, 176 B path):
        assert_eq!(
            NotarizePayload::<WotsCBlake3W256, Epoch2p16Roots64>::SIZE,
            448
        );
        assert_eq!(
            NullifyPayload::<WotsCBlake3W256, Epoch2p16Roots64>::SIZE,
            224
        );
        assert_eq!(
            FinalizePayload::<WotsCBlake3W256, Epoch2p16Roots64>::SIZE,
            480
        );
        assert_eq!(
            CompactFinalizePayload::<WotsCBlake3W256, Epoch2p16Roots64>::SIZE,
            224
        );
        assert_eq!(
            VoteSignature::<WotsCBlake3W256, Epoch2p16Roots64>::SIZE,
            481
        );

        // 100 validators (f=33, quorum=67): 34 full + 33 compact finalize = 23,712 B.
        assert_eq!(
            34 * FinalizePayload::<WotsCBlake3W256, Epoch2p16Roots64>::SIZE
                + 33 * CompactFinalizePayload::<WotsCBlake3W256, Epoch2p16Roots64>::SIZE,
            23_712
        );
    }

    #[test]
    fn assemble_without_subject_and_reject_mixed_kinds() {
        let mut rng = TestRng::new(13);
        let (schemes, verifier) = build_committee::<WotsCBlake3W16, Epoch2p4Roots2>(4, b"ns", 0);
        let d = Sha256Digest::random(&mut rng);
        let s_not = TestSubject {
            view: 3,
            kind: VoteKind::Notarize,
            digest: &d,
        };
        let s_nul = TestSubject {
            view: 3,
            kind: VoteKind::Nullify,
            digest: &d,
        };
        let a0 = schemes[0].sign(s_not.clone()).unwrap();
        let a1 = schemes[1].sign(s_not.clone()).unwrap();
        let a2_nul = schemes[2].sign(s_nul).unwrap();
        assert_eq!(
            verifier.assemble(non_empty![a0.clone(), a1.clone(), a2_nul], &Sequential),
            Err(AssemblyError::RecoveryFailed)
        );
        let a2 = schemes[2].sign(s_not.clone()).unwrap();
        let cert = verifier
            .assemble(non_empty![a0.clone(), a1.clone(), a2.clone()], &Sequential)
            .unwrap();
        assert!(verifier.verify_certificate(&mut rng, s_not.clone(), &cert, &Sequential));
        let compact = verifier
            .assemble_compact(s_not.clone(), non_empty![a0, a1, a2])
            .unwrap();
        assert!(verifier.verify_certificate(&mut rng, s_not, &compact, &Sequential));
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<VoteSignature<WotsCBlake3W256, Epoch2p16Roots64>> => 64,
            CodecConformance<Certificate<WotsCBlake3W256, Epoch2p4Roots2>> => 64,
            CodecConformance<VoteSignature<WotsCBlake3W16, Epoch2p6Roots4>> => 64,
            CodecConformance<Certificate<WotsCBlake3W16, Epoch2p4Roots2>> => 64,
        }
    }
}
