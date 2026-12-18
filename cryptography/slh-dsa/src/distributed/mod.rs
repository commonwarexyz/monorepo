//! SLH-DSA with distributed verification.
//!
//! An SLH-DSA signature `(R, tau_0, ..., tau_d)` holds a FORS signature `tau_0` and one XMSS
//! signature `tau_j` per hypertree layer, from the bottom (`j = 1`) to the top (`j = d`).
//! Ordinary verification recovers the FORS public key `r_0` from `tau_0` and then each layer's
//! root `r_j` from `tau_j` on `r_{j-1}`, accepting if `r_d` is the root in the public key.
//!
//! [split] runs ordinary verification once and publishes the [Header] `(R, r_0, ..., r_{d-1})`.
//! Every check then has a known input and output, so a verifier can check any part on its own.
//! An [Assignment] gives each part to `n - t + 1` of the `n` verifiers. Only `t - 1` verifiers
//! miss a part, so any `t` verifiers that accept under the same header together check every part,
//! and one accepted copy of each part forms an ordinary signature on the message.
//!
//! Key generation and signing are unchanged.
//!
//! ```text
//!   header      R      r_0         r_1               r_{d-1}      PK.root
//!                       |           |                   |           |
//!   part      tau_0 -> FORS    tau_1 -> XMSS_1  ...  tau_d -> XMSS_d
//!   holders     A_0                A_1                  A_d         (|A_j| = n - t + 1)
//! ```
//!
//! # Example
//! ```rust
//! # #[cfg(not(any(
//! #     commonware_stability_BETA,
//! #     commonware_stability_GAMMA,
//! #     commonware_stability_DELTA,
//! #     commonware_stability_EPSILON,
//! #     commonware_stability_RESERVED
//! # )))] // ALPHA
//! # {
//! use commonware_cryptography::Signer as _;
//! use commonware_cryptography_slh_dsa::{
//!     PrivateKey, SlhDsaSha2_128f,
//!     distributed::{self, Assignment},
//! };
//! use commonware_math::algebra::Random;
//! use commonware_utils::test_rng;
//!
//! let signer = PrivateKey::<SlhDsaSha2_128f>::random(&mut test_rng());
//! let public_key = signer.public_key();
//! let signature = signer.sign(b"demo", b"hello");
//!
//! // 16 verifiers, any 11 of which must accept.
//! let assignment = Assignment::<SlhDsaSha2_128f>::by_size(16, 11).unwrap();
//! let (header, components) =
//!     distributed::split(&public_key, b"demo", b"hello", &signature, &assignment).unwrap();
//! for (i, component) in components.iter().enumerate() {
//!     assert!(distributed::verify(
//!         &public_key, b"demo", b"hello", &assignment, i, &header, component
//!     ));
//! }
//! # }
//! ```

#[cfg(test)]
mod tests;

use crate::{
    scheme::{PublicKey, Signature, Variant},
    slh_dsa::{self, MAX_D, MAX_N, hashes::HashSuite},
};
#[cfg(not(feature = "std"))]
use alloc::{boxed::Box, vec, vec::Vec};
use bytes::BufMut;
use commonware_codec::{Buf, Error as CodecError, FixedSize, Read, Write};
use commonware_formatting::Hex;
use commonware_utils::union_unique;
use core::{
    fmt::{Debug, Display},
    marker::PhantomData,
};

/// Pure SLH-DSA framing of the empty context: `0x00 || len(ctx)`.
const PURE_PREFIX: [u8; 2] = [0, 0];

/// Public sets `A_0, ..., A_d` of `n - t + 1` verifiers each, for `n` verifiers of which any `t`
/// must accept. Part `0` is the FORS signature and part `j >= 1` the XMSS signature at layer `j`.
/// Verifiers are numbered `0..n`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assignment<V: Variant> {
    n: usize,
    t: usize,
    /// `holders[j]` is `A_j`, ascending.
    holders: Vec<Vec<usize>>,
    /// `parts[i]` is `{ j : i in A_j }`, ascending.
    parts: Vec<Vec<usize>>,
    _variant: PhantomData<V>,
}

impl<V: Variant> Assignment<V> {
    /// Number of parts `d + 1` of a signature.
    pub const PARTS: usize = V::SPEC.d + 1;

    /// Length of part `j` in bytes.
    pub const fn part_len(j: usize) -> usize {
        if j == 0 { V::SPEC.fors_len() } else { V::SPEC.xmss_len() }
    }

    /// Builds an assignment from the holder sets `A_0, ..., A_d`. Returns `None` unless
    /// `1 <= t <= n` and every set has exactly `n - t + 1` distinct verifiers below `n`.
    pub fn new(n: usize, t: usize, holders: Vec<Vec<usize>>) -> Option<Self> {
        if t == 0 || t > n || holders.len() != Self::PARTS {
            return None;
        }
        let mut parts = vec![Vec::new(); n];
        let mut sorted = Vec::with_capacity(holders.len());
        for (j, mut set) in holders.into_iter().enumerate() {
            set.sort_unstable();
            set.dedup();
            if set.len() != n - t + 1 || set.iter().any(|&i| i >= n) {
                return None;
            }
            for &i in &set {
                parts[i].push(j);
            }
            sorted.push(set);
        }
        Some(Self {
            n,
            t,
            holders: sorted,
            parts,
            _variant: PhantomData,
        })
    }

    /// Gives part `j` to the `n - t + 1` consecutive verifiers starting at `j * (n - t + 1)`,
    /// wrapping around.
    pub fn cyclic(n: usize, t: usize) -> Option<Self> {
        if t == 0 || t > n {
            return None;
        }
        let c = n - t + 1;
        let holders = (0..Self::PARTS)
            .map(|j| (0..c).map(|x| (j * c + x) % n).collect())
            .collect();
        Self::new(n, t, holders)
    }

    /// Takes the parts in decreasing `weight` (ties by index) and gives each to the `n - t + 1`
    /// verifiers with the smallest total weight so far (ties by index).
    pub fn balanced(n: usize, t: usize, weight: impl Fn(usize) -> u64) -> Option<Self> {
        if t == 0 || t > n {
            return None;
        }
        let mut order: Vec<usize> = (0..Self::PARTS).collect();
        order.sort_by_key(|&j| (core::cmp::Reverse(weight(j)), j));
        let mut load = vec![0u64; n];
        let mut holders = vec![Vec::new(); Self::PARTS];
        let mut by_load: Vec<usize> = (0..n).collect();
        for j in order {
            by_load.sort_by_key(|&i| (load[i], i));
            let set = by_load[..n - t + 1].to_vec();
            for &i in &set {
                load[i] += weight(j);
            }
            holders[j] = set;
        }
        Self::new(n, t, holders)
    }

    /// [Self::balanced] by part length, minimizing the largest component.
    pub fn by_size(n: usize, t: usize) -> Option<Self> {
        Self::balanced(n, t, |j| Self::part_len(j) as u64)
    }

    /// Number of verifiers.
    pub const fn n(&self) -> usize {
        self.n
    }

    /// Number of accepting verifiers that certify a signature.
    pub const fn t(&self) -> usize {
        self.t
    }

    /// The verifiers that hold part `j`, ascending.
    pub fn holders(&self, j: usize) -> &[usize] {
        &self.holders[j]
    }

    /// The parts that verifier `i` checks, ascending.
    pub fn parts(&self, i: usize) -> &[usize] {
        &self.parts[i]
    }

    /// Length of verifier `i`'s component in bytes.
    pub fn component_len(&self, i: usize) -> usize {
        self.parts[i].iter().map(|&j| Self::part_len(j)).sum()
    }
}

/// Common header `R || r_0 || ... || r_{d-1}` delivered to every verifier (`(d + 1) * n` bytes).
#[derive(Clone, Eq, PartialEq, Hash)]
pub struct Header<V: Variant> {
    raw: Box<[u8]>,
    _variant: PhantomData<V>,
}

impl<V: Variant> Header<V> {
    /// `R`.
    fn randomizer(&self) -> &[u8] {
        &self.raw[..V::SPEC.n]
    }

    /// `r_j` for `0 <= j < d`.
    fn root(&self, j: usize) -> &[u8] {
        let n = V::SPEC.n;
        &self.raw[(j + 1) * n..(j + 2) * n]
    }
}

impl<V: Variant> FixedSize for Header<V> {
    const SIZE: usize = (V::SPEC.d + 1) * V::SPEC.n;
}

impl<V: Variant> Write for Header<V> {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&self.raw);
    }
}

impl<V: Variant> Read for Header<V> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        if buf.remaining() < Self::SIZE {
            return Err(CodecError::EndOfBuffer);
        }
        let mut raw = vec![0u8; Self::SIZE].into_boxed_slice();
        buf.copy_to_slice(&mut raw);
        Ok(Self {
            raw,
            _variant: PhantomData,
        })
    }
}

#[cfg(feature = "arbitrary")]
impl<V: Variant> arbitrary::Arbitrary<'_> for Header<V> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let mut raw = vec![0u8; Self::SIZE].into_boxed_slice();
        u.fill_buffer(&mut raw)?;
        Ok(Self {
            raw,
            _variant: PhantomData,
        })
    }
}

impl<V: Variant> AsRef<[u8]> for Header<V> {
    fn as_ref(&self) -> &[u8] {
        &self.raw
    }
}

impl<V: Variant> Debug for Header<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.raw))
    }
}

impl<V: Variant> Display for Header<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.raw))
    }
}

/// Runs ordinary verification of `signature` on `(namespace, msg)` once and splits it into the
/// [Header] and one component per verifier: the concatenation of its parts in ascending order.
///
/// Returns `None` if the signature does not verify.
pub fn split<V: Variant>(
    public_key: &PublicKey<V>,
    namespace: &[u8],
    msg: &[u8],
    signature: &Signature<V>,
    assignment: &Assignment<V>,
) -> Option<(Header<V>, Vec<Vec<u8>>)> {
    let spec = V::SPEC;
    let n = spec.n;
    let (pk_seed, pk_root) = public_key.as_ref().split_at(n);
    let sig = signature.as_ref();

    // Keep the roots that ordinary verification recovers.
    let mut roots = [[0u8; MAX_N]; MAX_D + 1];
    let message = union_unique(namespace, msg);
    if !slh_dsa::trace_internal::<V::Suite>(
        pk_seed,
        pk_root,
        &PURE_PREFIX,
        &message,
        sig,
        &spec,
        &mut roots,
    ) || roots[spec.d][..n] != pk_root[..n]
    {
        return None;
    }

    let mut raw = vec![0u8; Header::<V>::SIZE].into_boxed_slice();
    raw[..n].copy_from_slice(&sig[..n]);
    for (dst, root) in raw[n..].chunks_mut(n).zip(&roots[..spec.d]) {
        dst.copy_from_slice(&root[..n]);
    }
    let header = Header {
        raw,
        _variant: PhantomData,
    };

    let components = (0..assignment.n)
        .map(|i| {
            let mut component = Vec::with_capacity(assignment.component_len(i));
            for &j in assignment.parts(i) {
                component.extend_from_slice(&sig[spec.part_range(j)]);
            }
            component
        })
        .collect();
    Some((header, components))
}

/// Checks verifier `i`'s `component` under `header`: each part it holds must lead from its input
/// to its output, where the inputs and outputs are `r_0, ..., r_{d-1}` from the header and
/// `r_d = PK.root`.
///
/// A verifier that holds no part accepts any well-formed component.
pub fn verify<V: Variant>(
    public_key: &PublicKey<V>,
    namespace: &[u8],
    msg: &[u8],
    assignment: &Assignment<V>,
    i: usize,
    header: &Header<V>,
    component: &[u8],
) -> bool {
    if i >= assignment.n || component.len() != assignment.component_len(i) {
        return false;
    }
    let parts = assignment.parts(i);
    if parts.is_empty() {
        return true;
    }

    let spec = V::SPEC;
    let n = spec.n;
    let (pk_seed, pk_root) = public_key.as_ref().split_at(n);
    let root = |j: usize| if j == spec.d { pk_root } else { header.root(j) };

    // Every check needs the FORS digest or the hypertree path that R selects.
    let ctx = V::Suite::context(pk_seed, n);
    let message = union_unique(namespace, msg);
    let sel = slh_dsa::select::<V::Suite>(
        header.randomizer(),
        pk_seed,
        pk_root,
        &PURE_PREFIX,
        &message,
        &spec,
    );

    let mut out = [0u8; MAX_N];
    let mut offset = 0;
    for &j in parts {
        let len = Assignment::<V>::part_len(j);
        let part = &component[offset..offset + len];
        offset += len;
        if j == 0 {
            slh_dsa::fors_root::<V::Suite>(&ctx, &sel, part, &spec, &mut out);
        } else {
            slh_dsa::xmss_root::<V::Suite>(&ctx, &sel, j - 1, root(j - 1), part, &spec, &mut out);
        }
        if out[..n] != root(j)[..n] {
            return false;
        }
    }
    true
}
