//! Pure-Rust Classic Unbalanced Oil and Vinegar (UOV) signatures over GF(256).
//!
//! Implements NIST Round 2/3 UOV parameter sets [uov_ip] (Level 1, 128 B signature) and
//! [uov_iii] (Level 3, 200 B signature) with Commonware Signer, PrivateKey, Verifier,
//! PublicKey, Signature, and BatchVerifier traits.
//!
//! Public keys use cheap Bytes storage (avoiding large stack copies) and expand via pure-Rust
//! AES-128-CTR into [ExpandedPublicKey] for fast register-pinned SIMD verification and tiled
//! batch verification.

use crate::{
    BatchVerifier, Secret,
    vinaigrette::{
        aes::aes128_ctr_expand,
        params::{Params, UovIII, UovIp},
        simd_ops::{
            SIMD_SLACK_BYTES, gf256_matmul, gf256_solve_square, uov_quad_eval_batch,
            uov_vinegar_quad_eval, uov_vinegar_times_l, xor_bytes_in_place,
        },
    },
};
#[cfg(not(feature = "std"))]
use alloc::{sync::Arc, vec, vec::Vec};
use bytes::{BufMut, Bytes};
use commonware_codec::{Buf, Error as CodecError, FixedSize, Read, ReadExt, Write};
use commonware_formatting::Hex;
use commonware_math::algebra::Random;
use commonware_parallel::Strategy;
use commonware_utils::{Array, Span, union_unique};
use core::{
    fmt::{Debug, Display, Formatter},
    marker::PhantomData,
    ops::Deref,
};
use rand_core::CryptoRng;
#[cfg(feature = "std")]
use std::{sync::Arc, vec, vec::Vec};
use zeroize::{Zeroize, Zeroizing};

const TARGET_DOMAIN: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_VINAIGRETTE_UOV_TARGET";
const SK_EXPAND_DOMAIN: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_VINAIGRETTE_UOV_SK_EXPAND";
const SIGN_RNG_DOMAIN: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_VINAIGRETTE_UOV_SIGN_RNG";

/// Expands seed_pk into (P1, P2) via AES-128-CTR with [SIMD_SLACK_BYTES] trailing padding.
pub fn expand_p1_p2<P: Params>(seed_pk: &[u8; 16]) -> (Vec<u8>, Vec<u8>) {
    let total = P::P1_BYTES + P::P2_BYTES;
    let mut buf = vec![0u8; total];
    aes128_ctr_expand(seed_pk, &mut buf);
    let mut p1 = Vec::with_capacity(P::P1_BYTES + SIMD_SLACK_BYTES);
    p1.extend_from_slice(&buf[..P::P1_BYTES]);
    p1.resize(P::P1_BYTES + SIMD_SLACK_BYTES, 0);
    let mut p2 = Vec::with_capacity(P::P2_BYTES + SIMD_SLACK_BYTES);
    p2.extend_from_slice(&buf[P::P1_BYTES..total]);
    p2.resize(P::P2_BYTES + SIMD_SLACK_BYTES, 0);
    (p1, p2)
}

/// Computes the P::M-byte target vector t = H(msg || salt) in GF(256)^M.
pub fn compute_target<P: Params>(msg: &[u8], salt: &[u8]) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(TARGET_DOMAIN);
    hasher.update(P::NAME.as_bytes());
    hasher.update(&(msg.len() as u64).to_le_bytes());
    hasher.update(msg);
    hasher.update(salt);
    let mut out = vec![0u8; P::M];
    hasher.finalize_xof().fill(&mut out);
    out
}

/// Computes P1 * O + P2 (length V * O * M) for upper-triangular P1 and O (V x O).
///
/// Row i in 0..V has O * M bytes: for each oil column k in 0..O, the M-byte block is
/// P2`[i, k]` + sum_{j = i..V} P1`[i, j]` * O`[j, k]`.
pub fn compute_f2_from_o<P: Params>(p1: &[u8], p2: &[u8], o_mat: &[u8]) -> Vec<u8> {
    debug_assert_eq!(o_mat.len(), P::V * P::O);
    let mut f2 = p2[..P::P2_BYTES].to_vec();
    let stride = P::O * P::M;
    let mut p1_idx = 0usize;
    for i in 0..P::V {
        let row_len = P::V - i;
        let mut o_sub_t = vec![0u8; P::O * row_len];
        for k in 0..P::O {
            for off in 0..row_len {
                o_sub_t[k * row_len + off] = o_mat[(i + off) * P::O + k];
            }
        }
        let p1_slice = &p1[p1_idx * P::M..(p1_idx + row_len) * P::M];
        let mut prod = gf256_matmul(&o_sub_t, P::O, row_len, p1_slice, P::M);
        xor_bytes_in_place(&mut f2[i * stride..(i + 1) * stride], &prod);
        o_sub_t.zeroize();
        prod.zeroize();
        p1_idx += row_len;
    }
    f2
}

/// Computes the secret linear map L = (P1 + P1^T) * O + P2 (length V * O * M).
///
/// In characteristic 2, S1 = P1 + P1^T has zero diagonal and S1`[i, j]` = S1`[j, i]` = P1`[min, max]`.
pub fn compute_l_from_o<P: Params>(p1: &[u8], p2: &[u8], o_mat: &[u8]) -> Vec<u8> {
    debug_assert_eq!(o_mat.len(), P::V * P::O);
    let mut l_mat = p2[..P::P2_BYTES].to_vec();
    let stride = P::O * P::M;
    let mut row_starts = [0usize; 256];
    let mut acc = 0usize;
    for (i, slot) in row_starts.iter_mut().enumerate().take(P::V) {
        *slot = acc;
        acc += P::V - i;
    }
    let mut o_t = vec![0u8; P::O * P::V];
    for r in 0..P::V {
        for c in 0..P::O {
            o_t[c * P::V + r] = o_mat[r * P::O + c];
        }
    }
    let mut s1_row = vec![0u8; P::V * P::M];
    for i in 0..P::V {
        for j in 0..P::V {
            let dst = &mut s1_row[j * P::M..(j + 1) * P::M];
            if i == j {
                dst.fill(0);
            } else {
                let (lo, hi) = if i < j { (i, j) } else { (j, i) };
                let idx = row_starts[lo] + (hi - lo);
                dst.copy_from_slice(&p1[idx * P::M..(idx + 1) * P::M]);
            }
        }
        let mut prod = gf256_matmul(&o_t, P::O, P::V, &s1_row, P::M);
        xor_bytes_in_place(&mut l_mat[i * stride..(i + 1) * stride], &prod);
        prod.zeroize();
    }
    o_t.zeroize();
    l_mat
}

/// Computes compact P3 = Upper(O^T * (P1 * O + P2)) (length P::P3_BYTES).
pub fn compute_p3_from_f2<P: Params>(o_mat: &[u8], f2: &[u8]) -> Vec<u8> {
    debug_assert_eq!(o_mat.len(), P::V * P::O);
    debug_assert_eq!(f2.len(), P::P2_BYTES);
    let mut o_t = vec![0u8; P::O * P::V];
    for r in 0..P::V {
        for c in 0..P::O {
            o_t[c * P::V + r] = o_mat[r * P::O + c];
        }
    }
    let mut q_mat = gf256_matmul(&o_t, P::O, P::V, f2, P::O * P::M);
    o_t.zeroize();
    let p3 = pack_p3_from_q::<P>(&q_mat);
    q_mat.zeroize();
    p3
}

/// Packs upper-triangular P3 (P::P3_BYTES) from Q = O^T (P1 O + P2) (O x O x M).
pub fn pack_p3_from_q<P: Params>(q_mat: &[u8]) -> Vec<u8> {
    debug_assert_eq!(q_mat.len(), P::O * P::O * P::M);
    let mut p3 = vec![0u8; P::P3_BYTES];
    let mut idx = 0usize;
    for r in 0..P::O {
        for c in r..P::O {
            let dst = &mut p3[idx * P::M..(idx + 1) * P::M];
            let q_rc = &q_mat[(r * P::O + c) * P::M..(r * P::O + c + 1) * P::M];
            dst.copy_from_slice(q_rc);
            if r != c {
                let q_cr = &q_mat[(c * P::O + r) * P::M..(c * P::O + r + 1) * P::M];
                xor_bytes_in_place(dst, q_cr);
            }
            idx += 1;
        }
    }
    p3
}

/// Builds a compact public key seed_pk || P3 from (seed_pk, P1, P2, O).
pub fn compact_public_key_from_o<P: Params>(
    seed_pk: &[u8; 16],
    p1: &[u8],
    p2: &[u8],
    o_mat: &[u8],
) -> Vec<u8> {
    let f2 = compute_f2_from_o::<P>(p1, p2, o_mat);
    let p3 = compute_p3_from_f2::<P>(o_mat, &f2);
    let mut cpk = Vec::with_capacity(P::CPK_BYTES);
    cpk.extend_from_slice(seed_pk);
    cpk.extend_from_slice(&p3);
    cpk
}

/// Derives (seed_pk, O) deterministically from a 32-byte compact secret key seed_sk.
pub fn expand_sk_seed<P: Params>(seed_sk: &[u8; 32]) -> ([u8; 16], Vec<u8>) {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SK_EXPAND_DOMAIN);
    hasher.update(P::NAME.as_bytes());
    hasher.update(seed_sk);
    let mut buf = Zeroizing::new(vec![0u8; 16 + P::V * P::O]);
    hasher.finalize_xof().fill(&mut buf);
    let mut seed_pk = [0u8; 16];
    seed_pk.copy_from_slice(&buf[..16]);
    let o_mat = buf[16..].to_vec();
    (seed_pk, o_mat)
}

/// Derives the compact public key seed_pk || P3 from a compact secret seed seed_sk.
pub fn compact_public_key_from_seed<P: Params>(seed_sk: &[u8; 32]) -> Vec<u8> {
    let (seed_pk, mut o_mat) = expand_sk_seed::<P>(seed_sk);
    let (p1, p2) = expand_p1_p2::<P>(&seed_pk);
    let cpk = compact_public_key_from_o::<P>(&seed_pk, &p1, &p2, &o_mat);
    o_mat.zeroize();
    cpk
}

/// Pre-expanded UOV public key (P1, P2, P3) ready for fast SIMD verification and batch
/// verification.
#[derive(Clone, Debug)]
pub struct ExpandedPublicKey<P: Params> {
    seed_pk: [u8; 16],
    p1: Arc<[u8]>,
    p2: Arc<[u8]>,
    p3: Arc<[u8]>,
    _marker: PhantomData<P>,
}

impl<P: Params> ExpandedPublicKey<P> {
    /// Expands a compact public key cpk = seed_pk || P3 (P::CPK_BYTES bytes).
    pub fn from_compact(cpk: &[u8]) -> Option<Self> {
        if cpk.len() != P::CPK_BYTES {
            return None;
        }
        let mut seed_pk = [0u8; 16];
        seed_pk.copy_from_slice(&cpk[..16]);
        let (p1, p2) = expand_p1_p2::<P>(&seed_pk);
        let mut p3 = Vec::with_capacity(P::P3_BYTES + SIMD_SLACK_BYTES);
        p3.extend_from_slice(&cpk[16..]);
        p3.resize(P::P3_BYTES + SIMD_SLACK_BYTES, 0);
        Some(Self {
            seed_pk,
            p1: Arc::from(p1),
            p2: Arc::from(p2),
            p3: Arc::from(p3),
            _marker: PhantomData,
        })
    }

    /// Returns the 16-byte public key seed.
    pub const fn seed_pk(&self) -> &[u8; 16] {
        &self.seed_pk
    }

    /// Returns P1 bytes (including trailing SIMD slack; first P::P1_BYTES are active).
    pub fn p1_bytes(&self) -> &[u8] {
        &self.p1
    }

    /// Returns P2 bytes (including trailing SIMD slack; first P::P2_BYTES are active).
    pub fn p2_bytes(&self) -> &[u8] {
        &self.p2
    }

    /// Returns P3 bytes (including trailing SIMD slack; first P::P3_BYTES are active).
    pub fn p3_bytes(&self) -> &[u8] {
        &self.p3
    }

    /// Evaluates the public map P(s) for a single P::N-byte signature vector s.
    pub fn eval_public_map(&self, s: &[u8]) -> Vec<u8> {
        debug_assert_eq!(s.len(), P::N);
        let mut out = vec![0u8; P::M];
        uov_quad_eval_batch(
            &self.p1,
            &self.p2,
            &self.p3,
            P::V,
            P::O,
            P::M,
            &[s],
            &mut out,
        );
        out
    }

    /// Verifies a raw signature s || salt against msg.
    pub fn verify_raw(&self, msg: &[u8], sig: &[u8]) -> bool {
        if sig.len() != P::SIG_BYTES {
            return false;
        }
        let s = &sig[..P::S_BYTES];
        let salt = &sig[P::S_BYTES..];
        let target = compute_target::<P>(msg, salt);
        let eval = self.eval_public_map(s);
        eval == target
    }

    /// Verifies a namespaced signature s || salt against (namespace, msg).
    pub fn verify_namespaced(&self, namespace: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        let payload = union_unique(namespace, msg);
        self.verify_raw(&payload, sig)
    }

    /// Verifies a batch of raw (msg, sig) pairs under this expanded public key using tiled
    /// SIMD evaluation and parallel strategy.
    pub fn verify_batch_raw<T, S>(
        &self,
        items: &[T],
        project: impl Fn(usize, &T) -> (&[u8], &[u8]) + Sync,
        strategy: &S,
    ) -> bool
    where
        T: Sync,
        S: Strategy,
    {
        if items.is_empty() {
            return true;
        }
        const CHUNK: usize = 32;
        let num_chunks = items.len().div_ceil(CHUNK);
        let chunk_ids: Vec<usize> = (0..num_chunks).collect();
        let results = strategy.map_collect_vec(&chunk_ids, |&cid| {
            let start = cid * CHUNK;
            let end = (start + CHUNK).min(items.len());
            let mut sig_vecs = Vec::with_capacity(end - start);
            let mut targets = Vec::with_capacity((end - start) * P::M);
            for (offset, item) in items[start..end].iter().enumerate() {
                let (msg, sig) = project(start + offset, item);
                if sig.len() != P::SIG_BYTES {
                    return false;
                }
                sig_vecs.push(&sig[..P::S_BYTES]);
                targets.extend_from_slice(&compute_target::<P>(msg, &sig[P::S_BYTES..]));
            }
            let mut evals = vec![0u8; (end - start) * P::M];
            uov_quad_eval_batch(
                &self.p1,
                &self.p2,
                &self.p3,
                P::V,
                P::O,
                P::M,
                &sig_vecs,
                &mut evals,
            );
            evals == targets
        });
        results.into_iter().all(|ok| ok)
    }

    /// Verifies a batch of namespaced (namespace, msg, sig) items under this expanded public
    /// key using tiled SIMD evaluation and parallel strategy.
    pub fn verify_batch_namespaced<'a, T, S>(
        &self,
        items: &'a [T],
        project: impl Fn(usize, &'a T) -> (&'a [u8], &'a [u8], &'a [u8]) + Sync,
        strategy: &S,
    ) -> bool
    where
        T: Sync,
        S: Strategy,
    {
        if items.is_empty() {
            return true;
        }
        const CHUNK: usize = 32;
        let num_chunks = items.len().div_ceil(CHUNK);
        let chunk_ids: Vec<usize> = (0..num_chunks).collect();
        let results = strategy.map_collect_vec(&chunk_ids, |&cid| {
            let start = cid * CHUNK;
            let end = (start + CHUNK).min(items.len());
            let mut sig_vecs = Vec::with_capacity(end - start);
            let mut targets = Vec::with_capacity((end - start) * P::M);
            for (offset, item) in items[start..end].iter().enumerate() {
                let (ns, msg, sig) = project(start + offset, item);
                if sig.len() != P::SIG_BYTES {
                    return false;
                }
                let payload = union_unique(ns, msg);
                sig_vecs.push(&sig[..P::S_BYTES]);
                targets.extend_from_slice(&compute_target::<P>(&payload, &sig[P::S_BYTES..]));
            }
            let mut evals = vec![0u8; (end - start) * P::M];
            uov_quad_eval_batch(
                &self.p1,
                &self.p2,
                &self.p3,
                P::V,
                P::O,
                P::M,
                &sig_vecs,
                &mut evals,
            );
            evals == targets
        });
        results.into_iter().all(|ok| ok)
    }
}

/// Pre-expanded UOV secret key holding P1, O, and L = (P1 + P1^T) O + P2 for fast
/// single-party signing.
#[derive(Clone)]
pub struct ExpandedSecretKey<P: Params> {
    seed_sk: Zeroizing<[u8; 32]>,
    seed_pk: [u8; 16],
    p1: Vec<u8>,
    o_mat: Zeroizing<Vec<u8>>,
    l_mat: Zeroizing<Vec<u8>>,
    _marker: PhantomData<P>,
}

impl<P: Params> Debug for ExpandedSecretKey<P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExpandedSecretKey")
            .field("param", &P::NAME)
            .finish_non_exhaustive()
    }
}

impl<P: Params> ExpandedSecretKey<P> {
    /// Expands a 32-byte compact secret seed.
    pub fn from_seed(seed_sk: &[u8; 32]) -> Self {
        let (seed_pk, o_mat) = expand_sk_seed::<P>(seed_sk);
        let (p1, p2) = expand_p1_p2::<P>(&seed_pk);
        let l_mat = compute_l_from_o::<P>(&p1, &p2, &o_mat);
        Self {
            seed_sk: Zeroizing::new(*seed_sk),
            seed_pk,
            p1,
            o_mat: Zeroizing::new(o_mat),
            l_mat: Zeroizing::new(l_mat),
            _marker: PhantomData,
        }
    }

    /// Returns the compact public key corresponding to this secret key.
    pub fn compact_public_key(&self) -> Vec<u8> {
        let (_, p2) = expand_p1_p2::<P>(&self.seed_pk);
        compact_public_key_from_o::<P>(&self.seed_pk, &self.p1, &p2, &self.o_mat)
    }

    /// Deterministically signs msg (with optional explicit 16-byte salt).
    pub fn sign_raw(&self, msg: &[u8], explicit_salt: Option<[u8; 16]>) -> Vec<u8> {
        let salt = explicit_salt.unwrap_or_else(|| {
            let mut h = blake3::Hasher::new();
            h.update(SIGN_RNG_DOMAIN);
            h.update(b"salt");
            h.update(self.seed_sk.as_ref());
            h.update(msg);
            let mut s = [0u8; 16];
            h.finalize_xof().fill(&mut s);
            s
        });
        let target = compute_target::<P>(msg, &salt);
        for ctr in 0u32.. {
            let mut h = blake3::Hasher::new();
            h.update(SIGN_RNG_DOMAIN);
            h.update(b"vinegar");
            h.update(self.seed_sk.as_ref());
            h.update(&salt);
            h.update(&ctr.to_le_bytes());
            let mut v = Zeroizing::new(vec![0u8; P::V]);
            h.finalize_xof().fill(&mut v);

            let mut y = uov_vinegar_quad_eval(&self.p1, P::V, P::M, &v);
            let mut a_mat = uov_vinegar_times_l(&v, &self.l_mat, P::V, P::O, P::M);
            let mut rhs = target.clone();
            xor_bytes_in_place(&mut rhs, &y);
            y.zeroize();
            let solved = gf256_solve_square(&a_mat, &rhs, P::O);
            a_mat.zeroize();
            rhs.zeroize();
            if let Some(mut x) = solved {
                let mut ox = gf256_matmul(&self.o_mat, P::V, P::O, &x, 1);
                let mut sig = Vec::with_capacity(P::SIG_BYTES);
                for i in 0..P::V {
                    sig.push(v[i] ^ ox[i]);
                }
                sig.extend_from_slice(&x);
                sig.extend_from_slice(&salt);
                ox.zeroize();
                x.zeroize();
                return sig;
            }
        }
        unreachable!("UOV over GF(256) succeeds with probability > 99.6% per try");
    }

    /// Signs (namespace, msg) using Commonware domain separation.
    pub fn sign_namespaced(&self, namespace: &[u8], msg: &[u8]) -> Vec<u8> {
        let payload = union_unique(namespace, msg);
        self.sign_raw(&payload, None)
    }
}

macro_rules! define_uov_scheme {
    ($mod_name:ident, $param:ty, $doc_name:literal) => {
        #[doc = concat!($doc_name, " signature scheme types implementing Commonware cryptography traits.")]
        pub mod $mod_name {
            use super::*;

            /// Parameter set marker type.
            pub type ParameterSet = $param;

            /// Compact secret key size in bytes (32 B).
            pub const PRIVATE_KEY_LENGTH: usize = <$param as Params>::SK_SEED_BYTES;
            /// Compact public key size in bytes.
            pub const PUBLIC_KEY_LENGTH: usize = <$param as Params>::CPK_BYTES;
            /// Signature size in bytes.
            pub const SIGNATURE_LENGTH: usize = <$param as Params>::SIG_BYTES;

            /// Compact UOV private key (seed_sk).
            #[derive(Clone, Debug)]
            pub struct PrivateKey {
                seed: Secret<[u8; PRIVATE_KEY_LENGTH]>,
            }

            impl PartialEq for PrivateKey {
                fn eq(&self, other: &Self) -> bool {
                    self.seed == other.seed
                }
            }

            impl Eq for PrivateKey {}

            impl PrivateKey {
                /// Expands this compact secret key for fast repeated signing.
                pub fn expand(&self) -> ExpandedSecretKey<$param> {
                    self.seed
                        .expose(|seed| ExpandedSecretKey::<$param>::from_seed(seed))
                }

                /// Signs a raw message without namespace prefixing.
                pub fn sign_raw(&self, msg: &[u8]) -> Signature {
                    let expanded = self.expand();
                    let raw = expanded.sign_raw(msg, None);
                    let arr: [u8; SIGNATURE_LENGTH] = raw.try_into().expect("exact sig length");
                    Signature(arr)
                }
            }

            impl Random for PrivateKey {
                fn random(mut rng: impl CryptoRng) -> Self {
                    let mut seed = Zeroizing::new([0u8; PRIVATE_KEY_LENGTH]);
                    rng.fill_bytes(seed.as_mut());
                    Self {
                        seed: Secret::new(*seed),
                    }
                }
            }

            impl Write for PrivateKey {
                fn write(&self, buf: &mut impl BufMut) {
                    self.seed.expose(|s| s.write(buf));
                }
            }

            impl Read for PrivateKey {
                type Cfg = ();

                fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
                    let raw = Zeroizing::new(<[u8; PRIVATE_KEY_LENGTH]>::read(buf)?);
                    Ok(Self {
                        seed: Secret::new(*raw),
                    })
                }
            }

            impl FixedSize for PrivateKey {
                const SIZE: usize = PRIVATE_KEY_LENGTH;
            }

            impl Display for PrivateKey {
                fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
                    write!(f, "{:?}", self)
                }
            }

            impl crate::PrivateKey for PrivateKey {}

            impl crate::Signer for PrivateKey {
                type Signature = Signature;
                type PublicKey = PublicKey;

                fn public_key(&self) -> Self::PublicKey {
                    let cpk = self
                        .seed
                        .expose(|seed| compact_public_key_from_seed::<$param>(seed));
                    PublicKey(Bytes::from(cpk))
                }

                fn sign(&self, namespace: &[u8], msg: &[u8]) -> Self::Signature {
                    let payload = union_unique(namespace, msg);
                    self.sign_raw(&payload)
                }
            }

            /// Compact UOV public key (seed_pk || P3), backed by cheap-clone Bytes.
            #[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
            pub struct PublicKey(Bytes);

            impl PublicKey {
                /// Constructs from exact-length compact public key bytes.
                pub fn from_bytes(bytes: impl Into<Bytes>) -> Option<Self> {
                    let b: Bytes = bytes.into();
                    (b.len() == PUBLIC_KEY_LENGTH).then_some(Self(b))
                }

                /// Expands this compact public key for fast repeated / batch verification.
                pub fn expand(&self) -> ExpandedPublicKey<$param> {
                    ExpandedPublicKey::<$param>::from_compact(&self.0)
                        .expect("valid compact public key length")
                }

                /// Verifies a raw signature without namespace prefixing.
                pub fn verify_raw(&self, msg: &[u8], sig: &Signature) -> bool {
                    self.expand().verify_raw(msg, &sig.0)
                }
            }

            impl Write for PublicKey {
                fn write(&self, buf: &mut impl BufMut) {
                    buf.put_slice(&self.0);
                }
            }

            impl Read for PublicKey {
                type Cfg = ();

                fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
                    commonware_codec::util::at_least(buf, PUBLIC_KEY_LENGTH)?;
                    let bytes = buf.copy_to_bytes(PUBLIC_KEY_LENGTH);
                    Ok(Self(bytes))
                }
            }

            impl FixedSize for PublicKey {
                const SIZE: usize = PUBLIC_KEY_LENGTH;
            }

            impl Span for PublicKey {}

            impl Array for PublicKey {}

            impl AsRef<[u8]> for PublicKey {
                fn as_ref(&self) -> &[u8] {
                    &self.0
                }
            }

            impl Deref for PublicKey {
                type Target = [u8];

                fn deref(&self) -> &[u8] {
                    &self.0
                }
            }

            impl Debug for PublicKey {
                fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
                    write!(f, "{}", Hex(&self.0[..32]))
                }
            }

            impl Display for PublicKey {
                fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
                    write!(f, "{}", Hex(&self.0[..32]))
                }
            }

            #[cfg(feature = "arbitrary")]
            impl arbitrary::Arbitrary<'_> for PublicKey {
                fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
                    let bytes = u.bytes(Self::SIZE)?;
                    Ok(Self(Bytes::copy_from_slice(bytes)))
                }
            }

            impl crate::Verifier for PublicKey {
                type Signature = Signature;

                fn verify(&self, namespace: &[u8], msg: &[u8], sig: &Self::Signature) -> bool {
                    self.expand().verify_namespaced(namespace, msg, &sig.0)
                }
            }

            impl crate::PublicKey for PublicKey {}

            impl BatchVerifier for PublicKey {
                fn verify_batch<'a, R, T, F>(
                    _rng: &mut R,
                    items: &'a [T],
                    project: F,
                    strategy: &impl Strategy,
                ) -> bool
                where
                    R: CryptoRng,
                    T: Sync,
                    F: Fn(usize, &'a T) -> crate::BatchEntry<'a, Self> + Sync,
                {
                    if items.is_empty() {
                        return true;
                    }
                    let mut groups: Vec<(&PublicKey, Vec<usize>)> = Vec::new();
                    for (idx, item) in items.iter().enumerate() {
                        let e = project(idx, item);
                        if let Some((_, list)) = groups.iter_mut().find(|(pk, _)| *pk == e.public_key)
                        {
                            list.push(idx);
                        } else {
                            groups.push((e.public_key, vec![idx]));
                        }
                    }

                    if groups.len() == items.len() {
                        let indices: Vec<usize> = (0..items.len()).collect();
                        let results = strategy.map_collect_vec(&indices, |&idx| {
                            let e = project(idx, &items[idx]);
                            <PublicKey as crate::Verifier>::verify(
                                e.public_key,
                                e.namespace,
                                e.message,
                                e.signature,
                            )
                        });
                        return results.into_iter().all(|ok| ok);
                    }

                    for (pk, indices) in groups {
                        let epk = pk.expand();
                        let ok = epk.verify_batch_namespaced(
                            &indices,
                            |_, &orig_idx| {
                                let e = project(orig_idx, &items[orig_idx]);
                                (e.namespace, e.message, &e.signature.0)
                            },
                            strategy,
                        );
                        if !ok {
                            return false;
                        }
                    }
                    true
                }
            }

            /// UOV signature (s || salt).
            #[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
            pub struct Signature(pub [u8; SIGNATURE_LENGTH]);

            impl Write for Signature {
                fn write(&self, buf: &mut impl BufMut) {
                    self.0.write(buf);
                }
            }

            impl Read for Signature {
                type Cfg = ();

                fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
                    let raw = <[u8; Self::SIZE]>::read(buf)?;
                    Ok(Self(raw))
                }
            }

            impl FixedSize for Signature {
                const SIZE: usize = SIGNATURE_LENGTH;
            }

            impl Span for Signature {}

            impl Array for Signature {}

            impl AsRef<[u8]> for Signature {
                fn as_ref(&self) -> &[u8] {
                    &self.0
                }
            }

            impl Deref for Signature {
                type Target = [u8];

                fn deref(&self) -> &[u8] {
                    &self.0
                }
            }

            impl Debug for Signature {
                fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
                    write!(f, "{}", Hex(&self.0))
                }
            }

            impl Display for Signature {
                fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
                    write!(f, "{}", Hex(&self.0))
                }
            }

            impl Signature {
                /// Constructs from raw signature bytes.
                pub const fn from_bytes(bytes: [u8; SIGNATURE_LENGTH]) -> Self {
                    Self(bytes)
                }

                /// Returns the 16-byte salt slice.
                pub fn salt(&self) -> &[u8] {
                    &self.0[<$param as Params>::S_BYTES..]
                }
            }

            #[cfg(feature = "arbitrary")]
            impl arbitrary::Arbitrary<'_> for Signature {
                fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
                    let bytes = u.bytes(Self::SIZE)?;
                    let mut raw = [0u8; SIGNATURE_LENGTH];
                    raw.copy_from_slice(bytes);
                    Ok(Self(raw))
                }
            }

            impl crate::Signature for Signature {}
        }
    };
}

define_uov_scheme!(uov_ip, UovIp, "UOV-Ip");
define_uov_scheme!(uov_iii, UovIII, "UOV-III");

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Verifier as _;
    use commonware_codec::{DecodeExt, Encode};
    use commonware_parallel::Sequential;
    use commonware_utils::test_rng;

    fn test_roundtrip_scheme<C: crate::PrivateKey>()
    where
        C::PublicKey: BatchVerifier,
    {
        let mut rng = test_rng();
        let sk = C::random(&mut rng);
        let pk = sk.public_key();
        let ns = b"test_vinaigrette_uov";
        let msg = b"hello post-quantum uov world";
        let sig = sk.sign(ns, msg);
        assert!(pk.verify(ns, msg, &sig));
        assert!(!pk.verify(b"wrong_ns", msg, &sig));
        assert!(!pk.verify(ns, b"wrong_msg", &sig));

        let pk_bytes = pk.encode();
        let pk_dec = <C::PublicKey as DecodeExt<()>>::decode(pk_bytes).unwrap();
        assert_eq!(pk, pk_dec);
        let sig_bytes = sig.encode();
        let sig_dec = <C::Signature as DecodeExt<()>>::decode(sig_bytes).unwrap();
        assert_eq!(sig, sig_dec);

        let items: Vec<(Vec<u8>, C::Signature)> = (0..10u8)
            .map(|i| {
                let m = vec![i; 32];
                let s = sk.sign(ns, &m);
                (m, s)
            })
            .collect();
        assert!(C::PublicKey::verify_batch(
            &mut rng,
            &items,
            |_, (m, s)| crate::BatchEntry {
                public_key: &pk,
                namespace: ns,
                message: m,
                signature: s,
            },
            &Sequential
        ));
    }

    #[test]
    fn uov_ip_sign_verify_and_batch() {
        test_roundtrip_scheme::<uov_ip::PrivateKey>();
    }

    #[test]
    fn uov_iii_sign_verify_and_batch() {
        test_roundtrip_scheme::<uov_iii::PrivateKey>();
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::{uov_iii, uov_ip};
        use commonware_codec::conformance::CodecConformance;
        use commonware_conformance::conformance_tests;

        conformance_tests! {
            CodecConformance<uov_ip::PublicKey>,
            CodecConformance<uov_ip::Signature>,
            CodecConformance<uov_iii::PublicKey>,
            CodecConformance<uov_iii::Signature>,
        }
    }
}
