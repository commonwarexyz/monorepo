//! Online threshold signing, verification, and Shamir presignature shares for Vinaigrette UOV.
//!
//! Online signing takes a single precomputed [ShamirPresignatureShare] and evaluates:
//! - Partial signature: s_j = M_j * `[target; 1]` in GF(256)^N (~1-2 us via SIMD),
//! - Per-verifier Carter-Wegman MAC row: tag_{j->v} = T_{j,v} * `[target; 1]` (~0.5 us per verifier).
//!
//! Any t = (n + f) / 2 + 1 partial signatures interpolate via Lagrange weights over GF(256) into a
//! standard UOV signature (135 B for UOV-Ip, 209 B for UOV-III) verifiable by any unmodified
//! UOV verifier.

use crate::vinaigrette::{
    Error,
    distributed::{
        RsCode, eval_bdoz_mac_gf32, eval_bdoz_mac_gf64, eval_bdoz_mac_gf128,
        eval_mac_on_sig_vector, eval_pad_on_target, eval_point, expand_verifier_pad,
        lagrange_weights_at, shamir_deal_gf256, verifier_alpha_pows_bytes,
    },
    field::{Gf32, Gf64, Gf128},
    params::Params,
    simd_ops::{
        gf256_invert_square, gf256_linear_comb_slices, gf256_matmul, uov_vinegar_quad_eval,
        uov_vinegar_times_l, xor_bytes_in_place,
    },
    uov::{
        ExpandedPublicKey, compact_public_key_from_o, compute_l_from_o, compute_target,
        expand_p1_p2,
    },
};
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use bytes::BufMut;
use commonware_codec::{Buf, EncodeSize, Error as CodecError, Read, ReadExt, Write};
use commonware_parallel::Strategy;
use core::marker::PhantomData;
use rand_core::CryptoRng;
#[cfg(feature = "std")]
use std::{vec, vec::Vec};
use zeroize::Zeroize;

/// Extension-field width used for exact GF(256)-linear per-verifier BDOZ MACs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum MacKeySize {
    /// 32-bit MACs over GF(2^32) (4 B/col): 2^-32 1-shot forgery per verifier, 2^-32(f+1) quorum.
    Bits32,
    /// 64-bit MACs over GF(2^64) (8 B/col): 2^-64 1-shot forgery per verifier.
    #[default]
    Bits64,
    /// 128-bit MACs over GF(2^128) (16 B/col): 2^-128 1-shot forgery per verifier.
    Bits128,
}

impl MacKeySize {
    /// Width in bytes (4, 8, or 16).
    #[inline]
    pub const fn bytes(self) -> usize {
        match self {
            Self::Bits32 => 4,
            Self::Bits64 => 8,
            Self::Bits128 => 16,
        }
    }
}

/// Wire tag length configuration for column-sliced per-verifier MAC delivery.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum MacTagConfig {
    /// Full 16-byte (128-bit) per-verifier MAC tags.
    Full,
    /// Compact 8-byte (64-bit) per-verifier MAC tags (default for write-once Simplex slots).
    #[default]
    Compact64,
    /// Short truncated per-verifier MAC tags (1..=16 bytes, e.g. 4 bytes for N5f1 / Return-of-the-MAC).
    Short {
        /// Encoded tag byte length (1..=16).
        bytes: usize,
    },
}

impl MacTagConfig {
    /// Returns the wire tag byte length (clamped to 1..=16).
    #[inline]
    pub const fn bytes(self) -> usize {
        match self {
            Self::Full => 16,
            Self::Compact64 => 8,
            Self::Short { bytes } => {
                if bytes == 0 {
                    1
                } else if bytes > 16 {
                    16
                } else {
                    bytes
                }
            }
        }
    }

    /// Returns the minimal matching [MacKeySize] backing this tag configuration.
    #[inline]
    pub const fn key_size(self) -> MacKeySize {
        match self.bytes() {
            1..=4 => MacKeySize::Bits32,
            5..=8 => MacKeySize::Bits64,
            _ => MacKeySize::Bits128,
        }
    }

    /// Recommends a short tag length achieving at least `security_bits` collective security
    /// across `f.max(1)` honest verifiers (conservative lower bound for `f + 1`, clamped to 1..=16 B).
    pub const fn recommended_short(f: usize, security_bits: usize) -> Self {
        let honest_verifiers = if f == 0 { 1 } else { f };
        let bits_per_verifier = security_bits.div_ceil(honest_verifiers);
        let mut bytes = bits_per_verifier.div_ceil(8);
        if bytes < 1 {
            bytes = 1;
        }
        if bytes > 16 {
            bytes = 16;
        }
        Self::Short { bytes }
    }
}

/// Stack-allocated, zero-allocation variable-length (1..=16 byte) per-verifier Carter-Wegman MAC
/// tag authenticating a single partial signature share.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacTag {
    len: u8,
    bytes: [u8; 16],
}

impl Default for MacTag {
    fn default() -> Self {
        Self {
            len: 8,
            bytes: [0u8; 16],
        }
    }
}

impl MacTag {
    /// Constructs a MAC tag from a slice of 1..=16 bytes.
    pub fn from_slice(src: &[u8]) -> Option<Self> {
        if src.is_empty() || src.len() > 16 {
            return None;
        }
        let mut bytes = [0u8; 16];
        bytes[..src.len()].copy_from_slice(src);
        Some(Self {
            len: src.len() as u8,
            bytes,
        })
    }

    /// Constructs a MAC tag from a full tag slice truncated to cfg.bytes().
    pub fn from_full(full: &[u8], cfg: MacTagConfig) -> Self {
        let len = cfg.bytes().min(full.len()).clamp(1, 16);
        let mut bytes = [0u8; 16];
        bytes[..len].copy_from_slice(&full[..len]);
        Self {
            len: len as u8,
            bytes,
        }
    }

    /// Returns the active tag bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    /// Returns the tag byte length.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Returns true if empty (never true for valid tags).
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Write for MacTag {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_u8(self.len);
        buf.put_slice(self.as_bytes());
    }
}

impl EncodeSize for MacTag {
    fn encode_size(&self) -> usize {
        1 + self.len as usize
    }
}

impl Read for MacTag {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let len = u8::read(buf)? as usize;
        if len == 0 || len > 16 {
            return Err(CodecError::Invalid("MacTag", "length must be in 1..=16"));
        }
        commonware_codec::util::at_least(buf, len)?;
        let raw = buf.copy_to_bytes(len);
        let mut bytes = [0u8; 16];
        bytes[..len].copy_from_slice(&raw);
        Ok(Self {
            len: len as u8,
            bytes,
        })
    }
}

#[cfg(feature = "arbitrary")]
impl arbitrary::Arbitrary<'_> for MacTag {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let len = u.int_in_range(1..=16)?;
        let raw = u.bytes(len)?;
        let mut bytes = [0u8; 16];
        bytes[..len].copy_from_slice(raw);
        Ok(Self {
            len: len as u8,
            bytes,
        })
    }
}

/// Secret per-verifier Carter-Wegman MAC key held locally by each validator.
#[derive(Clone)]
pub struct VerifierMacKey<P: Params> {
    alpha32: Gf32,
    alpha64: Gf64,
    alpha128: Gf128,
    pows32: Vec<u8>,
    pows64: Vec<u8>,
    pows128: Vec<u8>,
    _marker: PhantomData<P>,
}

impl<P: Params> Drop for VerifierMacKey<P> {
    fn drop(&mut self) {
        self.alpha32.zeroize();
        self.alpha64.zeroize();
        self.alpha128.zeroize();
        self.pows32.zeroize();
        self.pows64.zeroize();
        self.pows128.zeroize();
    }
}

impl<P: Params> core::fmt::Debug for VerifierMacKey<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VerifierMacKey")
            .field("param", &P::NAME)
            .finish_non_exhaustive()
    }
}

impl<P: Params> VerifierMacKey<P> {
    /// Generates a fresh random verifier MAC key.
    pub fn random(rng: &mut impl CryptoRng) -> Self {
        let mut a32 = Gf32::random(rng);
        while a32 == Gf32::ZERO {
            a32 = Gf32::random(rng);
        }
        let mut a64 = Gf64::random(rng);
        while a64 == Gf64::ZERO {
            a64 = Gf64::random(rng);
        }
        let mut a128 = Gf128::random(rng);
        while a128 == Gf128::ZERO {
            a128 = Gf128::random(rng);
        }
        let mut key = Self {
            alpha32: a32,
            alpha64: a64,
            alpha128: a128,
            pows32: Vec::new(),
            pows64: Vec::new(),
            pows128: Vec::new(),
            _marker: PhantomData,
        };
        key.pows32 = verifier_alpha_pows_bytes::<P>(&key, MacKeySize::Bits32);
        key.pows64 = verifier_alpha_pows_bytes::<P>(&key, MacKeySize::Bits64);
        key.pows128 = verifier_alpha_pows_bytes::<P>(&key, MacKeySize::Bits128);
        key
    }

    /// Returns the GF(2^32) MAC key scalar.
    #[inline]
    pub const fn alpha32(&self) -> Gf32 {
        self.alpha32
    }

    /// Returns the GF(2^64) MAC key scalar.
    #[inline]
    pub const fn alpha64(&self) -> Gf64 {
        self.alpha64
    }

    /// Returns the GF(2^128) MAC key scalar.
    #[inline]
    pub const fn alpha128(&self) -> Gf128 {
        self.alpha128
    }

    /// Reconstructs a verifier MAC key from raw non-zero extension-field scalars.
    pub fn from_raw(alpha32: [u8; 4], alpha64: [u8; 8], alpha128: [u8; 16]) -> Option<Self> {
        let a32 = Gf32(alpha32);
        let a64 = Gf64(alpha64);
        let a128 = Gf128(alpha128);
        if a32 == Gf32::ZERO || a64 == Gf64::ZERO || a128 == Gf128::ZERO {
            return None;
        }
        let mut key = Self {
            alpha32: a32,
            alpha64: a64,
            alpha128: a128,
            pows32: Vec::new(),
            pows64: Vec::new(),
            pows128: Vec::new(),
            _marker: PhantomData,
        };
        key.pows32 = verifier_alpha_pows_bytes::<P>(&key, MacKeySize::Bits32);
        key.pows64 = verifier_alpha_pows_bytes::<P>(&key, MacKeySize::Bits64);
        key.pows128 = verifier_alpha_pows_bytes::<P>(&key, MacKeySize::Bits128);
        Some(key)
    }

    /// Exports the raw extension-field scalars for durable encrypted/checksummed persistence.
    #[inline]
    pub const fn to_raw(&self) -> ([u8; 4], [u8; 8], [u8; 16]) {
        (self.alpha32.0, self.alpha64.0, self.alpha128.0)
    }

    /// Returns precomputed power vector bytes for size.
    pub fn alpha_pows_bytes(&self, size: MacKeySize) -> &[u8] {
        match size {
            MacKeySize::Bits32 => &self.pows32,
            MacKeySize::Bits64 => &self.pows64,
            MacKeySize::Bits128 => &self.pows128,
        }
    }
}

/// Single-use Shamir presignature share held by validator index for one signing slot.
#[derive(Clone)]
pub struct ShamirPresignatureShare<P: Params> {
    /// Zero-based validator index 0..n.
    pub index: usize,
    /// Committee size n.
    pub n: usize,
    /// Online signing threshold t = 2f + 1.
    pub t: usize,
    /// Public 16-byte salt bound to this presignature slot.
    pub salt: Vec<u8>,
    /// Column-major signing matrix M_j of shape (P::M + 1) x P::N bytes.
    pub m_cm: Vec<u8>,
    /// Per-verifier MAC width in bytes (0 = optimistic no-MAC mode, 4, 8, or 16).
    pub mac_width: usize,
    /// Per-verifier MAC matrices indexed by verifier v in 0..n, each (P::M + 1) * mac_width bytes.
    pub mac_tag_cols: Vec<Vec<u8>>,
    /// Compact 16-byte pad seeds owned by this validator (as verifier) for each signer j in 0..n.
    pub verifier_pad_seeds: Vec<[u8; 16]>,
    _marker: PhantomData<P>,
}

impl<P: Params> Drop for ShamirPresignatureShare<P> {
    fn drop(&mut self) {
        self.m_cm.zeroize();
        for t in &mut self.mac_tag_cols {
            t.zeroize();
        }
        for s in &mut self.verifier_pad_seeds {
            s.zeroize();
        }
    }
}

impl<P: Params> core::fmt::Debug for ShamirPresignatureShare<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ShamirPresignatureShare")
            .field("param", &P::NAME)
            .field("index", &self.index)
            .field("n", &self.n)
            .field("t", &self.t)
            .field("mac_width", &self.mac_width)
            .finish_non_exhaustive()
    }
}

impl<P: Params> ShamirPresignatureShare<P> {
    /// Constructs a presignature share from distributed P2P preprocessing outputs.
    #[allow(clippy::too_many_arguments)]
    pub fn from_distributed(
        index: usize,
        n: usize,
        t: usize,
        salt: [u8; 16],
        m_cm: Vec<u8>,
        mac_width: usize,
        mac_tag_cols: Vec<Vec<u8>>,
        verifier_pad_seeds: Vec<[u8; 16]>,
    ) -> Self {
        debug_assert_eq!(m_cm.len(), (P::M + 1) * P::N);
        Self {
            index,
            n,
            t,
            salt: salt.to_vec(),
            m_cm,
            mac_width,
            mac_tag_cols,
            verifier_pad_seeds,
            _marker: PhantomData,
        }
    }

    /// Returns whether this share holds signing material (false for verifier-only slots).
    #[inline]
    pub const fn can_sign(&self) -> bool {
        !self.m_cm.is_empty()
    }

    /// Returns the approximate heap RAM footprint of this single buffered slot in bytes.
    pub fn ram_bytes(&self) -> usize {
        self.m_cm.len()
            + self.mac_tag_cols.iter().map(Vec::len).sum::<usize>()
            + self.verifier_pad_seeds.len() * 16
            + 64
    }
}

/// Online 1-round threshold signing using a precomputed [ShamirPresignatureShare].
///
/// Returns (s_share_gf256, tag_row) where s_share_gf256 has length P::N and tag_row has length n
/// (or empty if presig.mac_width == 0).
pub fn partial_sign_shamir_raw<P: Params>(
    presig: &ShamirPresignatureShare<P>,
    msg: &[u8],
    tag_cfg: MacTagConfig,
) -> (Vec<u8>, Vec<MacTag>) {
    let target = compute_target::<P>(msg, &presig.salt);
    let mut t_ext = Vec::with_capacity(P::M + 1);
    t_ext.extend_from_slice(&target);
    t_ext.push(1);

    let sig_share = gf256_matmul(&t_ext, 1, P::M + 1, &presig.m_cm, P::N);

    let tags = if presig.mac_width > 0 && !presig.mac_tag_cols.is_empty() {
        let mut row = Vec::with_capacity(presig.n);
        for v in 0..presig.n {
            let full = gf256_matmul(
                &t_ext,
                1,
                P::M + 1,
                &presig.mac_tag_cols[v],
                presig.mac_width,
            );
            row.push(MacTag::from_full(&full, tag_cfg));
        }
        row
    } else {
        Vec::new()
    };

    (sig_share, tags)
}

/// Locally verifies a single received partial signature share using this verifier's secret
/// [VerifierMacKey] and slot pad seed (~2-4 us).
pub fn verify_partial_mac_raw<P: Params>(
    verifier_key: &VerifierMacKey<P>,
    pad_seed: &[u8; 16],
    salt: &[u8],
    msg: &[u8],
    sig_share: &[u8],
    tag: &MacTag,
    tag_cfg: MacTagConfig,
) -> bool {
    if sig_share.len() != P::N || salt.len() != P::SALT_BYTES || tag.len() != tag_cfg.bytes() {
        return false;
    }
    let key_size = tag_cfg.key_size();
    let width = key_size.bytes();
    let target = compute_target::<P>(msg, salt);
    let alpha_pows = verifier_key.alpha_pows_bytes(key_size);
    let mut expected = eval_mac_on_sig_vector(sig_share, alpha_pows, width);
    let pad_cols = expand_verifier_pad::<P>(pad_seed, width);
    let pad_val = eval_pad_on_target(&pad_cols, &target, width);
    xor_bytes_in_place(&mut expected, &pad_val);

    let len = tag_cfg.bytes().min(expected.len());
    let mut diff = 0u8;
    for (&e, &t) in expected.iter().zip(tag.as_bytes()).take(len) {
        diff |= e ^ t;
    }
    diff == 0
}

/// Combines any t partial signatures (signer_index, sig_share, salt) via Lagrange interpolation
/// over GF(256) into a standard UOV signature (s || salt, P::SIG_BYTES bytes).
pub fn combine_shamir_partials<P: Params>(
    n: usize,
    t: usize,
    partials: &[(usize, &[u8], &[u8])],
) -> Result<Vec<u8>, Error> {
    if partials.len() != t || t == 0 || t > n || n > 255 {
        return Err(Error::InvalidQuorumSize {
            expected: t,
            actual: partials.len(),
        });
    }
    let salt = partials[0].2;
    if salt.len() != P::SALT_BYTES {
        return Err(Error::InconsistentShares);
    }
    let mut xs = Vec::with_capacity(t);
    let mut rows = Vec::with_capacity(t);
    for &(idx, sh, s) in partials {
        if idx >= n {
            return Err(Error::InvalidParticipant(idx));
        }
        if sh.len() != P::N || s != salt {
            return Err(Error::InconsistentShares);
        }
        let x = eval_point(idx);
        if xs.contains(&x) {
            return Err(Error::DuplicateParticipant(idx));
        }
        xs.push(x);
        rows.push(sh);
    }
    let weights = lagrange_weights_at(&xs, 0);
    let mut sig = gf256_linear_comb_slices(&weights, &rows, P::N);
    sig.extend_from_slice(salt);
    Ok(sig)
}

/// Combines `partials.len() >= t` partial signatures using Reed-Solomon Berlekamp-Welch decoding
/// over `GF(256)`, simultaneously recovering the UOV signature AND locating up to
/// `(partials.len() - t) / 2` Byzantine signer indices whose shares deviated from the degree-`(t-1)`
/// polynomial.
///
/// For `N5f1` committees (`n >= 5f + 1`) with quorum-intersection-safe signing polynomial
/// threshold `t = (n + f) / 2 + 1` (`3f + 1` for `n = 5f + 1`), collecting `(n - f) + b`
/// shares when `b <= f` Byzantine voters submit corrupted shares (guaranteed since
/// `offline + b <= f`) yields `>= f + b >= 2b` parity symbols, allowing Berlekamp-Welch to
/// uniquely recover the valid UOV signature and pinpoint all `b` cheaters with zero MACs.
pub fn combine_shamir_partials_with_blame<P: Params>(
    n: usize,
    t: usize,
    partials: &[(usize, &[u8], &[u8])],
) -> Result<(Vec<u8>, Vec<usize>), Error> {
    if partials.len() < t || t == 0 || t > n || n > 255 {
        return Err(Error::InvalidQuorumSize {
            expected: t,
            actual: partials.len(),
        });
    }
    if partials.len() == t {
        let sig = combine_shamir_partials::<P>(n, t, partials)?;
        return Ok((sig, Vec::new()));
    }

    // Majority salt wins (honest voters >= t > f always agree on the slot's salt).
    let mut salt_counts: Vec<(&[u8], usize)> = Vec::new();
    for &(_, _, s) in partials {
        if s.len() != P::SALT_BYTES {
            continue;
        }
        if let Some(entry) = salt_counts.iter_mut().find(|(k, _)| *k == s) {
            entry.1 += 1;
        } else {
            salt_counts.push((s, 1));
        }
    }
    let Some((salt, _)) = salt_counts.into_iter().max_by_key(|(_, c)| *c) else {
        return Err(Error::InconsistentShares);
    };

    let mut ids = Vec::with_capacity(partials.len());
    let mut rows = Vec::with_capacity(partials.len());
    let mut bad_salt_or_len = Vec::new();
    for &(idx, sh, s) in partials {
        if idx >= n {
            return Err(Error::InvalidParticipant(idx));
        }
        if ids.contains(&idx) || bad_salt_or_len.contains(&idx) {
            return Err(Error::DuplicateParticipant(idx));
        }
        if sh.len() != P::N || s != salt {
            bad_salt_or_len.push(idx);
            continue;
        }
        ids.push(idx);
        rows.push(sh);
    }
    if ids.len() < t {
        return Err(Error::InconsistentShares);
    }

    let code = RsCode::new(&ids, t - 1)?;
    let max_e = code.max_correctable_errors();
    let outcome = code.decode_with_blame(&rows, max_e)?;
    let mut sig = outcome.secret;
    sig.extend_from_slice(salt);
    let mut cheaters = outcome.cheaters;
    cheaters.extend(bad_salt_or_len);
    cheaters.sort_unstable();
    cheaters.dedup();
    Ok((sig, cheaters))
}

/// Dealer-generated key share for local testing and fixtures.
#[derive(Clone)]
pub struct KeyShare<P: Params> {
    /// Zero-based index 0..n.
    pub index: usize,
    /// Committee size n.
    pub n: usize,
    /// Signing threshold t.
    pub t: usize,
    /// Degree-(t-1) Shamir share of secret oil matrix O.
    pub o_share: Vec<u8>,
    _marker: PhantomData<P>,
}

impl<P: Params> Drop for KeyShare<P> {
    fn drop(&mut self) {
        self.o_share.zeroize();
    }
}

/// Trusted dealer key generation for tests and local fixtures (use P2P DKG in production).
pub fn deal<P: Params, R: CryptoRng>(
    rng: &mut R,
    n: usize,
    t: usize,
) -> Result<(Vec<u8>, Vec<KeyShare<P>>), Error> {
    if t == 0 || t > n || n > 255 {
        return Err(Error::InvalidThreshold { t, n });
    }
    let mut seed_pk = [0u8; 16];
    rng.fill_bytes(&mut seed_pk);
    let mut o_mat = vec![0u8; P::V * P::O];
    rng.fill_bytes(&mut o_mat);

    let (p1, p2) = expand_p1_p2::<P>(&seed_pk);
    let cpk = compact_public_key_from_o::<P>(&seed_pk, &p1, &p2, &o_mat);

    let ids: Vec<usize> = (0..n).collect();
    let o_shares = shamir_deal_gf256(rng, &o_mat, t - 1, &ids);
    o_mat.zeroize();

    let shares = o_shares
        .into_iter()
        .enumerate()
        .map(|(index, o_share)| KeyShare {
            index,
            n,
            t,
            o_share,
            _marker: PhantomData,
        })
        .collect();
    Ok((cpk, shares))
}

/// Local committee presignature generator for deterministic unit tests and fixtures.
pub struct CommitteeSession<P: Params> {
    n: usize,
    t: usize,
    epk: ExpandedPublicKey<P>,
    o_mat: Vec<u8>,
    l_mat: Vec<u8>,
    mac_keys: Vec<VerifierMacKey<P>>,
    mac_key_size: MacKeySize,
}

impl<P: Params> Drop for CommitteeSession<P> {
    fn drop(&mut self) {
        self.o_mat.zeroize();
        self.l_mat.zeroize();
    }
}

impl<P: Params> CommitteeSession<P> {
    /// Initializes a local test session from a quorum of t key shares and n verifier MAC keys
    /// using default 64-bit per-verifier MACs.
    pub fn new<S: Strategy>(
        cpk: &[u8],
        quorum_shares: &[KeyShare<P>],
        mac_keys: Vec<VerifierMacKey<P>>,
        _strategy: &S,
    ) -> Result<Self, Error> {
        Self::new_with_mac_size(cpk, quorum_shares, mac_keys, MacKeySize::Bits64)
    }

    /// Initializes a local test session with an explicit MAC key width.
    pub fn new_with_mac_size(
        cpk: &[u8],
        quorum_shares: &[KeyShare<P>],
        mac_keys: Vec<VerifierMacKey<P>>,
        mac_key_size: MacKeySize,
    ) -> Result<Self, Error> {
        let epk = ExpandedPublicKey::<P>::from_compact(cpk).ok_or(Error::InvalidPublicKey)?;
        if quorum_shares.is_empty() {
            return Err(Error::InconsistentShares);
        }
        let n = quorum_shares[0].n;
        let t = quorum_shares[0].t;
        if quorum_shares.len() != t || mac_keys.len() != n {
            return Err(Error::InvalidQuorumSize {
                expected: t,
                actual: quorum_shares.len(),
            });
        }
        let xs: Vec<u8> = quorum_shares.iter().map(|s| eval_point(s.index)).collect();
        let rows: Vec<&[u8]> = quorum_shares.iter().map(|s| s.o_share.as_slice()).collect();
        let w = lagrange_weights_at(&xs, 0);
        let o_mat = gf256_linear_comb_slices(&w, &rows, P::V * P::O);
        let l_mat = compute_l_from_o::<P>(epk.p1_bytes(), epk.p2_bytes(), &o_mat);
        Ok(Self {
            n,
            t,
            epk,
            o_mat,
            l_mat,
            mac_keys,
            mac_key_size,
        })
    }

    /// Generates one complete set of n Shamir presignature shares for a single signing slot.
    pub fn preprocess_one<R: CryptoRng, S: Strategy>(
        &self,
        rng: &mut R,
        _strategy: &S,
    ) -> Result<Vec<ShamirPresignatureShare<P>>, Error> {
        let mut salt = [0u8; 16];
        rng.fill_bytes(&mut salt);

        let mut v = vec![0u8; P::V];
        let a_inv;
        let y;
        loop {
            rng.fill_bytes(&mut v);
            let a_mat = uov_vinegar_times_l(&v, &self.l_mat, P::V, P::O, P::M);
            if let Some(inv) = gf256_invert_square(&a_mat, P::O) {
                a_inv = inv;
                y = uov_vinegar_quad_eval(self.epk.p1_bytes(), P::V, P::M, &v);
                break;
            }
        }

        let oa_inv = gf256_matmul(&self.o_mat, P::V, P::O, &a_inv, P::M);
        let x_y = gf256_matmul(&a_inv, P::O, P::M, &y, 1);
        let ox_y = gf256_matmul(&self.o_mat, P::V, P::O, &x_y, 1);

        let mut m0_cm = vec![0u8; (P::M + 1) * P::N];
        for col in 0..P::M {
            let dst = &mut m0_cm[col * P::N..(col + 1) * P::N];
            for r in 0..P::V {
                dst[r] = oa_inv[r * P::M + col];
            }
            for r in 0..P::O {
                dst[P::V + r] = a_inv[r * P::M + col];
            }
        }
        let c_dst = &mut m0_cm[P::M * P::N..(P::M + 1) * P::N];
        for r in 0..P::V {
            c_dst[r] = v[r] ^ ox_y[r];
        }
        c_dst[P::V..P::V + P::O].copy_from_slice(&x_y[..P::O]);

        let ids: Vec<usize> = (0..self.n).collect();
        let m_shares = shamir_deal_gf256(rng, &m0_cm, self.t - 1, &ids);
        m0_cm.zeroize();

        let w = self.mac_key_size.bytes();
        let mut pad_seeds = vec![vec![[0u8; 16]; self.n]; self.n];
        for v_seeds in &mut pad_seeds {
            for s in v_seeds.iter_mut() {
                rng.fill_bytes(s);
            }
        }

        let mut out = Vec::with_capacity(self.n);
        for (j, m_cm) in m_shares.into_iter().enumerate() {
            let mut tag_cols = Vec::with_capacity(self.n);
            for v_idx in 0..self.n {
                let ap = self.mac_keys[v_idx].alpha_pows_bytes(self.mac_key_size);
                let mut mac = match self.mac_key_size {
                    MacKeySize::Bits32 => eval_bdoz_mac_gf32::<P>(&m_cm, P::M + 1, ap),
                    MacKeySize::Bits64 => eval_bdoz_mac_gf64::<P>(&m_cm, P::M + 1, ap),
                    MacKeySize::Bits128 => eval_bdoz_mac_gf128::<P>(&m_cm, P::M + 1, ap),
                };
                let pad = expand_verifier_pad::<P>(&pad_seeds[v_idx][j], w);
                xor_bytes_in_place(&mut mac, &pad);
                tag_cols.push(mac);
            }
            out.push(ShamirPresignatureShare::from_distributed(
                j,
                self.n,
                self.t,
                salt,
                m_cm,
                w,
                tag_cols,
                pad_seeds[j].clone(),
            ));
        }
        Ok(out)
    }

    /// Generates one complete set of `n` Shamir presignature shares with `mac_width == 0`
    /// (optimistic no-MAC mode, e.g. for `N5f1` Reed-Solomon online blame).
    pub fn preprocess_one_no_mac<R: CryptoRng>(
        &self,
        rng: &mut R,
        poly_threshold: usize,
    ) -> Result<Vec<ShamirPresignatureShare<P>>, Error> {
        if poly_threshold == 0 || poly_threshold > self.n {
            return Err(Error::InvalidThreshold {
                t: poly_threshold,
                n: self.n,
            });
        }
        let mut salt = [0u8; 16];
        rng.fill_bytes(&mut salt);

        let mut v = vec![0u8; P::V];
        let a_inv;
        let y;
        loop {
            rng.fill_bytes(&mut v);
            let a_mat = uov_vinegar_times_l(&v, &self.l_mat, P::V, P::O, P::M);
            if let Some(inv) = gf256_invert_square(&a_mat, P::O) {
                a_inv = inv;
                y = uov_vinegar_quad_eval(self.epk.p1_bytes(), P::V, P::M, &v);
                break;
            }
        }

        let oa_inv = gf256_matmul(&self.o_mat, P::V, P::O, &a_inv, P::M);
        let x_y = gf256_matmul(&a_inv, P::O, P::M, &y, 1);
        let ox_y = gf256_matmul(&self.o_mat, P::V, P::O, &x_y, 1);

        let mut m0_cm = vec![0u8; (P::M + 1) * P::N];
        for col in 0..P::M {
            let dst = &mut m0_cm[col * P::N..(col + 1) * P::N];
            for r in 0..P::V {
                dst[r] = oa_inv[r * P::M + col];
            }
            for r in 0..P::O {
                dst[P::V + r] = a_inv[r * P::M + col];
            }
        }
        let c_dst = &mut m0_cm[P::M * P::N..(P::M + 1) * P::N];
        for r in 0..P::V {
            c_dst[r] = v[r] ^ ox_y[r];
        }
        c_dst[P::V..P::V + P::O].copy_from_slice(&x_y[..P::O]);

        let ids: Vec<usize> = (0..self.n).collect();
        let m_shares = shamir_deal_gf256(rng, &m0_cm, poly_threshold - 1, &ids);
        m0_cm.zeroize();

        Ok(m_shares
            .into_iter()
            .enumerate()
            .map(|(j, m_cm)| {
                ShamirPresignatureShare::from_distributed(
                    j,
                    self.n,
                    poly_threshold,
                    salt,
                    m_cm,
                    0,
                    Vec::new(),
                    Vec::new(),
                )
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vinaigrette::params::{UovIII, UovIp};
    use commonware_parallel::Sequential;
    use commonware_utils::test_rng;

    fn test_threshold_roundtrip<P: Params>(n: usize, t: usize, cfg: MacTagConfig) {
        let mut rng = test_rng();
        let (cpk, shares) = deal::<P, _>(&mut rng, n, t).unwrap();
        let epk = ExpandedPublicKey::<P>::from_compact(&cpk).unwrap();
        let mac_keys: Vec<_> = (0..n)
            .map(|_| VerifierMacKey::<P>::random(&mut rng))
            .collect();
        let session = CommitteeSession::<P>::new_with_mac_size(
            &cpk,
            &shares[..t],
            mac_keys.clone(),
            cfg.key_size(),
        )
        .unwrap();
        let presigs = session.preprocess_one(&mut rng, &Sequential).unwrap();
        let msg = b"threshold uov roundtrip message";
        let partials: Vec<_> = presigs
            .iter()
            .map(|ps| partial_sign_shamir_raw(ps, msg, cfg))
            .collect();

        for v in 0..n {
            for j in 0..n {
                assert!(verify_partial_mac_raw::<P>(
                    &mac_keys[v],
                    &presigs[v].verifier_pad_seeds[j],
                    &presigs[j].salt,
                    msg,
                    &partials[j].0,
                    &partials[j].1[v],
                    cfg
                ));
                let mut bad = partials[j].0.clone();
                bad[0] ^= 1;
                assert!(!verify_partial_mac_raw::<P>(
                    &mac_keys[v],
                    &presigs[v].verifier_pad_seeds[j],
                    &presigs[j].salt,
                    msg,
                    &bad,
                    &partials[j].1[v],
                    cfg
                ));
            }
        }

        let quorum: Vec<(usize, &[u8], &[u8])> = (n - t..n)
            .map(|j| (j, partials[j].0.as_slice(), presigs[j].salt.as_slice()))
            .collect();
        let sig = combine_shamir_partials::<P>(n, t, &quorum).unwrap();
        assert!(epk.verify_raw(msg, &sig));
    }

    #[test]
    fn uov_ip_and_uov_iii_threshold_sign_and_mac_verify() {
        test_threshold_roundtrip::<UovIp>(7, 5, MacTagConfig::Compact64);
        test_threshold_roundtrip::<UovIp>(7, 5, MacTagConfig::Short { bytes: 4 });
        test_threshold_roundtrip::<UovIII>(7, 5, MacTagConfig::Full);
        test_threshold_roundtrip::<UovIII>(10, 7, MacTagConfig::Compact64);
    }

    #[test]
    fn uov_ip_large_committee_n50_threshold_sign() {
        test_threshold_roundtrip::<UovIp>(50, 33, MacTagConfig::Compact64);
    }
}
