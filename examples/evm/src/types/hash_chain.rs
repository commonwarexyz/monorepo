//! Stateful one-time WOTS+C hash-chain account signatures (128-bit truncated BLAKE3).
//!
//! Scheme overview:
//! - 16 hash chains of 255 steps each, 16-byte (128-bit) truncated BLAKE3 values.
//! - Asymmetric target-sum Winternitz (WOTS+C): `H(label || counter_le || salt || next_key_hash || tx_digest)[..16]`
//!   must have byte-sum equal to 2,585 (shifted toward chain ends from midpoint 2,040),
//!   eliminating checksum chains and cutting verification work by 27% (1,495 step hashes per signature)
//!   at full 128-bit security (~3,978 average salt tries).
//! - Per-step domain separation (RFC 8554 LMS style, little-endian word-aligned):
//!   `H(label[16] || counter_le[8] || val[16] || chain_idx[1] || pos[1])[..16]` (42 bytes,
//!   single 64-byte BLAKE3 compression block).
//! - Steady-state per-transaction auth payload: 288 bytes (16 B `next_key_hash` + 256 B chains + 16 B salt).
//! - Batch verification pools chains across signatures to drive Commonware's 16-lane
//!   AVX-512 `Blake3::step_wots_x16` kernel at near-100% lane utilization.

use ahash::AHashMap;
use alloy_primitives::Address;
use bytes::BufMut;
use commonware_codec::{Buf, Error as CodecError, FixedSize, Read, Write};
use commonware_cryptography::{Blake3, Hasher as _, blake3::WotsLanesX16};
use commonware_parallel::{Sequential, Strategy};
use commonware_utils::sync::RwLock;
use std::collections::BTreeMap;

/// Number of Winternitz hash chains per signature.
pub const HASH_CHAIN_CHAINS: usize = 16;

/// Maximum position (number of step hashes) along each chain (0..=255).
pub const HASH_CHAIN_STEPS: u8 = 255;

/// Fixed asymmetric WOTS+C target sum across all 16 message digest bytes.
///
/// Shifting the target sum above the midpoint (2,040 -> 2,585) moves chain
/// steps from verifier to signer with no format change and identical 2^-128
/// forgery security, cutting verifier work by 27% (1,495 step hashes).
pub const HASH_CHAIN_TARGET_SUM: u32 = 2_585;

/// Truncated hash width in bytes (128-bit security).
pub const HASH_CHAIN_LEN: usize = 16;

/// Encoded size of a [`HashChainSig`]: 16 * 16 B chains + 16 B salt = 272 B.
pub const HASH_CHAIN_SIG_SIZE: usize = HASH_CHAIN_CHAINS * HASH_CHAIN_LEN + HASH_CHAIN_LEN;

/// Encoded size of steady-state authentication data: 16 B next_key_hash + 272 B sig = 288 B.
pub const HASH_CHAIN_AUTH_SIZE: usize = HASH_CHAIN_LEN + HASH_CHAIN_SIG_SIZE;

const MSG_INPUT_LEN: usize = 16 + 8 + 16 + 16 + 32; // 88 bytes
const PK_INPUT_LEN: usize = 16 + 8 + HASH_CHAIN_CHAINS * HASH_CHAIN_LEN; // 280 bytes

/// Fixed-size 272-byte WOTS+C hash-chain signature (16 * 16 B chain values + 16 B salt).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashChainSig {
    /// Intermediate chain values at positions d_0..d_15.
    pub chains: [[u8; HASH_CHAIN_LEN]; HASH_CHAIN_CHAINS],
    /// 16-byte grinding salt achieving sum(digits) == HASH_CHAIN_TARGET_SUM (2,585).
    pub salt: [u8; HASH_CHAIN_LEN],
}

impl FixedSize for HashChainSig {
    const SIZE: usize = HASH_CHAIN_SIG_SIZE;
}

impl Write for HashChainSig {
    fn write(&self, buf: &mut impl BufMut) {
        for chain in &self.chains {
            buf.put_slice(chain);
        }
        buf.put_slice(&self.salt);
    }
}

impl Read for HashChainSig {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        if buf.remaining() < HASH_CHAIN_SIG_SIZE {
            return Err(CodecError::EndOfBuffer);
        }
        let mut raw = [0u8; HASH_CHAIN_SIG_SIZE];
        buf.copy_to_slice(&mut raw);
        let mut chains = [[0u8; HASH_CHAIN_LEN]; HASH_CHAIN_CHAINS];
        for (i, chain) in chains.iter_mut().enumerate() {
            let off = i * HASH_CHAIN_LEN;
            chain.copy_from_slice(&raw[off..off + HASH_CHAIN_LEN]);
        }
        let mut salt = [0u8; HASH_CHAIN_LEN];
        salt.copy_from_slice(&raw[HASH_CHAIN_CHAINS * HASH_CHAIN_LEN..HASH_CHAIN_SIG_SIZE]);
        Ok(Self { chains, salt })
    }
}

/// Derives the 20-byte EVM address of a hash-chain account from its immutable
/// (label, K_0) pair: BLAKE3(label || K_0)[12..32].
#[inline]
pub fn derive_hash_chain_address(
    label: &[u8; HASH_CHAIN_LEN],
    initial_key_hash: &[u8; HASH_CHAIN_LEN],
) -> Address {
    let mut buf = [0u8; 32];
    buf[..16].copy_from_slice(label);
    buf[16..32].copy_from_slice(initial_key_hash);
    let digest = Blake3::hash(&[&buf]);
    Address::from_slice(&digest.as_ref()[12..32])
}

#[inline]
fn build_msg_input(
    label: &[u8; 16],
    counter: u64,
    salt: &[u8; 16],
    next_key_hash: &[u8; 16],
    tx_digest: &[u8],
) -> [u8; MSG_INPUT_LEN] {
    let mut buf = [0u8; MSG_INPUT_LEN];
    buf[0..16].copy_from_slice(label);
    buf[16..24].copy_from_slice(&counter.to_le_bytes());
    buf[24..40].copy_from_slice(salt);
    buf[40..56].copy_from_slice(next_key_hash);
    let copy_len = tx_digest.len().min(32);
    buf[56..56 + copy_len].copy_from_slice(&tx_digest[..copy_len]);
    buf
}

#[inline]
const fn prefix_words(label: &[u8; 16], counter: u64) -> [u32; 6] {
    let c = counter.to_le_bytes();
    [
        u32::from_le_bytes([label[0], label[1], label[2], label[3]]),
        u32::from_le_bytes([label[4], label[5], label[6], label[7]]),
        u32::from_le_bytes([label[8], label[9], label[10], label[11]]),
        u32::from_le_bytes([label[12], label[13], label[14], label[15]]),
        u32::from_le_bytes([c[0], c[1], c[2], c[3]]),
        u32::from_le_bytes([c[4], c[5], c[6], c[7]]),
    ]
}

#[inline]
const fn set_wots_lane_from_keys(
    lanes: &mut WotsLanesX16,
    lane: usize,
    sig_keys: &[[u32; 16]; 8],
    chain_idx: usize,
    pos: u8,
    val: &[u8; 16],
) {
    lanes.key[0][lane] = sig_keys[0][chain_idx];
    lanes.key[1][lane] = sig_keys[1][chain_idx];
    lanes.key[2][lane] = sig_keys[2][chain_idx];
    lanes.key[3][lane] = sig_keys[3][chain_idx];
    lanes.key[4][lane] = sig_keys[4][chain_idx];
    lanes.key[5][lane] = sig_keys[5][chain_idx];
    lanes.key[6][lane] = sig_keys[6][chain_idx];
    lanes.key[7][lane] = sig_keys[7][chain_idx];
    lanes.val[0][lane] = u32::from_le_bytes([val[0], val[1], val[2], val[3]]);
    lanes.val[1][lane] = u32::from_le_bytes([val[4], val[5], val[6], val[7]]);
    lanes.val[2][lane] = u32::from_le_bytes([val[8], val[9], val[10], val[11]]);
    lanes.val[3][lane] = u32::from_le_bytes([val[12], val[13], val[14], val[15]]);
    lanes.pos[lane] = pos as u32;
}

#[inline]
const fn set_wots_val_pos(lanes: &mut WotsLanesX16, lane: usize, pos: u8, val: &[u8; 16]) {
    lanes.val[0][lane] = u32::from_le_bytes([val[0], val[1], val[2], val[3]]);
    lanes.val[1][lane] = u32::from_le_bytes([val[4], val[5], val[6], val[7]]);
    lanes.val[2][lane] = u32::from_le_bytes([val[8], val[9], val[10], val[11]]);
    lanes.val[3][lane] = u32::from_le_bytes([val[12], val[13], val[14], val[15]]);
    lanes.pos[lane] = pos as u32;
}

#[inline]
fn extract_wots_lane(lanes: &WotsLanesX16, lane: usize, out: &mut [u8; 16]) {
    out[0..4].copy_from_slice(&lanes.val[0][lane].to_le_bytes());
    out[4..8].copy_from_slice(&lanes.val[1][lane].to_le_bytes());
    out[8..12].copy_from_slice(&lanes.val[2][lane].to_le_bytes());
    out[12..16].copy_from_slice(&lanes.val[3][lane].to_le_bytes());
}

#[inline]
fn extract_wots_key(lanes: &WotsLanesX16, lane: usize) -> [u8; 32] {
    let mut key = [0u8; 32];
    for w in 0..8 {
        key[w * 4..w * 4 + 4].copy_from_slice(&lanes.key[w][lane].to_le_bytes());
    }
    key
}

#[inline]
fn build_step_buf(pos: u32, val: &[u8; 16]) -> [u8; 64] {
    let mut buf = [0u8; 64];
    buf[44..60].copy_from_slice(val);
    buf[60..64].copy_from_slice(&pos.to_le_bytes());
    buf
}

#[inline]
fn build_pk_input(
    label: &[u8; 16],
    counter: u64,
    ends: &[[u8; 16]; HASH_CHAIN_CHAINS],
) -> [u8; PK_INPUT_LEN] {
    let mut buf = [0u8; PK_INPUT_LEN];
    buf[0..16].copy_from_slice(label);
    buf[16..24].copy_from_slice(&counter.to_le_bytes());
    for (i, end) in ends.iter().enumerate() {
        let off = 24 + i * 16;
        buf[off..off + 16].copy_from_slice(end);
    }
    buf
}

#[inline]
fn digit_sum(digits: &[u8; 16]) -> u32 {
    let mut sum = 0u32;
    for &b in digits {
        sum += b as u32;
    }
    sum
}

/// Deterministic wallet/signer for a WOTS+C hash-chain account.
#[derive(Clone, Debug)]
pub struct HashChainAccount {
    master_seed: [u8; 32],
    label: [u8; HASH_CHAIN_LEN],
    initial_key_hash: [u8; HASH_CHAIN_LEN],
    address: Address,
}

impl HashChainAccount {
    /// Derives a deterministic hash-chain account from a 64-bit seed.
    pub fn from_seed(seed: u64) -> Self {
        let master = Blake3::hash(&[b"_COMMONWARE_EVM_HC_MASTER_V1", &seed.to_le_bytes()]);
        let mut master_seed = [0u8; 32];
        master_seed.copy_from_slice(master.as_ref());
        Self::from_master_seed(master_seed)
    }

    /// Derives a deterministic hash-chain account from a 32-byte master seed.
    pub fn from_master_seed(master_seed: [u8; 32]) -> Self {
        let lbl_digest = Blake3::hash(&[b"_COMMONWARE_EVM_HC_LABEL_V1", &master_seed]);
        let mut label = [0u8; 16];
        label.copy_from_slice(&lbl_digest.as_ref()[..16]);
        let initial_key_hash = Self::derive_key_hash_raw(&master_seed, &label, 0);
        let address = derive_hash_chain_address(&label, &initial_key_hash);
        Self {
            master_seed,
            label,
            initial_key_hash,
            address,
        }
    }

    /// Returns the account's 16-byte random label.
    #[inline]
    pub const fn label(&self) -> [u8; HASH_CHAIN_LEN] {
        self.label
    }

    /// Returns the account's initial key hash K_0.
    #[inline]
    pub const fn initial_key_hash(&self) -> [u8; HASH_CHAIN_LEN] {
        self.initial_key_hash
    }

    /// Returns the account's 20-byte EVM address SHA256(label || K_0)[12..32].
    #[inline]
    pub const fn address(&self) -> Address {
        self.address
    }

    fn secret_starts_for(master_seed: &[u8; 32], counter: u64) -> [[u8; 16]; HASH_CHAIN_CHAINS] {
        let counter_le = counter.to_le_bytes();
        let mut inp = [0u8; 41];
        inp[0..32].copy_from_slice(master_seed);
        inp[32..40].copy_from_slice(&counter_le);
        let mut starts = [[0u8; 16]; HASH_CHAIN_CHAINS];
        for (i, start) in starts.iter_mut().enumerate() {
            inp[40] = i as u8;
            let d = Blake3::hash(&[&inp]);
            start.copy_from_slice(&d.as_ref()[..16]);
        }
        starts
    }

    fn derive_key_hash_raw(master_seed: &[u8; 32], label: &[u8; 16], counter: u64) -> [u8; 16] {
        let pfx = prefix_words(label, counter);
        let starts = Self::secret_starts_for(master_seed, counter);
        let mut lanes = WotsLanesX16::default();
        Blake3::derive_chain_keys_x16(&pfx, &mut lanes.key);
        for (i, start) in starts.iter().enumerate() {
            set_wots_val_pos(&mut lanes, i, 0, start);
        }
        Blake3::step_wots_x16(&mut lanes, HASH_CHAIN_STEPS as usize);
        let mut ends = [[0u8; 16]; HASH_CHAIN_CHAINS];
        for (i, end) in ends.iter_mut().enumerate() {
            extract_wots_lane(&lanes, i, end);
        }
        let pk_in = build_pk_input(label, counter, &ends);
        let pk_d = Blake3::hash(&[&pk_in]);
        let mut out = [0u8; 16];
        out.copy_from_slice(&pk_d.as_ref()[..16]);
        out
    }

    /// Computes key hash K_counter using 16-lane AVX-512 Blake3::step_wots_x16.
    pub fn key_hash(&self, counter: u64) -> [u8; HASH_CHAIN_LEN] {
        if counter == 0 {
            return self.initial_key_hash;
        }
        Self::derive_key_hash_raw(&self.master_seed, &self.label, counter)
    }

    /// Computes K_{start} .. K_{start + count - 1} using 16-lane AVX-512 Blake3::step_wots_x16.
    pub fn key_hashes_range(&self, start_counter: u64, count: usize) -> Vec<[u8; HASH_CHAIN_LEN]> {
        let mut out = Vec::with_capacity(count);
        for k in 0..count {
            out.push(self.key_hash(start_counter + k as u64));
        }
        out
    }

    /// Signs (counter, next_key_hash, tx_digest) using WOTS+C (fixed target sum = 2,040),
    /// using AVX-512 x16 BLAKE3 chain walking.
    pub fn sign(
        &self,
        counter: u64,
        next_key_hash: [u8; HASH_CHAIN_LEN],
        tx_digest: &[u8],
    ) -> HashChainSig {
        let base_salt_d = Blake3::hash(&[
            b"_COMMONWARE_EVM_HC_SALT_V1",
            &self.master_seed,
            &counter.to_le_bytes(),
            &next_key_hash,
            tx_digest,
        ]);
        let mut salt_base = [0u8; 16];
        salt_base.copy_from_slice(&base_salt_d.as_ref()[..16]);

        let base_msg = build_msg_input(&self.label, counter, &salt_base, &next_key_hash, tx_digest);
        let mut msg_bufs = [base_msg; 16];
        let mut salts = [salt_base; 16];
        let mut attempt: u64 = 0;
        let (winning_salt, winning_digits) = 'grind: loop {
            for lane in 0..16 {
                let mut s = salt_base;
                let n_le = (attempt + lane as u64).to_le_bytes();
                for j in 0..8 {
                    s[j] ^= n_le[j];
                }
                salts[lane] = s;
                msg_bufs[lane][24..40].copy_from_slice(&s);
            }
            let slices: [&[u8]; 16] = std::array::from_fn(|i| msg_bufs[i].as_slice());
            let digests = Blake3::hash_many(&slices, &Sequential);
            for (lane, d) in digests.iter().enumerate() {
                let mut digits = [0u8; 16];
                digits.copy_from_slice(&d.as_ref()[..16]);
                if digit_sum(&digits) == HASH_CHAIN_TARGET_SUM {
                    break 'grind (salts[lane], digits);
                }
            }
            attempt += 16;
        };

        let pfx = prefix_words(&self.label, counter);
        let starts = Self::secret_starts_for(&self.master_seed, counter);
        let mut chains = starts;
        let mut lanes = WotsLanesX16::default();
        Blake3::derive_chain_keys_x16(&pfx, &mut lanes.key);
        let mut rem = [0u16; HASH_CHAIN_CHAINS];
        let mut active = 0usize;
        for (i, &target) in winning_digits.iter().enumerate() {
            set_wots_val_pos(&mut lanes, i, 0, &starts[i]);
            rem[i] = target as u16;
            if target > 0 {
                active += 1;
            }
        }
        while active >= 2 {
            let mut min_step = u16::MAX;
            for &r in &rem {
                if r > 0 && r < min_step {
                    min_step = r;
                }
            }
            Blake3::step_wots_x16(&mut lanes, min_step as usize);
            for i in 0..HASH_CHAIN_CHAINS {
                if rem[i] > 0 {
                    rem[i] -= min_step;
                    if rem[i] == 0 {
                        extract_wots_lane(&lanes, i, &mut chains[i]);
                        active -= 1;
                    }
                }
            }
        }
        for i in 0..HASH_CHAIN_CHAINS {
            if rem[i] > 0 {
                let mut cur = [0u8; 16];
                extract_wots_lane(&lanes, i, &mut cur);
                let key = extract_wots_key(&lanes, i);
                let mut buf = build_step_buf(lanes.pos[i], &cur);
                Blake3::step_chain_single(&key, &mut buf, rem[i] as usize);
                chains[i].copy_from_slice(&buf[44..60]);
            }
        }

        HashChainSig {
            chains,
            salt: winning_salt,
        }
    }
}

/// Borrowed inputs for verifying one WOTS+C hash-chain transaction signature.
pub struct HashChainVerifyItem<'a> {
    pub label: [u8; HASH_CHAIN_LEN],
    pub counter: u64,
    pub next_key_hash: [u8; HASH_CHAIN_LEN],
    pub expected_key_hash: [u8; HASH_CHAIN_LEN],
    pub tx_digest: &'a [u8],
    pub sig: &'a HashChainSig,
}

/// Owned inputs for verifying one WOTS+C hash-chain signature on a background worker.
#[derive(Clone, Debug)]
pub struct OwnedHashChainVerifyItem {
    pub label: [u8; HASH_CHAIN_LEN],
    pub counter: u64,
    pub next_key_hash: [u8; HASH_CHAIN_LEN],
    pub expected_key_hash: [u8; HASH_CHAIN_LEN],
    pub tx_digest: [u8; 32],
    pub sig: HashChainSig,
}

impl OwnedHashChainVerifyItem {
    #[inline]
    pub const fn as_borrowed(&self) -> HashChainVerifyItem<'_> {
        HashChainVerifyItem {
            label: self.label,
            counter: self.counter,
            next_key_hash: self.next_key_hash,
            expected_key_hash: self.expected_key_hash,
            tx_digest: &self.tx_digest,
            sig: &self.sig,
        }
    }
}

/// Verifies a single WOTS+C hash-chain signature against expected_key_hash.
pub fn verify_hash_chain_one(item: &HashChainVerifyItem<'_>) -> bool {
    let msg_in = build_msg_input(
        &item.label,
        item.counter,
        &item.sig.salt,
        &item.next_key_hash,
        item.tx_digest,
    );
    let msg_d = Blake3::hash(&[&msg_in]);
    let mut digits = [0u8; 16];
    digits.copy_from_slice(&msg_d.as_ref()[..16]);
    if digit_sum(&digits) != HASH_CHAIN_TARGET_SUM {
        return false;
    }

    let pfx = prefix_words(&item.label, item.counter);
    let mut ends = item.sig.chains;
    let mut lanes = WotsLanesX16::default();
    Blake3::derive_chain_keys_x16(&pfx, &mut lanes.key);
    let mut rem = [0u16; HASH_CHAIN_CHAINS];
    let mut active = 0usize;
    for (i, &d) in digits.iter().enumerate() {
        let r = (HASH_CHAIN_STEPS - d) as u16;
        set_wots_val_pos(&mut lanes, i, d, &item.sig.chains[i]);
        rem[i] = r;
        if r > 0 {
            active += 1;
        }
    }
    while active >= 2 {
        let mut min_step = u16::MAX;
        for &r in &rem {
            if r > 0 && r < min_step {
                min_step = r;
            }
        }
        Blake3::step_wots_x16(&mut lanes, min_step as usize);
        for i in 0..HASH_CHAIN_CHAINS {
            if rem[i] > 0 {
                rem[i] -= min_step;
                if rem[i] == 0 {
                    extract_wots_lane(&lanes, i, &mut ends[i]);
                    active -= 1;
                }
            }
        }
    }
    for i in 0..HASH_CHAIN_CHAINS {
        if rem[i] > 0 {
            let mut cur = [0u8; 16];
            extract_wots_lane(&lanes, i, &mut cur);
            let key = extract_wots_key(&lanes, i);
            let mut buf = build_step_buf(lanes.pos[i], &cur);
            Blake3::step_chain_single(&key, &mut buf, rem[i] as usize);
            ends[i].copy_from_slice(&buf[44..60]);
        }
    }

    let pk_in = build_pk_input(&item.label, item.counter, &ends);
    let pk_d = Blake3::hash(&[&pk_in]);
    pk_d.as_ref()[..16] == item.expected_key_hash
}

const VERIFY_CHUNK_SIZE: usize = 64;

/// Zero-allocation, lane-refilling 16-wide AVX-512 WOTS+C chunk verifier.
///
/// Chains are exact-sorted by `start_pos` (256-bucket counting sort) so all 16
/// active lanes have nearly identical remaining step counts, maximizing `min_step`
/// inside `Sha256::step_wots_x16` (minimizing refills and Round 0..5 precomputes).
fn verify_hash_chain_chunk(chunk: &[HashChainVerifyItem<'_>]) -> Vec<bool> {
    let n = chunk.len();
    if n == 0 {
        return Vec::new();
    }
    if n == 1 {
        return vec![verify_hash_chain_one(&chunk[0])];
    }
    debug_assert!(n <= VERIFY_CHUNK_SIZE);

    let mut msg_digests = [[0u8; 16]; VERIFY_CHUNK_SIZE];
    {
        let mut msg_bufs = [[0u8; MSG_INPUT_LEN]; 16];
        let mut base = 0usize;
        while base < n {
            let take = (n - base).min(16);
            for j in 0..take {
                let item = &chunk[base + j];
                msg_bufs[j] = build_msg_input(
                    &item.label,
                    item.counter,
                    &item.sig.salt,
                    &item.next_key_hash,
                    item.tx_digest,
                );
            }
            let digests = Blake3::hash_many(&msg_bufs[..take], &Sequential);
            for j in 0..take {
                msg_digests[base + j].copy_from_slice(&digests[j].as_ref()[..16]);
            }
            base += take;
        }
    }

    let mut sum_ok = [false; VERIFY_CHUNK_SIZE];
    let mut ends = [[[0u8; 16]; HASH_CHAIN_CHAINS]; VERIFY_CHUNK_SIZE];
    let mut sig_keys = [[[0u32; 16]; 8]; VERIFY_CHUNK_SIZE];

    // Exact 256-bucket counting sort by `start_pos` (ascending pos = descending remaining steps)
    // so all 16 active SIMD lanes run together for ~100-250 steps per refill.
    #[derive(Clone, Copy, Default)]
    struct ChainJob {
        item_idx: u16,
        chain_idx: u8,
        start_pos: u8,
    }
    const MAX_JOBS: usize = VERIFY_CHUNK_SIZE * HASH_CHAIN_CHAINS;
    let mut raw_jobs = [ChainJob::default(); MAX_JOBS];
    let mut bucket_counts = [0u16; 256];
    let mut total_jobs = 0usize;

    for (idx, (item, digits)) in chunk.iter().zip(&msg_digests[..n]).enumerate() {
        ends[idx] = item.sig.chains;
        if digit_sum(digits) != HASH_CHAIN_TARGET_SUM {
            continue;
        }
        sum_ok[idx] = true;
        let pfx = prefix_words(&item.label, item.counter);
        Blake3::derive_chain_keys_x16(&pfx, &mut sig_keys[idx]);
        for (c_idx, &pos) in digits.iter().enumerate() {
            if pos < HASH_CHAIN_STEPS {
                raw_jobs[total_jobs] = ChainJob {
                    item_idx: idx as u16,
                    chain_idx: c_idx as u8,
                    start_pos: pos,
                };
                bucket_counts[pos as usize] += 1;
                total_jobs += 1;
            }
        }
    }

    let mut bucket_offsets = [0u16; 256];
    let mut acc = 0u16;
    for b in 0..256 {
        bucket_offsets[b] = acc;
        acc += bucket_counts[b];
    }
    let mut jobs = [ChainJob::default(); MAX_JOBS];
    for job in &raw_jobs[..total_jobs] {
        let b = job.start_pos as usize;
        let off = bucket_offsets[b] as usize;
        jobs[off] = *job;
        bucket_offsets[b] += 1;
    }

    // 16-lane word-major AVX-512 refill-in-place state (832 bytes, 100% L1D hot).
    let mut lanes = WotsLanesX16::default();
    let mut lane_rem = [0u16; 16];
    let mut lane_item = [0u16; 16];
    let mut lane_chain = [0u8; 16];
    let mut next_job = 0usize;
    let mut active_lanes = 0usize;

    for lane in 0..16 {
        if next_job < total_jobs {
            let job = jobs[next_job];
            next_job += 1;
            let ii = job.item_idx as usize;
            let ci = job.chain_idx as usize;
            set_wots_lane_from_keys(
                &mut lanes,
                lane,
                &sig_keys[ii],
                ci,
                job.start_pos,
                &chunk[ii].sig.chains[ci],
            );
            lane_rem[lane] = (HASH_CHAIN_STEPS - job.start_pos) as u16;
            lane_item[lane] = job.item_idx;
            lane_chain[lane] = job.chain_idx;
            active_lanes += 1;
        }
    }

    while active_lanes >= 2 {
        let mut min_step = u16::MAX;
        for &r in &lane_rem {
            if r > 0 && r < min_step {
                min_step = r;
            }
        }
        Blake3::step_wots_x16(&mut lanes, min_step as usize);
        for lane in 0..16 {
            let r = lane_rem[lane];
            if r > 0 {
                let nr = r - min_step;
                if nr == 0 {
                    extract_wots_lane(
                        &lanes,
                        lane,
                        &mut ends[lane_item[lane] as usize][lane_chain[lane] as usize],
                    );
                    if next_job < total_jobs {
                        let job = jobs[next_job];
                        next_job += 1;
                        let ii = job.item_idx as usize;
                        let ci = job.chain_idx as usize;
                        set_wots_lane_from_keys(
                            &mut lanes,
                            lane,
                            &sig_keys[ii],
                            ci,
                            job.start_pos,
                            &chunk[ii].sig.chains[ci],
                        );
                        lane_rem[lane] = (HASH_CHAIN_STEPS - job.start_pos) as u16;
                        lane_item[lane] = job.item_idx;
                        lane_chain[lane] = job.chain_idx;
                    } else {
                        lane_rem[lane] = 0;
                        active_lanes -= 1;
                    }
                } else {
                    lane_rem[lane] = nr;
                }
            }
        }
    }

    for lane in 0..16 {
        let r = lane_rem[lane];
        if r > 0 {
            let ii = lane_item[lane] as usize;
            let ci = lane_chain[lane] as usize;
            let mut cur = [0u8; 16];
            extract_wots_lane(&lanes, lane, &mut cur);
            let key = extract_wots_key(&lanes, lane);
            let mut buf = build_step_buf(lanes.pos[lane], &cur);
            Blake3::step_chain_single(&key, &mut buf, r as usize);
            ends[ii][ci].copy_from_slice(&buf[44..60]);
        }
    }

    let mut out = vec![false; n];
    let mut pk_bufs = [[0u8; PK_INPUT_LEN]; 16];
    let mut pk_idxs = [0usize; 16];
    let mut pending = 0usize;
    for (idx, item) in chunk.iter().enumerate() {
        if sum_ok[idx] {
            pk_bufs[pending] = build_pk_input(&item.label, item.counter, &ends[idx]);
            pk_idxs[pending] = idx;
            pending += 1;
            if pending == 16 {
                let digests = Blake3::hash_many(&pk_bufs[..16], &Sequential);
                for j in 0..16 {
                    let i = pk_idxs[j];
                    out[i] = digests[j].as_ref()[..16] == chunk[i].expected_key_hash;
                }
                pending = 0;
            }
        }
    }
    if pending > 0 {
        let digests = Blake3::hash_many(&pk_bufs[..pending], &Sequential);
        for j in 0..pending {
            let i = pk_idxs[j];
            out[i] = digests[j].as_ref()[..16] == chunk[i].expected_key_hash;
        }
    }
    out
}

/// Verifies a slice of WOTS+C signatures in parallel across strategy using
/// zero-allocation, lane-refilling 16-wide AVX-512 chunks.
pub fn verify_hash_chain_batch_parallel<S: Strategy>(
    items: &[HashChainVerifyItem<'_>],
    strategy: &S,
) -> Vec<bool> {
    if items.is_empty() {
        return Vec::new();
    }
    if items.len() <= VERIFY_CHUNK_SIZE {
        return verify_hash_chain_chunk(items);
    }
    let chunks: Vec<&[HashChainVerifyItem<'_>]> = items.chunks(VERIFY_CHUNK_SIZE).collect();
    let results = strategy.map_collect_vec(&chunks, |chunk| verify_hash_chain_chunk(chunk));
    let mut out = Vec::with_capacity(items.len());
    for res in results {
        out.extend(res);
    }
    out
}

/// Zero-allocation fail-fast chunk verifier returning true iff all items are valid.
fn verify_hash_chain_chunk_all(chunk: &[HashChainVerifyItem<'_>]) -> bool {
    let n = chunk.len();
    if n == 0 {
        return true;
    }
    if n == 1 {
        return verify_hash_chain_one(&chunk[0]);
    }
    debug_assert!(n <= VERIFY_CHUNK_SIZE);

    let mut msg_digests = [[0u8; 16]; VERIFY_CHUNK_SIZE];
    {
        let mut msg_bufs = [[0u8; MSG_INPUT_LEN]; 16];
        let mut base = 0usize;
        while base < n {
            let take = (n - base).min(16);
            for j in 0..take {
                let item = &chunk[base + j];
                msg_bufs[j] = build_msg_input(
                    &item.label,
                    item.counter,
                    &item.sig.salt,
                    &item.next_key_hash,
                    item.tx_digest,
                );
            }
            let digests = Blake3::hash_many(&msg_bufs[..take], &Sequential);
            for j in 0..take {
                msg_digests[base + j].copy_from_slice(&digests[j].as_ref()[..16]);
            }
            base += take;
        }
    }

    let mut ends = [[[0u8; 16]; HASH_CHAIN_CHAINS]; VERIFY_CHUNK_SIZE];
    let mut sig_keys = [[[0u32; 16]; 8]; VERIFY_CHUNK_SIZE];

    #[derive(Clone, Copy, Default)]
    struct ChainJob {
        item_idx: u16,
        chain_idx: u8,
        start_pos: u8,
    }
    const MAX_JOBS: usize = VERIFY_CHUNK_SIZE * HASH_CHAIN_CHAINS;
    let mut raw_jobs = [ChainJob::default(); MAX_JOBS];
    let mut bucket_counts = [0u16; 256];
    let mut total_jobs = 0usize;

    for (idx, (item, digits)) in chunk.iter().zip(&msg_digests[..n]).enumerate() {
        if digit_sum(digits) != HASH_CHAIN_TARGET_SUM {
            return false;
        }
        ends[idx] = item.sig.chains;
        let pfx = prefix_words(&item.label, item.counter);
        Blake3::derive_chain_keys_x16(&pfx, &mut sig_keys[idx]);
        for (c_idx, &pos) in digits.iter().enumerate() {
            if pos < HASH_CHAIN_STEPS {
                raw_jobs[total_jobs] = ChainJob {
                    item_idx: idx as u16,
                    chain_idx: c_idx as u8,
                    start_pos: pos,
                };
                bucket_counts[pos as usize] += 1;
                total_jobs += 1;
            }
        }
    }

    let mut bucket_offsets = [0u16; 256];
    let mut acc = 0u16;
    for b in 0..256 {
        bucket_offsets[b] = acc;
        acc += bucket_counts[b];
    }
    let mut jobs = [ChainJob::default(); MAX_JOBS];
    for job in &raw_jobs[..total_jobs] {
        let b = job.start_pos as usize;
        let off = bucket_offsets[b] as usize;
        jobs[off] = *job;
        bucket_offsets[b] += 1;
    }

    let mut lanes = WotsLanesX16::default();
    let mut lane_rem = [0u16; 16];
    let mut lane_item = [0u16; 16];
    let mut lane_chain = [0u8; 16];
    let mut next_job = 0usize;
    let mut active_lanes = 0usize;

    for lane in 0..16 {
        if next_job < total_jobs {
            let job = jobs[next_job];
            next_job += 1;
            let ii = job.item_idx as usize;
            let ci = job.chain_idx as usize;
            set_wots_lane_from_keys(
                &mut lanes,
                lane,
                &sig_keys[ii],
                ci,
                job.start_pos,
                &chunk[ii].sig.chains[ci],
            );
            lane_rem[lane] = (HASH_CHAIN_STEPS - job.start_pos) as u16;
            lane_item[lane] = job.item_idx;
            lane_chain[lane] = job.chain_idx;
            active_lanes += 1;
        }
    }

    while active_lanes >= 2 {
        let mut min_step = u16::MAX;
        for &r in &lane_rem {
            if r > 0 && r < min_step {
                min_step = r;
            }
        }
        Blake3::step_wots_x16(&mut lanes, min_step as usize);
        for lane in 0..16 {
            let r = lane_rem[lane];
            if r > 0 {
                let nr = r - min_step;
                if nr == 0 {
                    extract_wots_lane(
                        &lanes,
                        lane,
                        &mut ends[lane_item[lane] as usize][lane_chain[lane] as usize],
                    );
                    if next_job < total_jobs {
                        let job = jobs[next_job];
                        next_job += 1;
                        let ii = job.item_idx as usize;
                        let ci = job.chain_idx as usize;
                        set_wots_lane_from_keys(
                            &mut lanes,
                            lane,
                            &sig_keys[ii],
                            ci,
                            job.start_pos,
                            &chunk[ii].sig.chains[ci],
                        );
                        lane_rem[lane] = (HASH_CHAIN_STEPS - job.start_pos) as u16;
                        lane_item[lane] = job.item_idx;
                        lane_chain[lane] = job.chain_idx;
                    } else {
                        lane_rem[lane] = 0;
                        active_lanes -= 1;
                    }
                } else {
                    lane_rem[lane] = nr;
                }
            }
        }
    }

    for lane in 0..16 {
        let r = lane_rem[lane];
        if r > 0 {
            let ii = lane_item[lane] as usize;
            let ci = lane_chain[lane] as usize;
            let mut cur = [0u8; 16];
            extract_wots_lane(&lanes, lane, &mut cur);
            let key = extract_wots_key(&lanes, lane);
            let mut buf = build_step_buf(lanes.pos[lane], &cur);
            Blake3::step_chain_single(&key, &mut buf, r as usize);
            ends[ii][ci].copy_from_slice(&buf[44..60]);
        }
    }

    let mut pk_bufs = [[0u8; PK_INPUT_LEN]; 16];
    let mut base = 0usize;
    while base < n {
        let take = (n - base).min(16);
        for j in 0..take {
            let item = &chunk[base + j];
            pk_bufs[j] = build_pk_input(&item.label, item.counter, &ends[base + j]);
        }
        let digests = Blake3::hash_many(&pk_bufs[..take], &Sequential);
        for j in 0..take {
            if digests[j].as_ref()[..16] != chunk[base + j].expected_key_hash {
                return false;
            }
        }
        base += take;
    }
    true
}

/// Returns true iff every WOTS+C signature in items is valid.
pub fn verify_hash_chain_all_parallel<S: Strategy>(
    items: &[HashChainVerifyItem<'_>],
    strategy: &S,
) -> bool {
    if items.is_empty() {
        return true;
    }
    if items.len() <= VERIFY_CHUNK_SIZE {
        return verify_hash_chain_chunk_all(items);
    }
    let chunks: Vec<&[HashChainVerifyItem<'_>]> = items.chunks(VERIFY_CHUNK_SIZE).collect();
    let results = strategy.map_collect_vec(&chunks, |chunk| verify_hash_chain_chunk_all(chunk));
    results.into_iter().all(|ok| ok)
}

/// Returns true iff every owned WOTS+C signature item is valid (for background parallel verification).
pub fn verify_hash_chain_owned_all_parallel<S: Strategy>(
    items: &[OwnedHashChainVerifyItem],
    strategy: &S,
) -> bool {
    if items.is_empty() {
        return true;
    }
    let chunks: Vec<&[OwnedHashChainVerifyItem]> = items.chunks(VERIFY_CHUNK_SIZE).collect();
    let verify_chunk = |chunk: &&[OwnedHashChainVerifyItem]| {
        let borrowed: Vec<HashChainVerifyItem<'_>> =
            chunk.iter().map(|i| i.as_borrowed()).collect();
        verify_hash_chain_chunk_all(&borrowed)
    };
    if chunks.len() <= 1 {
        return verify_chunk(&chunks[0]);
    }
    let results = strategy.map_collect_vec(&chunks, verify_chunk);
    results.into_iter().all(|ok| ok)
}

/// Parallel all-valid verification over pre-chunked owned WOTS+C items without flattening.
pub fn verify_hash_chain_owned_chunks_parallel<S: Strategy>(
    groups: &[Vec<OwnedHashChainVerifyItem>],
    strategy: &S,
) -> bool {
    let chunks: Vec<&[OwnedHashChainVerifyItem]> = groups
        .iter()
        .flat_map(|g| g.chunks(VERIFY_CHUNK_SIZE))
        .filter(|c| !c.is_empty())
        .collect();
    if chunks.is_empty() {
        return true;
    }
    let verify_chunk = |chunk: &&[OwnedHashChainVerifyItem]| {
        let borrowed: Vec<HashChainVerifyItem<'_>> = chunk
            .iter()
            .map(OwnedHashChainVerifyItem::as_borrowed)
            .collect();
        verify_hash_chain_chunk_all(&borrowed)
    };
    if chunks.len() <= 1 {
        return verify_chunk(&chunks[0]);
    }
    let results = strategy.map_collect_vec(&chunks, verify_chunk);
    results.into_iter().all(|ok| ok)
}

const HC_REG_SHARDS: usize = 64;
const HC_REG_MAX_PENDING_PER_SENDER: usize = 4_096;

#[derive(Clone, Debug)]
struct HashChainRegEntry {
    label: [u8; HASH_CHAIN_LEN],
    committed_nonce: u64,
    committed_key: [u8; HASH_CHAIN_LEN],
    pending_keys: BTreeMap<u64, [u8; HASH_CHAIN_LEN]>,
}

/// Sharded in-memory registry tracking hash-chain account labels and expected
/// key hashes K_n for mempool admission (including chained queued nonces).
pub struct HashChainKeyRegistry {
    shards: Box<[RwLock<AHashMap<Address, HashChainRegEntry>>; HC_REG_SHARDS]>,
}

impl Default for HashChainKeyRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// Pending or committed hash-chain key rotation: `(sender, init_label, next_nonce, next_key)`.
pub type HashChainRotation = (Address, Option<[u8; 16]>, u64, [u8; 16]);

impl HashChainKeyRegistry {
    pub fn new() -> Self {
        Self {
            shards: Box::new(std::array::from_fn(|_| RwLock::new(AHashMap::new()))),
        }
    }

    #[inline]
    fn shard_index(addr: &Address) -> usize {
        (addr.as_slice()[0] as usize) & (HC_REG_SHARDS - 1)
    }

    /// Looks up (label, expected_K_nonce) for mempool verification of a 0x7d tx.
    #[inline]
    pub fn lookup(&self, addr: &Address, nonce: u64) -> Option<([u8; 16], [u8; 16])> {
        let shard = self.shards[Self::shard_index(addr)].read();
        let entry = shard.get(addr)?;
        if nonce == entry.committed_nonce && entry.committed_key != [0u8; 16] {
            return Some((entry.label, entry.committed_key));
        }
        entry
            .pending_keys
            .get(&nonce)
            .copied()
            .map(|k| (entry.label, k))
    }

    /// Records a mempool-verified 0x7c init tx (nonce == 0 -> next nonce 1 = K_1).
    pub fn record_pending_init(&self, addr: Address, label: [u8; 16], next_key_hash: [u8; 16]) {
        let mut shard = self.shards[Self::shard_index(&addr)].write();
        let entry = shard.entry(addr).or_insert_with(|| HashChainRegEntry {
            label,
            committed_nonce: 0,
            committed_key: [0u8; 16],
            pending_keys: BTreeMap::new(),
        });
        if entry.label == [0u8; 16] {
            entry.label = label;
        }
        if entry.pending_keys.len() < HC_REG_MAX_PENDING_PER_SENDER {
            entry.pending_keys.insert(1, next_key_hash);
        }
    }

    /// Records a mempool-verified 0x7d tx (nonce -> next nonce + 1 = K_{n+1}).
    pub fn record_pending_next(&self, addr: Address, nonce: u64, next_key_hash: [u8; 16]) {
        let mut shard = self.shards[Self::shard_index(&addr)].write();
        if let Some(entry) = shard.get_mut(&addr)
            && entry.pending_keys.len() < HC_REG_MAX_PENDING_PER_SENDER
        {
            entry
                .pending_keys
                .insert(nonce.saturating_add(1), next_key_hash);
        }
    }

    /// Records a batch of mempool-verified pending hash-chain rotations with at most
    /// one write-lock acquisition per touched shard.
    pub fn record_pending_batch(&self, items: &[HashChainRotation]) {
        if items.is_empty() {
            return;
        }
        let mut buckets: [Vec<usize>; HC_REG_SHARDS] = std::array::from_fn(|_| Vec::new());
        for (i, (addr, _, _, _)) in items.iter().enumerate() {
            buckets[Self::shard_index(addr)].push(i);
        }
        for (s_idx, indices) in buckets.iter().enumerate() {
            if indices.is_empty() {
                continue;
            }
            let mut shard = self.shards[s_idx].write();
            for &i in indices {
                let (addr, label_opt, nonce, next_key_hash) = items[i];
                if let Some(label) = label_opt {
                    let entry = shard.entry(addr).or_insert_with(|| HashChainRegEntry {
                        label,
                        committed_nonce: 0,
                        committed_key: [0u8; 16],
                        pending_keys: BTreeMap::new(),
                    });
                    if entry.label == [0u8; 16] {
                        entry.label = label;
                    }
                    if entry.pending_keys.len() < HC_REG_MAX_PENDING_PER_SENDER {
                        entry.pending_keys.insert(1, next_key_hash);
                    }
                } else if let Some(entry) = shard.get_mut(&addr)
                    && entry.pending_keys.len() < HC_REG_MAX_PENDING_PER_SENDER
                {
                    entry
                        .pending_keys
                        .insert(nonce.saturating_add(1), next_key_hash);
                }
            }
        }
    }

    /// Commits a finalized hash-chain rotation (next_nonce = tx.nonce + 1) and
    /// prunes obsolete pending entries below next_nonce.
    pub fn commit_rotation(
        &self,
        addr: Address,
        label_opt: Option<[u8; 16]>,
        next_nonce: u64,
        next_key_hash: [u8; 16],
    ) {
        let mut shard = self.shards[Self::shard_index(&addr)].write();
        Self::apply_commit_rotation(&mut shard, addr, label_opt, next_nonce, next_key_hash);
    }

    /// Commits a batch of finalized hash-chain rotations grouped by shard so each
    /// shard write lock is acquired at most once per block.
    pub fn commit_rotations_sharded(&self, rotations: &[HashChainRotation]) {
        if rotations.is_empty() {
            return;
        }
        let mut buckets: [Vec<usize>; HC_REG_SHARDS] = std::array::from_fn(|_| Vec::new());
        for (i, (addr, _, _, _)) in rotations.iter().enumerate() {
            buckets[Self::shard_index(addr)].push(i);
        }
        for (s_idx, indices) in buckets.iter().enumerate() {
            if indices.is_empty() {
                continue;
            }
            let mut shard = self.shards[s_idx].write();
            for &i in indices {
                let (addr, label_opt, next_nonce, next_key_hash) = rotations[i];
                Self::apply_commit_rotation(&mut shard, addr, label_opt, next_nonce, next_key_hash);
            }
        }
    }

    #[inline]
    fn apply_commit_rotation(
        shard: &mut AHashMap<Address, HashChainRegEntry>,
        addr: Address,
        label_opt: Option<[u8; 16]>,
        next_nonce: u64,
        next_key_hash: [u8; 16],
    ) {
        match shard.get_mut(&addr) {
            Some(entry) => {
                if let Some(l) = label_opt
                    && entry.label == [0u8; 16]
                {
                    entry.label = l;
                }
                if next_nonce >= entry.committed_nonce {
                    entry.committed_nonce = next_nonce;
                    entry.committed_key = next_key_hash;
                    while let Some((&k, _)) = entry.pending_keys.first_key_value() {
                        if k < next_nonce {
                            entry.pending_keys.pop_first();
                        } else {
                            break;
                        }
                    }
                }
            }
            None => {
                if let Some(label) = label_opt {
                    shard.insert(
                        addr,
                        HashChainRegEntry {
                            label,
                            committed_nonce: next_nonce,
                            committed_key: next_key_hash,
                            pending_keys: BTreeMap::new(),
                        },
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{Copying, DecodeExt as _, Encode as _};
    use commonware_cryptography::Sha256;
    use commonware_parallel::Sequential;
    use commonware_parallel::{Rayon, rayon::ThreadPoolBuilder};
    use std::num::NonZeroUsize;

    #[test]
    fn wots_c_sign_verify_and_reject_tampering() {
        let acct = HashChainAccount::from_seed(42);
        let k0 = acct.key_hash(0);
        let k1 = acct.key_hash(1);
        let k2 = acct.key_hash(2);
        assert_eq!(k0, acct.initial_key_hash());
        assert_ne!(k0, k1);
        assert_ne!(k1, k2);
        assert_eq!(acct.key_hashes_range(0, 3), vec![k0, k1, k2]);

        let digest0 = Sha256::hash(&[b"transfer-0"]);
        let sig0 = acct.sign(0, k1, digest0.as_ref());

        let encoded = sig0.encode();
        assert_eq!(encoded.len(), HASH_CHAIN_SIG_SIZE);
        assert_eq!(encoded.len() + HASH_CHAIN_LEN, HASH_CHAIN_AUTH_SIZE);
        let decoded = HashChainSig::decode(Copying(encoded.as_ref())).expect("decode sig");
        assert_eq!(decoded, sig0);

        let item = HashChainVerifyItem {
            label: acct.label(),
            counter: 0,
            next_key_hash: k1,
            expected_key_hash: k0,
            tx_digest: digest0.as_ref(),
            sig: &sig0,
        };
        assert!(verify_hash_chain_one(&item));

        let mut bad_next = k1;
        bad_next[0] ^= 1;
        assert!(!verify_hash_chain_one(&HashChainVerifyItem {
            next_key_hash: bad_next,
            ..item
        }));
        assert!(!verify_hash_chain_one(&HashChainVerifyItem {
            counter: 1,
            ..item
        }));
        let mut bad_label = acct.label();
        bad_label[15] ^= 1;
        assert!(!verify_hash_chain_one(&HashChainVerifyItem {
            label: bad_label,
            ..item
        }));
        assert!(!verify_hash_chain_one(&HashChainVerifyItem {
            expected_key_hash: k1,
            ..item
        }));
        let bad_digest = Sha256::hash(&[b"transfer-tampered"]);
        assert!(!verify_hash_chain_one(&HashChainVerifyItem {
            tx_digest: bad_digest.as_ref(),
            ..item
        }));
        let mut bad_sig = sig0.clone();
        bad_sig.chains[7][3] ^= 0x80;
        assert!(!verify_hash_chain_one(&HashChainVerifyItem {
            sig: &bad_sig,
            ..item
        }));

        let digest1 = Sha256::hash(&[b"transfer-1"]);
        let sig1 = acct.sign(1, k2, digest1.as_ref());
        assert!(verify_hash_chain_one(&HashChainVerifyItem {
            label: acct.label(),
            counter: 1,
            next_key_hash: k2,
            expected_key_hash: k1,
            tx_digest: digest1.as_ref(),
            sig: &sig1,
        }));
    }

    #[test]
    fn wots_c_parallel_batch_verify_mixed_valid_and_invalid() {
        let pool = Rayon::new(ThreadPoolBuilder::new(NonZeroUsize::new(4).unwrap())).unwrap();
        let n = 150usize;
        let accts: Vec<HashChainAccount> = (0..n)
            .map(|i| HashChainAccount::from_seed(1000 + i as u64))
            .collect();
        let keys: Vec<([u8; 16], [u8; 16])> = accts
            .iter()
            .map(|a| (a.key_hash(0), a.key_hash(1)))
            .collect();
        let digests: Vec<[u8; 32]> = (0..n)
            .map(|i| {
                let d = Sha256::hash(&[&(i as u64).to_le_bytes()]);
                let mut out = [0u8; 32];
                out.copy_from_slice(d.as_ref());
                out
            })
            .collect();
        let mut sigs: Vec<HashChainSig> = (0..n)
            .map(|i| accts[i].sign(0, keys[i].1, &digests[i]))
            .collect();

        let items: Vec<HashChainVerifyItem<'_>> = (0..n)
            .map(|i| HashChainVerifyItem {
                label: accts[i].label(),
                counter: 0,
                next_key_hash: keys[i].1,
                expected_key_hash: keys[i].0,
                tx_digest: &digests[i],
                sig: &sigs[i],
            })
            .collect();
        assert!(verify_hash_chain_all_parallel(&items, &pool));

        sigs[0].salt[0] ^= 1;
        sigs[64].chains[3][0] ^= 1;
        sigs[149].chains[15][15] ^= 1;
        let bad_items: Vec<HashChainVerifyItem<'_>> = (0..n)
            .map(|i| HashChainVerifyItem {
                label: accts[i].label(),
                counter: 0,
                next_key_hash: keys[i].1,
                expected_key_hash: keys[i].0,
                tx_digest: &digests[i],
                sig: &sigs[i],
            })
            .collect();
        let mask = verify_hash_chain_batch_parallel(&bad_items, &pool);
        assert!(!verify_hash_chain_all_parallel(&bad_items, &pool));
        for (i, &ok) in mask.iter().enumerate() {
            assert_eq!(ok, i != 0 && i != 64 && i != 149, "mismatch at idx {i}");
        }
    }

    #[test]
    fn wots_c_signed_tx_wire_size_and_mempool_chaining() {
        use crate::{
            mempool::validate::{
                StaticValidationConfig, VerifiedSigCache,
                validate_block_txs_batch_refs_with_expected, validate_txs_batch_with_registry,
            },
            types::{
                AccessListEntry, DEFAULT_BASE_FEE, DEFAULT_CHAIN_ID, SignedTx, TX_TYPE_BYTE,
                TX_TYPE_INIT_BYTE, UnsignedTx,
            },
        };
        use alloy_primitives::{Bytes, U256};

        let acct = HashChainAccount::from_seed(777);
        let keys = acct.key_hashes_range(0, 4);
        let to = Address::repeat_byte(0xab);
        let make_tx = |nonce: u64| UnsignedTx {
            chain_id: DEFAULT_CHAIN_ID,
            nonce,
            gas_limit: 24_000,
            max_fee_per_gas: DEFAULT_BASE_FEE,
            to: Some(to),
            value: U256::from(1_000_000_000u64),
            data: Bytes::new(),
            access_list: vec![AccessListEntry::write(to, Vec::new())],
        };
        let tx0: SignedTx = make_tx(0).sign_hash_chain_init::<Sha256>(&acct, keys[1]);
        let tx1: SignedTx = make_tx(1).sign_hash_chain::<Sha256>(&acct, keys[2]);
        let tx2: SignedTx = make_tx(2).sign_hash_chain::<Sha256>(&acct, keys[3]);

        let enc0 = tx0.encode();
        let enc1 = tx1.encode();
        assert_eq!(enc0[0], TX_TYPE_INIT_BYTE);
        assert_eq!(enc1[0], TX_TYPE_BYTE);
        // Steady-state EOA transfer: ~40B body + 20B sender + 16B next_key + 272B sig = ~348B!
        assert!(
            (340..=360).contains(&enc1.len()),
            "unexpected steady-state EOA size: {}",
            enc1.len()
        );
        assert_eq!(SignedTx::decode(Copying(enc0.as_ref())).unwrap(), tx0);
        assert_eq!(SignedTx::decode(Copying(enc1.as_ref())).unwrap(), tx1);

        let cfg = StaticValidationConfig {
            chain_id: DEFAULT_CHAIN_ID,
            min_base_fee: DEFAULT_BASE_FEE,
            max_tx_gas_limit: 300_000_000,
            block_gas_limit: 300_000_000,
        };
        let cache = VerifiedSigCache::<Sha256>::new();
        let reg = HashChainKeyRegistry::new();

        // Chained counter 0 -> 1 -> 2 admitted in a single batch.
        let (verified, rej) = validate_txs_batch_with_registry::<Sha256, _>(
            &Sequential,
            vec![tx0.clone(), tx1.clone(), tx2.clone()],
            &cfg,
            Some(&cache),
            Some(&reg),
        );
        assert_eq!(rej, 0);
        assert_eq!(verified.len(), 3);

        // Candidate block validation with authoritative expected_hc succeeds.
        let expected = vec![
            (acct.label(), keys[0]),
            (acct.label(), keys[1]),
            (acct.label(), keys[2]),
        ];
        let block_txs = vec![tx0, tx1, tx2];
        let refs = validate_block_txs_batch_refs_with_expected::<Sha256, _>(
            &Sequential,
            &block_txs,
            &cfg,
            None,
            Some(&expected),
        );
        assert!(refs.is_ok());

        // Wrong expected key hash must be rejected even if tx passed mempool cache!
        let bad_expected = vec![
            (acct.label(), keys[0]),
            (acct.label(), keys[0]), // stale K_0 instead of K_1!
            (acct.label(), keys[2]),
        ];
        let bad_refs = validate_block_txs_batch_refs_with_expected::<Sha256, _>(
            &Sequential,
            &block_txs,
            &cfg,
            Some(&cache),
            Some(&bad_expected),
        );
        assert!(bad_refs.is_err());
    }

    #[test]
    #[ignore]
    fn bench_wots_c_vs_falcon_local() {
        use commonware_cryptography::falcon::{self, Falcon512};
        use commonware_cryptography::{Signer as _, Verifier as _};
        use commonware_parallel::Rayon;
        use std::time::Instant;

        let n = 4096usize;
        let acct = HashChainAccount::from_seed(12345);
        let keys = acct.key_hashes_range(0, n + 1);
        let digests: Vec<[u8; 32]> = (0..n)
            .map(|i| {
                let d = Sha256::hash(&[&(i as u64).to_le_bytes()]);
                let mut arr = [0u8; 32];
                arr.copy_from_slice(d.as_ref());
                arr
            })
            .collect();
        let t_sign = Instant::now();
        let rayon16 = Rayon::new(commonware_parallel::rayon::ThreadPoolBuilder::new(
            std::num::NonZeroUsize::new(16).unwrap(),
        ))
        .unwrap();
        let indices: Vec<usize> = (0..n).collect();
        let sigs: Vec<HashChainSig> =
            rayon16.map_collect_vec(&indices, |&i| acct.sign(i as u64, keys[i + 1], &digests[i]));
        let sign_ms = t_sign.elapsed().as_secs_f64() * 1e3;

        let items: Vec<HashChainVerifyItem<'_>> = (0..n)
            .map(|i| HashChainVerifyItem {
                label: acct.label(),
                counter: i as u64,
                next_key_hash: keys[i + 1],
                expected_key_hash: keys[i],
                tx_digest: &digests[i],
                sig: &sigs[i],
            })
            .collect();

        // Warmup
        assert!(verify_hash_chain_all_parallel(&items[..256], &Sequential));

        let t1 = Instant::now();
        assert!(verify_hash_chain_all_parallel(&items, &Sequential));
        let dt1 = t1.elapsed().as_secs_f64();

        let t16 = Instant::now();
        for _ in 0..4 {
            assert!(verify_hash_chain_all_parallel(&items, &rayon16));
        }
        let dt16 = t16.elapsed().as_secs_f64() / 4.0;

        // Compare Falcon-512 verify on same CPU
        let f_signer = falcon::PrivateKey::<Falcon512>::from_seed(42);
        let f_pk = f_signer.public_key();
        let f_sigs: Vec<_> = (0..n)
            .map(|i| f_signer.sign(b"bench", &digests[i]))
            .collect();
        let tf1 = Instant::now();
        for i in 0..n {
            assert!(f_pk.verify(b"bench", &digests[i], &f_sigs[i]));
        }
        let dtf1 = tf1.elapsed().as_secs_f64();

        let tf16 = Instant::now();
        for _ in 0..4 {
            let ok = rayon16
                .map_collect_vec(&indices, |&i| {
                    f_pk.verify(b"bench", &digests[i], &f_sigs[i])
                })
                .into_iter()
                .all(|x| x);
            assert!(ok);
        }
        let dtf16 = tf16.elapsed().as_secs_f64() / 4.0;

        eprintln!(
            "WOTS+C (n={n}): sign_16c={sign_ms:.1}ms ({:.0} sig/s) | verify_1c={:.2} us/sig ({:.0} sig/s) | verify_16c={:.2} ms ({:.0} sig/s)",
            n as f64 / (sign_ms / 1e3),
            dt1 * 1e6 / n as f64,
            n as f64 / dt1,
            dt16 * 1e3,
            n as f64 / dt16,
        );
        eprintln!(
            "Falcon-512 (n={n}): verify_1c={:.2} us/sig ({:.0} sig/s) | verify_16c={:.2} ms ({:.0} sig/s)",
            dtf1 * 1e6 / n as f64,
            n as f64 / dtf1,
            dtf16 * 1e3,
            n as f64 / dtf16,
        );
    }
}
