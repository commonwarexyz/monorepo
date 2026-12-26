//! Multi-lane SIMD hash-chain kernels for BLAKE3, SHA-256 and SHA3-256.
//!
//! Batches without table recording schedule jobs in Longest Processing Time (LPT) order so
//! verification across many signers saturates every SIMD lane. Key-preparation batches with
//! table recording retain every intermediate position for O(L) signing.

#[cfg(not(feature = "std"))]
use alloc::vec;
use commonware_cryptography::hash::{LaneKernel, run_chains, run_lockstep};
use commonware_cryptography_blake3::KeyedBlocks;
use commonware_cryptography_keccak as keccak;
use commonware_cryptography_sha2::sha256;
use commonware_simd::{ArmV9, Neon, Operation, Simd, X86V4C, dispatch};
#[cfg(feature = "std")]
use std::vec;
use zeroize::Zeroize as _;

/// Largest supported node width in bytes.
pub(crate) const MAX_N: usize = 32;

/// Maximum `u32` lane count across all `commonware-simd` backends.
const MAX_U32_LANES: usize = 16;

/// Maximum `u64` lane count across all `commonware-simd` backends.
const MAX_U64_LANES: usize = 8;

/// Maximum lanes across all multi-group gears (2 x 16 on AVX-512).
const MAX_GEAR_LANES: usize = 32;

/// Stack schedule buffer size for LPT job ordering.
const STACK_SCHEDULE_JOBS: usize = 256;

/// Chunk size when all jobs have identical step counts.
const UNIFORM_GROUP_JOBS: usize = 256;

/// Minimum remaining steps before handing off to a wide 2-group gear.
const MIN_WIDE_BURST: u32 = 16;

/// Minimum live lanes to stay in the wide 2-group BLAKE3 gear on 4-lane / 16-lane SIMD.
const BLAKE3_X8_MIN_LIVE: usize = 5;
const BLAKE3_X32_MIN_LIVE: usize = 17;

/// SHA3-256 rate in bytes (136 bytes = 17 u64 words).
const SHA3_RATE: usize = 136;

/// One chain advancement job for cross-chain or cross-signature SIMD batching.
#[derive(Clone, Copy, Debug, Default)]
pub struct ChainJob {
    /// Public tweak shared by all chains of one one-time key.
    pub(crate) key: [u8; 32],
    /// First `n` bytes hold the node advanced in place.
    pub(crate) val: [u8; MAX_N],
    /// Packed `(chain_idx << 16) | pos`. Each step increments by one.
    pub(crate) start_pos: u32,
    /// Number of chain steps to execute.
    pub(crate) steps: u32,
}

/// Multi-lane SIMD kernel driven by [run_gear_lpt] in lockstep bursts.
trait GearKernel {
    fn lanes(&self) -> usize;
    fn load(&mut self, lane: usize, job: &ChainJob);
    fn step_n(&mut self, steps: u32);
    fn save(&self, lane: usize, job: &mut ChainJob);
    fn clear(&mut self);
}

/// Fills `active` with indices of jobs where `steps > 0`, ordered descending by `steps`.
fn init_lpt_order(jobs: &[ChainJob], active: &mut [usize]) -> usize {
    let mut n_active = 0usize;
    let mut uniform = true;
    let mut first_steps = 0u32;
    for (i, job) in jobs.iter().enumerate() {
        assert!(
            job.start_pos.checked_add(job.steps).is_some(),
            "QUASI chain position overflow"
        );
        if job.steps == 0 {
            continue;
        }
        if n_active == 0 {
            first_steps = job.steps;
        } else if job.steps != first_steps {
            uniform = false;
        }
        active[n_active] = i;
        n_active += 1;
    }
    if n_active <= 1 || uniform {
        return n_active;
    }
    if n_active <= 64 {
        for i in 1..n_active {
            let idx = active[i];
            let s = jobs[idx].steps;
            let mut k = i;
            while k > 0 && jobs[active[k - 1]].steps < s {
                active[k] = active[k - 1];
                k -= 1;
            }
            active[k] = idx;
        }
    } else {
        active[..n_active].sort_unstable_by(|&a, &b| jobs[b].steps.cmp(&jobs[a].steps));
    }
    n_active
}

/// Drives `kernel` across LPT-ordered jobs, handing off unfinished tails when live lanes drop
/// below `min_live`.
#[inline(always)]
fn run_gear_lpt<K: GearKernel>(
    kernel: &mut K,
    jobs: &mut [ChainJob],
    active: &mut [usize],
    n_active: usize,
    min_live: usize,
) -> usize {
    let lanes = kernel.lanes();
    debug_assert!((1..=MAX_GEAR_LANES).contains(&lanes));

    if n_active < min_live
        || (min_live > 1
            && n_active < lanes + min_live
            && jobs[active[min_live - 1]].steps < MIN_WIDE_BURST)
    {
        return n_active;
    }

    let mut job_idx = [0usize; MAX_GEAR_LANES];
    let mut rem = [0u32; MAX_GEAR_LANES];
    let mut next = 0usize;
    let mut live = 0usize;

    for l in 0..lanes {
        if next < n_active {
            let j = active[next];
            next += 1;
            job_idx[l] = j;
            rem[l] = jobs[j].steps;
            kernel.load(l, &jobs[j]);
            live += 1;
        }
    }

    let mut remaining_out = 0usize;
    while live > 0 {
        if next == n_active && live < min_live {
            for l in 0..lanes {
                let r = rem[l];
                if r > 0 {
                    let j = job_idx[l];
                    kernel.save(l, &mut jobs[j]);
                    jobs[j].steps = r;
                    let mut k = remaining_out;
                    while k > 0 && jobs[active[k - 1]].steps < r {
                        active[k] = active[k - 1];
                        k -= 1;
                    }
                    active[k] = j;
                    remaining_out += 1;
                }
            }
            break;
        }

        let mut delta = u32::MAX;
        for &r in &rem[..lanes] {
            if r > 0 && r < delta {
                delta = r;
            }
        }
        kernel.step_n(delta);

        for l in 0..lanes {
            if rem[l] == 0 {
                continue;
            }
            rem[l] -= delta;
            if rem[l] == 0 {
                let j = job_idx[l];
                kernel.save(l, &mut jobs[j]);
                jobs[j].steps = 0;
                if next < n_active {
                    let nj = active[next];
                    next += 1;
                    job_idx[l] = nj;
                    rem[l] = jobs[nj].steps;
                    kernel.load(l, &jobs[nj]);
                } else {
                    live -= 1;
                }
            }
        }
    }

    kernel.clear();
    remaining_out
}

#[inline(always)]
fn with_lpt_schedule(
    jobs: &mut [ChainJob],
    mut run: impl FnMut(&mut [ChainJob], &mut [usize], usize),
) {
    let Some((first, rest)) = jobs.split_first() else {
        return;
    };
    let group = if rest.iter().all(|job| job.steps == first.steps) {
        UNIFORM_GROUP_JOBS
    } else {
        jobs.len()
    };
    for jobs in jobs.chunks_mut(group) {
        let mut stack_buf;
        let mut heap_buf;
        let active: &mut [usize] = if jobs.len() <= STACK_SCHEDULE_JOBS {
            stack_buf = [0usize; STACK_SCHEDULE_JOBS];
            &mut stack_buf[..jobs.len()]
        } else {
            heap_buf = vec![0usize; jobs.len()];
            &mut heap_buf
        };
        let n_active = init_lpt_order(jobs, active);
        if n_active > 0 {
            run(jobs, active, n_active);
        }
    }
}

#[inline(always)]
fn write_row<S: Simd>(simd: S, table: &mut [u32], stride: usize, active: usize, words: &[S::U32]) {
    for (i, &word) in words.iter().enumerate() {
        let dst = &mut table[i * stride..][..active];
        if active == S::U32_LANES {
            simd.u32_store(word, dst);
        } else {
            let mut row = [0; MAX_U32_LANES];
            simd.u32_store(word, &mut row);
            dst.copy_from_slice(&row[..active]);
        }
    }
}

#[inline(always)]
fn table_writer<S: Simd>(
    simd: S,
    table: &mut Option<(&mut [u32], usize)>,
    first: usize,
) -> impl FnMut(usize, usize, &[S::U32]) {
    #[inline(always)]
    move |step, active, row| {
        if let Some((dst, stride)) = table {
            let start = step * row.len() * *stride + first;
            write_row(simd, &mut dst[start..], *stride, active, row);
        }
    }
}

#[inline(always)]
fn swap_bytes<S: Simd>(simd: S, word: S::U32) -> S::U32 {
    simd.u32_select(
        simd.u32_splat(0xff00_ff00),
        simd.u32_rotate_right::<8>(word),
        simd.u32_rotate_right::<24>(word),
    )
}

#[derive(Clone, Copy)]
struct WordGroup<S: Simd> {
    nodes: [S::U32; 8],
    position: S::U32,
    remaining: S::U32,
}

#[inline(always)]
fn word_chains_lockstep<S: Simd, const BIG_ENDIAN: bool, K>(
    simd: S,
    jobs: &mut [ChainJob],
    words: usize,
    prepare: impl FnOnce([S::U32; 8]) -> K,
    hash: impl Fn(&K, &WordGroup<S>) -> [S::U32; 8],
    mut record: impl FnMut(usize, usize, &[S::U32]),
) {
    let zero = simd.u32_splat(0);
    let one = simd.u32_splat(1);
    let mut nodes_arr = [[0u32; MAX_U32_LANES]; 8];
    let mut key_arr = [[0u32; MAX_U32_LANES]; 8];
    let mut pos_arr = [0u32; MAX_U32_LANES];
    let mut rem_arr = [0u32; MAX_U32_LANES];
    for (lane, job) in jobs.iter().enumerate() {
        for (row, &bytes) in key_arr.iter_mut().zip(job.key.as_chunks::<4>().0) {
            row[lane] = if BIG_ENDIAN {
                u32::from_be_bytes(bytes)
            } else {
                u32::from_le_bytes(bytes)
            };
        }
        for (row, &bytes) in nodes_arr[..words]
            .iter_mut()
            .zip(job.val.as_chunks::<4>().0)
        {
            row[lane] = if BIG_ENDIAN {
                u32::from_be_bytes(bytes)
            } else {
                u32::from_le_bytes(bytes)
            };
        }
        pos_arr[lane] = job.start_pos;
        rem_arr[lane] = job.steps;
    }
    let mut keys = [zero; 8];
    for (dst, row) in keys.iter_mut().zip(&key_arr) {
        *dst = simd.u32_load(row);
    }
    let mut values = [zero; 8];
    for (dst, row) in values.iter_mut().zip(&nodes_arr) {
        *dst = simd.u32_load(row);
    }
    nodes_arr.fill([0; MAX_U32_LANES]);
    zeroize::optimization_barrier(&nodes_arr);
    let mut group = WordGroup {
        nodes: values,
        position: simd.u32_load(&pos_arr),
        remaining: simd.u32_load(&rem_arr),
    };

    let kernel = prepare(keys);
    let active = jobs.len();
    run_lockstep(
        &mut group,
        jobs.iter().map(|job| job.steps),
        #[inline(always)]
        |group, _, all_active| {
            let next = hash(&kernel, group);
            if all_active {
                group.nodes[..words].copy_from_slice(&next[..words]);
                group.remaining = simd.u32_sub(group.remaining, one);
            } else {
                let dec = simd.u32_min(group.remaining, one);
                let mask = simd.u32_sub(zero, dec);
                group.remaining = simd.u32_sub(group.remaining, dec);
                for (node, val) in group.nodes[..words].iter_mut().zip(next) {
                    *node = simd.u32_select(mask, val, *node);
                }
            }
            group.position = simd.u32_add(group.position, one);
        },
        #[inline(always)]
        |group, step| {
            if BIG_ENDIAN {
                let mut le_words = [zero; 8];
                for i in 0..words {
                    le_words[i] = swap_bytes(simd, group.nodes[i]);
                }
                record(step as usize, active, &le_words[..words]);
            } else {
                record(step as usize, active, &group.nodes[..words]);
            }
        },
    );

    let mut out_words = [[0u32; MAX_U32_LANES]; 8];
    for i in 0..words {
        simd.u32_store(group.nodes[i], &mut out_words[i]);
    }
    for (lane, job) in jobs.iter_mut().enumerate() {
        for (w, bytes) in job.val[..words * 4]
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .enumerate()
        {
            *bytes = if BIG_ENDIAN {
                out_words[w][lane].to_be_bytes()
            } else {
                out_words[w][lane].to_le_bytes()
            };
        }
        job.start_pos += job.steps;
        job.steps = 0;
    }
    out_words.fill([0; MAX_U32_LANES]);
    zeroize::optimization_barrier(&out_words);
}

// ---------------------------------------------------------------------------
// BLAKE3 chains
// ---------------------------------------------------------------------------

struct Blake3Gear<S: Simd, const WORDS: usize, const OUT: usize, const GROUPS: usize> {
    simd: S,
    raw_keys: [[[u8; 32]; MAX_U32_LANES]; GROUPS],
    keys: [[[u32; MAX_U32_LANES]; 8]; GROUPS],
    nodes: [[[u32; MAX_U32_LANES]; OUT]; GROUPS],
    pos: [[u32; MAX_U32_LANES]; GROUPS],
    cached: Option<KeyedBlocks<S, WORDS, GROUPS>>,
    keys_dirty: bool,
}

impl<S: Simd, const WORDS: usize, const OUT: usize, const GROUPS: usize>
    Blake3Gear<S, WORDS, OUT, GROUPS>
{
    #[inline(always)]
    const fn new(simd: S) -> Self {
        Self {
            simd,
            raw_keys: [[[0; 32]; MAX_U32_LANES]; GROUPS],
            keys: [[[0; MAX_U32_LANES]; 8]; GROUPS],
            nodes: [[[0; MAX_U32_LANES]; OUT]; GROUPS],
            pos: [[0; MAX_U32_LANES]; GROUPS],
            cached: None,
            keys_dirty: true,
        }
    }
}

impl<S: Simd, const WORDS: usize, const OUT: usize, const GROUPS: usize> GearKernel
    for Blake3Gear<S, WORDS, OUT, GROUPS>
{
    #[inline(always)]
    fn lanes(&self) -> usize {
        S::U32_LANES * GROUPS
    }

    #[inline(always)]
    fn load(&mut self, lane: usize, job: &ChainJob) {
        let g = lane / S::U32_LANES;
        let l = lane % S::U32_LANES;
        if self.raw_keys[g][l] != job.key || self.cached.is_none() {
            self.raw_keys[g][l] = job.key;
            for (row, &bytes) in self.keys[g].iter_mut().zip(job.key.as_chunks::<4>().0) {
                row[l] = u32::from_le_bytes(bytes);
            }
            self.keys_dirty = true;
        }
        for (row, &bytes) in self.nodes[g].iter_mut().zip(job.val.as_chunks::<4>().0) {
            row[l] = u32::from_le_bytes(bytes);
        }
        self.pos[g][l] = job.start_pos;
    }

    #[inline(always)]
    fn step_n(&mut self, steps: u32) {
        let simd = self.simd;
        if self.keys_dirty || self.cached.is_none() {
            let zero = simd.u32_splat(0);
            let mut key_vecs = [[zero; 8]; GROUPS];
            for (dst_g, src_g) in key_vecs.iter_mut().zip(&self.keys) {
                for (dst, row) in dst_g.iter_mut().zip(src_g) {
                    *dst = simd.u32_load(row);
                }
            }
            self.cached = Some(KeyedBlocks::new(simd, key_vecs));
            self.keys_dirty = false;
        }
        let kernel = self.cached.as_ref().unwrap();
        let zero = simd.u32_splat(0);
        let one = simd.u32_splat(1);

        let mut tails = [[zero; WORDS]; GROUPS];
        for g in 0..GROUPS {
            for w in 0..OUT {
                tails[g][w] = simd.u32_load(&self.nodes[g][w]);
            }
            tails[g][OUT] = simd.u32_load(&self.pos[g]);
        }

        for _ in 0..steps {
            let hashes = kernel.hash_prefix::<OUT>(&tails);
            for (tail, hash) in tails.iter_mut().zip(hashes) {
                tail[..OUT].copy_from_slice(&hash);
                tail[OUT] = simd.u32_add(tail[OUT], one);
            }
        }

        for g in 0..GROUPS {
            for w in 0..OUT {
                simd.u32_store(tails[g][w], &mut self.nodes[g][w]);
            }
            simd.u32_store(tails[g][OUT], &mut self.pos[g]);
        }
        tails.fill([zero; WORDS]);
        zeroize::optimization_barrier(&tails);
    }

    #[inline(always)]
    fn save(&self, lane: usize, job: &mut ChainJob) {
        let g = lane / S::U32_LANES;
        let l = lane % S::U32_LANES;
        for w in 0..OUT {
            job.val[w * 4..w * 4 + 4].copy_from_slice(&self.nodes[g][w][l].to_le_bytes());
        }
        job.start_pos = self.pos[g][l];
    }

    #[inline(always)]
    fn clear(&mut self) {
        self.nodes.as_flattened_mut().as_flattened_mut().zeroize();
    }
}

struct Blake3GearOp<'a> {
    jobs: &'a mut [ChainJob],
    active: &'a mut [usize],
    n_active: usize,
    n: usize,
}

impl<S: Simd> Operation<S> for Blake3GearOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        match self.n {
            16 => {
                let min_live = match S::U32_LANES {
                    4 => BLAKE3_X8_MIN_LIVE,
                    16 => BLAKE3_X32_MIN_LIVE,
                    _ => usize::MAX,
                };
                let left = if min_live != usize::MAX {
                    let mut wide = Blake3Gear::<S, 5, 4, 2>::new(simd);
                    run_gear_lpt(&mut wide, self.jobs, self.active, self.n_active, min_live)
                } else {
                    self.n_active
                };
                if left > 0 {
                    let mut narrow = Blake3Gear::<S, 5, 4, 1>::new(simd);
                    run_gear_lpt(&mut narrow, self.jobs, self.active, left, 1);
                }
            }
            24 => {
                let mut gear = Blake3Gear::<S, 7, 6, 1>::new(simd);
                run_gear_lpt(&mut gear, self.jobs, self.active, self.n_active, 1);
            }
            32 => {
                let mut gear = Blake3Gear::<S, 9, 8, 1>::new(simd);
                run_gear_lpt(&mut gear, self.jobs, self.active, self.n_active, 1);
            }
            _ => unreachable!("unsupported QUASI node length"),
        }
    }
}

struct Blake3TableOp<'a> {
    jobs: &'a mut [ChainJob],
    n: usize,
    table: Option<(&'a mut [u32], usize)>,
}

impl<S: Simd> Operation<S> for Blake3TableOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(mut self, simd: S) {
        let words = self.n / 4;
        for (chunk_idx, chunk) in self.jobs.chunks_mut(S::U32_LANES).enumerate() {
            let first = chunk_idx * S::U32_LANES;
            let record = table_writer(simd, &mut self.table, first);
            match self.n {
                16 => word_chains_lockstep::<S, false, _>(
                    simd,
                    chunk,
                    words,
                    |k| KeyedBlocks::<S, 5, 1>::new(simd, [k]),
                    |kernel, group| {
                        let tail = [
                            group.nodes[0],
                            group.nodes[1],
                            group.nodes[2],
                            group.nodes[3],
                            group.position,
                        ];
                        let out = kernel.hash_prefix::<4>(&[tail])[0];
                        let z = simd.u32_splat(0);
                        [out[0], out[1], out[2], out[3], z, z, z, z]
                    },
                    record,
                ),
                24 => word_chains_lockstep::<S, false, _>(
                    simd,
                    chunk,
                    words,
                    |k| KeyedBlocks::<S, 7, 1>::new(simd, [k]),
                    |kernel, group| {
                        let tail = [
                            group.nodes[0],
                            group.nodes[1],
                            group.nodes[2],
                            group.nodes[3],
                            group.nodes[4],
                            group.nodes[5],
                            group.position,
                        ];
                        let out = kernel.hash_prefix::<6>(&[tail])[0];
                        let z = simd.u32_splat(0);
                        [out[0], out[1], out[2], out[3], out[4], out[5], z, z]
                    },
                    record,
                ),
                32 => word_chains_lockstep::<S, false, _>(
                    simd,
                    chunk,
                    words,
                    |k| KeyedBlocks::<S, 9, 1>::new(simd, [k]),
                    |kernel, group| {
                        let tail = [
                            group.nodes[0],
                            group.nodes[1],
                            group.nodes[2],
                            group.nodes[3],
                            group.nodes[4],
                            group.nodes[5],
                            group.nodes[6],
                            group.nodes[7],
                            group.position,
                        ];
                        kernel.hash_prefix::<8>(&[tail])[0]
                    },
                    record,
                ),
                _ => unreachable!("unsupported QUASI node length"),
            }
        }
    }
}

pub(crate) fn blake3_run_chains(
    jobs: &mut [ChainJob],
    n: usize,
    table: Option<(&mut [u32], usize)>,
) {
    if jobs.is_empty() {
        return;
    }
    if table.is_some() {
        dispatch(Blake3TableOp { jobs, n, table });
        return;
    }
    with_lpt_schedule(jobs, |jobs, active, n_active| {
        dispatch(Blake3GearOp {
            jobs,
            active,
            n_active,
            n,
        });
    });
}

// ---------------------------------------------------------------------------
// SHA-256 chains
// ---------------------------------------------------------------------------

type Sha256State<S> = [<S as Simd>::U32x4; 2];
type Sha256Block<S> = [<S as Simd>::U32x4; 4];

#[inline(always)]
fn sha256_key_midstate<S: Simd>(
    simd: S,
    key: &[u8; 32],
    compress: impl Fn(&[Sha256State<S>; 1], [Sha256Block<S>; 1]) -> [Sha256State<S>; 1],
) -> Sha256State<S> {
    let iv = [
        simd.u32x4_load(&sha256::IV),
        simd.u32x4_load(&sha256::IV[4..]),
    ];
    let zero = simd.u32x4_load(&[0; 4]);
    let block = [
        simd.u32x4_load_be(key),
        simd.u32x4_load_be(&key[16..]),
        zero,
        zero,
    ];
    compress(&[iv], [block])[0]
}

struct Sha256Streams<'a, S: Simd, const L: usize, K, C> {
    simd: S,
    jobs: &'a mut [ChainJob],
    n: usize,
    table: Option<(&'a mut [u32], usize)>,
    key_midstate: K,
    compress: C,
    cached: Option<([u8; 32], Sha256State<S>)>,
    mids: [Sha256State<S>; L],
    blocks: [[u32; 16]; L],
}

impl<S: Simd, const L: usize, K, C> Sha256Streams<'_, S, L, K, C> {
    #[inline(always)]
    fn record(&mut self, lane: usize, job: usize, step: u32) {
        if let Some((ref mut table, total)) = self.table {
            let words = self.n / 4;
            for (i, &word) in self.blocks[lane][..words].iter().enumerate() {
                table[(step as usize * words + i) * total + job] = word.swap_bytes();
            }
        }
    }
}

impl<S: Simd, const L: usize, K, C> LaneKernel for Sha256Streams<'_, S, L, K, C>
where
    K: Fn(&[u8; 32]) -> Sha256State<S>,
    C: Fn(&[Sha256State<S>; L], [Sha256Block<S>; L]) -> [Sha256State<S>; L],
{
    #[inline(always)]
    fn lanes(&self) -> usize {
        L
    }

    #[inline(always)]
    fn load(&mut self, lane: usize, job: usize) -> u32 {
        let words = self.n / 4;
        let input = &self.jobs[job];
        for (word, bytes) in self.blocks[lane][..words]
            .iter_mut()
            .zip(input.val.as_chunks::<4>().0)
        {
            *word = u32::from_be_bytes(*bytes);
        }
        let steps = input.steps;
        self.record(lane, job, 0);
        if steps == 0 {
            return 0;
        }
        let input = &self.jobs[job];
        self.blocks[lane][words] = input.start_pos.swap_bytes();
        self.mids[lane] = match self.cached {
            Some((key, mid)) if key == input.key => mid,
            _ => {
                let mid = (self.key_midstate)(&input.key);
                self.cached = Some((input.key, mid));
                mid
            }
        };
        steps
    }

    #[inline(always)]
    fn step(&mut self) {
        let simd = self.simd;
        let zero = simd.u32x4_load(&[0; 4]);
        let mut input = [[zero; 4]; L];
        for (dst, block) in input.iter_mut().zip(&self.blocks) {
            for (q, word) in dst.iter_mut().enumerate() {
                *word = simd.u32x4_load(&block[4 * q..]);
            }
        }
        let out = (self.compress)(&self.mids, input);
        for (block, [abcd, efgh]) in self.blocks.iter_mut().zip(out) {
            simd.u32x4_store(abcd, block);
            if self.n > 16 {
                let mut tail = [0; 4];
                simd.u32x4_store(efgh, &mut tail);
                block[4..self.n / 4].copy_from_slice(&tail[..self.n / 4 - 4]);
            }
        }
    }

    #[inline(always)]
    fn advance(&mut self, lane: usize, job: usize) {
        let pos = &mut self.blocks[lane][self.n / 4];
        let next = pos.swap_bytes() + 1;
        *pos = next.swap_bytes();
        self.record(lane, job, next - self.jobs[job].start_pos);
    }

    #[inline(always)]
    fn save(&mut self, lane: usize, job: usize) {
        self.record(lane, job, self.jobs[job].steps);
        let output = &mut self.jobs[job];
        for (bytes, word) in output.val[..self.n]
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(&self.blocks[lane])
        {
            *bytes = word.to_be_bytes();
        }
        output.start_pos += output.steps;
        output.steps = 0;
    }
}

#[inline(always)]
fn sha256_interleaved_chains<S: Simd, const L: usize>(
    simd: S,
    jobs: &mut [ChainJob],
    n: usize,
    table: Option<(&mut [u32], usize)>,
    key_midstate: impl Fn(&[u8; 32]) -> Sha256State<S>,
    compress: impl Fn(&[Sha256State<S>; L], [Sha256Block<S>; L]) -> [Sha256State<S>; L],
) {
    let count = jobs.len();
    let mut tail = [0u32; 16];
    tail[n / 4 + 1] = 0x8000_0000;
    tail[15] = ((64 + n + 4) * 8) as u32;
    let mut kernel = Sha256Streams {
        simd,
        jobs,
        n,
        table,
        key_midstate,
        compress,
        cached: None,
        mids: [[simd.u32x4_load(&[0; 4]); 2]; L],
        blocks: [tail; L],
    };
    run_chains(&mut kernel, 0..count);
    for block in &mut kernel.blocks {
        block.zeroize();
    }
}

struct Sha256PortableGear<S: Simd, const WORDS: usize> {
    simd: S,
    raw_keys: [[u8; 32]; MAX_U32_LANES],
    mids: [[u32; MAX_U32_LANES]; 8],
    nodes: [[u32; MAX_U32_LANES]; WORDS],
    pos: [u32; MAX_U32_LANES],
    mids_dirty: bool,
}

impl<S: Simd, const WORDS: usize> Sha256PortableGear<S, WORDS> {
    #[inline(always)]
    const fn new(simd: S) -> Self {
        Self {
            simd,
            raw_keys: [[0; 32]; MAX_U32_LANES],
            mids: [[0; MAX_U32_LANES]; 8],
            nodes: [[0; MAX_U32_LANES]; WORDS],
            pos: [0; MAX_U32_LANES],
            mids_dirty: true,
        }
    }
}

impl<S: Simd, const WORDS: usize> GearKernel for Sha256PortableGear<S, WORDS> {
    #[inline(always)]
    fn lanes(&self) -> usize {
        S::U32_LANES
    }

    #[inline(always)]
    fn load(&mut self, lane: usize, job: &ChainJob) {
        if self.raw_keys[lane] != job.key || self.mids_dirty {
            self.raw_keys[lane] = job.key;
            let mut block = [0u32; 16];
            for (dst, &bytes) in block[..8].iter_mut().zip(job.key.as_chunks::<4>().0) {
                *dst = u32::from_be_bytes(bytes);
            }
            let mid = sha256::compress_scalar(sha256::IV, block);
            for (row, &w) in self.mids.iter_mut().zip(&mid) {
                row[lane] = w;
            }
        }
        for (row, &bytes) in self.nodes.iter_mut().zip(job.val.as_chunks::<4>().0) {
            row[lane] = u32::from_be_bytes(bytes);
        }
        self.pos[lane] = job.start_pos;
        self.mids_dirty = false;
    }

    #[inline(always)]
    fn step_n(&mut self, steps: u32) {
        let simd = self.simd;
        let zero = simd.u32_splat(0);
        let one = simd.u32_splat(1);
        let mut mids = [zero; 8];
        for (dst, row) in mids.iter_mut().zip(&self.mids) {
            *dst = simd.u32_load(row);
        }
        let mut nodes = [zero; WORDS];
        for (dst, row) in nodes.iter_mut().zip(&self.nodes) {
            *dst = simd.u32_load(row);
        }
        let mut pos = simd.u32_load(&self.pos);
        let pad = simd.u32_splat(0x8000_0000);
        let bit_len = simd.u32_splat(((64 + WORDS * 4 + 4) * 8) as u32);

        for _ in 0..steps {
            let mut block = [zero; 16];
            block[..WORDS].copy_from_slice(&nodes);
            block[WORDS] = swap_bytes(simd, pos);
            block[WORDS + 1] = pad;
            block[15] = bit_len;
            let out = sha256::compress_many(simd, &mids, block);
            nodes.copy_from_slice(&out[..WORDS]);
            pos = simd.u32_add(pos, one);
        }

        for (row, &w) in self.nodes.iter_mut().zip(&nodes) {
            simd.u32_store(w, row);
        }
        simd.u32_store(pos, &mut self.pos);
        nodes.fill(zero);
        zeroize::optimization_barrier(&nodes);
    }

    #[inline(always)]
    fn save(&self, lane: usize, job: &mut ChainJob) {
        for (w, bytes) in job.val[..WORDS * 4]
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .enumerate()
        {
            *bytes = self.nodes[w][lane].to_be_bytes();
        }
        job.start_pos = self.pos[lane];
    }

    #[inline(always)]
    fn clear(&mut self) {
        self.nodes.as_flattened_mut().zeroize();
    }
}

struct Sha256ChainsOp<'a> {
    jobs: &'a mut [ChainJob],
    n: usize,
    table: Option<(&'a mut [u32], usize)>,
}

impl<S: Simd> Operation<S> for Sha256ChainsOp<'_> {
    type Output = ();

    #[inline(always)]
    fn x86_v4c(self, simd: S)
    where
        S: X86V4C,
    {
        // Hardware SHA-NI (2 interleaved streams) with vzeroupper avoids AVX-to-SSE transition
        // penalties and outperforms wide word-parallel AVX-512 on SHA-NI-capable CPUs.
        sha256_interleaved_chains::<S, 2>(
            simd,
            self.jobs,
            self.n,
            self.table,
            #[inline(always)]
            |key| {
                simd.zero_upper();
                sha256_key_midstate(
                    simd,
                    key,
                    #[inline(always)]
                    |m, b| sha256::compress_sha_ni(simd, m, b),
                )
            },
            #[inline(always)]
            |mids, blocks| {
                simd.zero_upper();
                sha256::compress_sha_ni(simd, mids, blocks)
            },
        );
    }

    #[inline(always)]
    fn neon(self, simd: S)
    where
        S: Neon,
    {
        sha256_interleaved_chains::<S, 4>(
            simd,
            self.jobs,
            self.n,
            self.table,
            |key| sha256_key_midstate(simd, key, |m, b| sha256::compress_neon(simd, m, b)),
            |mids, blocks| sha256::compress_neon(simd, mids, blocks),
        );
    }

    #[inline(always)]
    fn portable(mut self, simd: S) {
        if self.table.is_none() {
            with_lpt_schedule(self.jobs, |jobs, active, n_active| match self.n {
                16 => {
                    let mut gear = Sha256PortableGear::<S, 4>::new(simd);
                    run_gear_lpt(&mut gear, jobs, active, n_active, 1);
                }
                24 => {
                    let mut gear = Sha256PortableGear::<S, 6>::new(simd);
                    run_gear_lpt(&mut gear, jobs, active, n_active, 1);
                }
                32 => {
                    let mut gear = Sha256PortableGear::<S, 8>::new(simd);
                    run_gear_lpt(&mut gear, jobs, active, n_active, 1);
                }
                _ => unreachable!("unsupported QUASI node length"),
            });
            return;
        }
        let words = self.n / 4;
        let zero = simd.u32_splat(0);
        let iv = core::array::from_fn(|i| simd.u32_splat(sha256::IV[i]));
        let pad = simd.u32_splat(0x8000_0000);
        let bit_len = simd.u32_splat(((64 + self.n + 4) * 8) as u32);
        for (chunk_idx, chunk) in self.jobs.chunks_mut(S::U32_LANES).enumerate() {
            let first = chunk_idx * S::U32_LANES;
            let record = table_writer(simd, &mut self.table, first);
            word_chains_lockstep::<S, true, _>(
                simd,
                chunk,
                words,
                |k| {
                    let mut b0 = [zero; 16];
                    b0[..8].copy_from_slice(&k);
                    sha256::compress_many(simd, &iv, b0)
                },
                |mid, group| {
                    let mut b1 = [zero; 16];
                    b1[..words].copy_from_slice(&group.nodes[..words]);
                    b1[words] = swap_bytes(simd, group.position);
                    b1[words + 1] = pad;
                    b1[15] = bit_len;
                    sha256::compress_many(simd, mid, b1)
                },
                record,
            );
        }
    }
}

pub(crate) fn sha256_run_chains(
    jobs: &mut [ChainJob],
    n: usize,
    table: Option<(&mut [u32], usize)>,
) {
    if jobs.is_empty() {
        return;
    }
    dispatch(Sha256ChainsOp { jobs, n, table });
}

// ---------------------------------------------------------------------------
// SHA3-256 chains
// ---------------------------------------------------------------------------

type Sha3Words = [u64; MAX_U64_LANES];

struct Sha3Block([Sha3Words; SHA3_RATE / 8]);

impl Sha3Block {
    #[inline(always)]
    fn permute_portable<S: Simd>(&self, simd: S) -> [Sha3Words; 4] {
        let zero = simd.u64_splat(0);
        let mut state = [zero; keccak::WORDS];
        for (dst, row) in state.iter_mut().zip(&self.0) {
            *dst = simd.u64_load(row);
        }
        keccak::permute_many(simd, &mut state);
        let mut out = [[0u64; MAX_U64_LANES]; 4];
        for (dst, &word) in out.iter_mut().zip(&state[..4]) {
            simd.u64_store(word, dst);
        }
        out
    }

    #[inline(always)]
    fn permute_arm_v9<S: ArmV9>(&self, simd: S) -> [Sha3Words; 4] {
        let zero = simd.u64_splat(0);
        let mut state = [zero; keccak::WORDS];
        let mut extra = [0u64; keccak::WORDS];
        let extra_lane = S::U64_LANES;
        for (i, row) in self.0.iter().enumerate() {
            state[i] = simd.u64_load(row);
            extra[i] = row[extra_lane];
        }
        keccak::permute_hybrid(simd, &mut state, &mut extra);
        let mut out = [[0u64; MAX_U64_LANES]; 4];
        for i in 0..4 {
            simd.u64_store(state[i], &mut out[i]);
            out[i][extra_lane] = extra[i];
        }
        out
    }
}

struct Sha3TableOp<'a> {
    jobs: &'a mut [ChainJob],
    n: usize,
    table: Option<(&'a mut [u32], usize)>,
}

impl Sha3TableOp<'_> {
    #[inline(always)]
    fn run(mut self, lanes: usize, permute: impl Fn(&Sha3Block) -> [Sha3Words; 4]) {
        let words = self.n / 8;
        let pos = 4 + words;
        for (group, jobs) in self.jobs.chunks_mut(lanes).enumerate() {
            let mut block = Sha3Block([[0; MAX_U64_LANES]; SHA3_RATE / 8]);
            for (lane, job) in jobs.iter().enumerate() {
                for (row, bytes) in block.0.iter_mut().zip(job.key.as_chunks::<8>().0) {
                    row[lane] = u64::from_le_bytes(*bytes);
                }
                for (row, bytes) in block.0[4..pos].iter_mut().zip(job.val.as_chunks::<8>().0) {
                    row[lane] = u64::from_le_bytes(*bytes);
                }
                block.0[16][lane] = 1 << 63;
            }
            run_lockstep(
                &mut block,
                jobs.iter().map(|job| job.steps),
                #[inline(always)]
                |block, step, all_active| {
                    for (lane, job) in jobs.iter().enumerate() {
                        block.0[pos][lane] = u64::from(job.start_pos + step) | (0x06 << 32);
                    }
                    let digest = permute(block);
                    for (lane, job) in jobs.iter().enumerate() {
                        if all_active || step < job.steps {
                            for (row, word) in block.0[4..pos].iter_mut().zip(&digest) {
                                row[lane] = word[lane];
                            }
                        }
                    }
                },
                #[inline(always)]
                |block, step| {
                    if let Some((ref mut table, total)) = self.table {
                        for (i, row) in block.0[4..pos].iter().enumerate() {
                            let offset = 2 * (step as usize * words + i) * total + group * lanes;
                            for (lane, &word) in row[..jobs.len()].iter().enumerate() {
                                table[offset + lane] = word as u32;
                                table[offset + total + lane] = (word >> 32) as u32;
                            }
                        }
                    }
                },
            );
            for (lane, job) in jobs.iter_mut().enumerate() {
                for (row, bytes) in block.0[4..pos].iter().zip(job.val.as_chunks_mut::<8>().0) {
                    *bytes = row[lane].to_le_bytes();
                }
                job.start_pos += job.steps;
                job.steps = 0;
            }
            block.0.as_flattened_mut().zeroize();
        }
    }
}

impl<S: Simd> Operation<S> for Sha3TableOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        self.run(S::U64_LANES, |block| block.permute_portable(simd));
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        self.run(S::U64_LANES + 1, |block| block.permute_arm_v9(simd));
    }
}

struct Sha3PortableGear<S: Simd, const WORDS: usize> {
    simd: S,
    keys: [Sha3Words; 4],
    nodes: [Sha3Words; WORDS],
    pos: Sha3Words,
}

impl<S: Simd, const WORDS: usize> Sha3PortableGear<S, WORDS> {
    #[inline(always)]
    const fn new(simd: S) -> Self {
        Self {
            simd,
            keys: [[0; MAX_U64_LANES]; 4],
            nodes: [[0; MAX_U64_LANES]; WORDS],
            pos: [0; MAX_U64_LANES],
        }
    }
}

impl<S: Simd, const WORDS: usize> GearKernel for Sha3PortableGear<S, WORDS> {
    #[inline(always)]
    fn lanes(&self) -> usize {
        S::U64_LANES
    }

    #[inline(always)]
    fn load(&mut self, lane: usize, job: &ChainJob) {
        for (row, bytes) in self.keys.iter_mut().zip(job.key.as_chunks::<8>().0) {
            row[lane] = u64::from_le_bytes(*bytes);
        }
        for (row, bytes) in self.nodes.iter_mut().zip(job.val.as_chunks::<8>().0) {
            row[lane] = u64::from_le_bytes(*bytes);
        }
        self.pos[lane] = u64::from(job.start_pos) | (0x06 << 32);
    }

    #[inline(always)]
    fn step_n(&mut self, steps: u32) {
        let simd = self.simd;
        let zero = simd.u64_splat(0);
        let one = simd.u64_splat(1);
        let last_pad = simd.u64_splat(1u64 << 63);
        let mut keys = [zero; 4];
        for (dst, row) in keys.iter_mut().zip(&self.keys) {
            *dst = simd.u64_load(row);
        }
        let mut nodes = [zero; WORDS];
        for (dst, row) in nodes.iter_mut().zip(&self.nodes) {
            *dst = simd.u64_load(row);
        }
        let mut pos = simd.u64_load(&self.pos);
        for _ in 0..steps {
            let mut state = [zero; keccak::WORDS];
            state[..4].copy_from_slice(&keys);
            state[4..4 + WORDS].copy_from_slice(&nodes);
            state[4 + WORDS] = pos;
            state[16] = last_pad;
            keccak::permute_many(simd, &mut state);
            nodes.copy_from_slice(&state[..WORDS]);
            pos = simd.u64_add(pos, one);
        }
        for (row, &word) in self.nodes.iter_mut().zip(&nodes) {
            simd.u64_store(word, row);
        }
        simd.u64_store(pos, &mut self.pos);
        nodes.fill(zero);
        zeroize::optimization_barrier(&nodes);
    }

    #[inline(always)]
    fn save(&self, lane: usize, job: &mut ChainJob) {
        for (row, bytes) in self.nodes.iter().zip(job.val.as_chunks_mut::<8>().0) {
            *bytes = row[lane].to_le_bytes();
        }
        job.start_pos = self.pos[lane] as u32;
    }

    #[inline(always)]
    fn clear(&mut self) {
        self.nodes.as_flattened_mut().zeroize();
    }
}

struct Sha3ArmV9Gear<S: ArmV9, const WORDS: usize> {
    simd: S,
    block: Sha3Block,
    pos: [u32; MAX_U64_LANES],
}

impl<S: ArmV9, const WORDS: usize> Sha3ArmV9Gear<S, WORDS> {
    #[inline(always)]
    fn new(simd: S) -> Self {
        let mut block = Sha3Block([[0; MAX_U64_LANES]; SHA3_RATE / 8]);
        block.0[16].fill(1 << 63);
        Self {
            simd,
            block,
            pos: [0; MAX_U64_LANES],
        }
    }
}

impl<S: ArmV9, const WORDS: usize> GearKernel for Sha3ArmV9Gear<S, WORDS> {
    #[inline(always)]
    fn lanes(&self) -> usize {
        S::U64_LANES + 1
    }

    #[inline(always)]
    fn load(&mut self, lane: usize, job: &ChainJob) {
        for (row, bytes) in self.block.0.iter_mut().zip(job.key.as_chunks::<8>().0) {
            row[lane] = u64::from_le_bytes(*bytes);
        }
        for (row, bytes) in self.block.0[4..4 + WORDS]
            .iter_mut()
            .zip(job.val.as_chunks::<8>().0)
        {
            row[lane] = u64::from_le_bytes(*bytes);
        }
        self.pos[lane] = job.start_pos;
    }

    #[inline(always)]
    fn step_n(&mut self, steps: u32) {
        let simd = self.simd;
        let extra_lane = S::U64_LANES;
        let zero = simd.u64_splat(0);
        let one = simd.u64_splat(1);
        let last_pad = simd.u64_splat(1u64 << 63);

        let mut keys_v = [zero; 4];
        let mut keys_s = [0u64; 4];
        for i in 0..4 {
            keys_v[i] = simd.u64_load(&self.block.0[i]);
            keys_s[i] = self.block.0[i][extra_lane];
        }
        let mut nodes_v = [zero; WORDS];
        let mut nodes_s = [0u64; WORDS];
        for i in 0..WORDS {
            nodes_v[i] = simd.u64_load(&self.block.0[4 + i]);
            nodes_s[i] = self.block.0[4 + i][extra_lane];
        }
        let mut pos_arr = [0u64; MAX_U64_LANES];
        for lane in 0..extra_lane {
            pos_arr[lane] = u64::from(self.pos[lane]) | (0x06 << 32);
        }
        let mut pos_v = simd.u64_load(&pos_arr);
        let mut pos_s = u64::from(self.pos[extra_lane]) | (0x06 << 32);

        for _ in 0..steps {
            let mut state = [zero; keccak::WORDS];
            let mut extra = [0u64; keccak::WORDS];
            state[..4].copy_from_slice(&keys_v);
            state[4..4 + WORDS].copy_from_slice(&nodes_v);
            state[4 + WORDS] = pos_v;
            state[16] = last_pad;
            extra[..4].copy_from_slice(&keys_s);
            extra[4..4 + WORDS].copy_from_slice(&nodes_s);
            extra[4 + WORDS] = pos_s;
            extra[16] = 1u64 << 63;
            keccak::permute_hybrid(simd, &mut state, &mut extra);
            nodes_v.copy_from_slice(&state[..WORDS]);
            nodes_s.copy_from_slice(&extra[..WORDS]);
            pos_v = simd.u64_add(pos_v, one);
            pos_s += 1;
        }

        for i in 0..WORDS {
            simd.u64_store(nodes_v[i], &mut self.block.0[4 + i]);
            self.block.0[4 + i][extra_lane] = nodes_s[i];
        }
        simd.u64_store(pos_v, &mut pos_arr);
        for lane in 0..extra_lane {
            self.pos[lane] = pos_arr[lane] as u32;
        }
        self.pos[extra_lane] = pos_s as u32;
        nodes_v.fill(zero);
        nodes_s.zeroize();
        zeroize::optimization_barrier(&nodes_v);
    }

    #[inline(always)]
    fn save(&self, lane: usize, job: &mut ChainJob) {
        for (row, bytes) in self.block.0[4..4 + WORDS]
            .iter()
            .zip(job.val.as_chunks_mut::<8>().0)
        {
            *bytes = row[lane].to_le_bytes();
        }
        job.start_pos = self.pos[lane];
    }

    #[inline(always)]
    fn clear(&mut self) {
        self.block.0.as_flattened_mut().zeroize();
    }
}

struct Sha3GearOp<'a> {
    jobs: &'a mut [ChainJob],
    active: &'a mut [usize],
    n_active: usize,
    n: usize,
}

impl<S: Simd> Operation<S> for Sha3GearOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        match self.n {
            16 => {
                let mut gear = Sha3PortableGear::<S, 2>::new(simd);
                run_gear_lpt(&mut gear, self.jobs, self.active, self.n_active, 1);
            }
            24 => {
                let mut gear = Sha3PortableGear::<S, 3>::new(simd);
                run_gear_lpt(&mut gear, self.jobs, self.active, self.n_active, 1);
            }
            32 => {
                let mut gear = Sha3PortableGear::<S, 4>::new(simd);
                run_gear_lpt(&mut gear, self.jobs, self.active, self.n_active, 1);
            }
            _ => unreachable!("unsupported QUASI node length"),
        }
    }

    #[inline(always)]
    fn arm_v9(self, simd: S)
    where
        S: ArmV9,
    {
        match self.n {
            16 => {
                let mut gear = Sha3ArmV9Gear::<S, 2>::new(simd);
                run_gear_lpt(&mut gear, self.jobs, self.active, self.n_active, 1);
            }
            24 => {
                let mut gear = Sha3ArmV9Gear::<S, 3>::new(simd);
                run_gear_lpt(&mut gear, self.jobs, self.active, self.n_active, 1);
            }
            32 => {
                let mut gear = Sha3ArmV9Gear::<S, 4>::new(simd);
                run_gear_lpt(&mut gear, self.jobs, self.active, self.n_active, 1);
            }
            _ => unreachable!("unsupported QUASI node length"),
        }
    }
}

pub(crate) fn sha3_run_chains(jobs: &mut [ChainJob], n: usize, table: Option<(&mut [u32], usize)>) {
    if jobs.is_empty() {
        return;
    }
    if table.is_some() {
        dispatch(Sha3TableOp { jobs, n, table });
        return;
    }
    with_lpt_schedule(jobs, |jobs, active, n_active| {
        dispatch(Sha3GearOp {
            jobs,
            active,
            n_active,
            n,
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_simd::check_dispatch;
    use commonware_utils::TestRng;
    use rand_core::Rng as _;
    use sha2::{Digest as _, Sha256 as ReferenceSha256};
    use sha3::Sha3_256;

    fn blake3_step_ref(key: &[u8; 32], node: &[u8], pos: u32, n: usize) -> [u8; MAX_N] {
        let mut block = [0u8; 64];
        block[60 - n..60].copy_from_slice(&node[..n]);
        block[60..64].copy_from_slice(&pos.to_le_bytes());
        let hash = blake3::keyed_hash(key, &block);
        let mut out = [0u8; MAX_N];
        out[..n].copy_from_slice(&hash.as_bytes()[..n]);
        out
    }

    fn sha256_step_ref(key: &[u8; 32], node: &[u8], pos: u32, n: usize) -> [u8; MAX_N] {
        let mut h = ReferenceSha256::new();
        h.update(key);
        h.update([0u8; 32]);
        h.update(&node[..n]);
        h.update(pos.to_le_bytes());
        let hash = h.finalize();
        let mut out = [0u8; MAX_N];
        out[..n].copy_from_slice(&hash[..n]);
        out
    }

    fn sha3_step_ref(key: &[u8; 32], node: &[u8], pos: u32, n: usize) -> [u8; MAX_N] {
        let mut h = Sha3_256::new();
        h.update(key);
        h.update(&node[..n]);
        h.update(pos.to_le_bytes());
        let hash = h.finalize();
        let mut out = [0u8; MAX_N];
        out[..n].copy_from_slice(&hash[..n]);
        out
    }

    fn run_reference(
        jobs: &[ChainJob],
        n: usize,
        step_fn: impl Fn(&[u8; 32], &[u8], u32, usize) -> [u8; MAX_N],
    ) -> (Vec<[u8; MAX_N]>, Vec<Vec<[u8; MAX_N]>>) {
        let mut finals = Vec::with_capacity(jobs.len());
        let mut trace = Vec::with_capacity(jobs.len());
        for job in jobs {
            let mut cur = job.val;
            let mut history = Vec::with_capacity(job.steps as usize + 1);
            history.push(cur);
            for s in 0..job.steps {
                cur = step_fn(&job.key, &cur, job.start_pos + s, n);
                history.push(cur);
            }
            finals.push(cur);
            trace.push(history);
        }
        (finals, trace)
    }

    #[derive(Clone, Copy)]
    struct OwnedChainCheck<'a> {
        family: u8,
        jobs: &'a [ChainJob],
        n: usize,
        record_table: bool,
    }

    impl<S: Simd> Operation<S> for OwnedChainCheck<'_> {
        type Output = (Vec<[u8; MAX_N]>, Vec<u32>);

        fn x86_v4c(self, simd: S) -> Self::Output
        where
            S: X86V4C,
        {
            let mut jobs = self.jobs.to_vec();
            let count = jobs.len();
            let max_steps = jobs.iter().map(|j| j.steps as usize).max().unwrap_or(0);
            let mut table = if self.record_table {
                vec![0u32; (max_steps + 1) * (self.n / 4) * count]
            } else {
                Vec::new()
            };
            let tbl_opt = self.record_table.then_some((table.as_mut_slice(), count));
            match self.family {
                0 => {
                    if tbl_opt.is_some() {
                        Blake3TableOp {
                            jobs: &mut jobs,
                            n: self.n,
                            table: tbl_opt,
                        }
                        .x86_v4c(simd);
                    } else {
                        with_lpt_schedule(&mut jobs, |j, a, na| {
                            Blake3GearOp {
                                jobs: j,
                                active: a,
                                n_active: na,
                                n: self.n,
                            }
                            .x86_v4c(simd);
                        });
                    }
                }
                1 => {
                    Sha256ChainsOp {
                        jobs: &mut jobs,
                        n: self.n,
                        table: tbl_opt,
                    }
                    .x86_v4c(simd);
                }
                2 => {
                    if tbl_opt.is_some() {
                        Sha3TableOp {
                            jobs: &mut jobs,
                            n: self.n,
                            table: tbl_opt,
                        }
                        .x86_v4c(simd);
                    } else {
                        with_lpt_schedule(&mut jobs, |j, a, na| {
                            Sha3GearOp {
                                jobs: j,
                                active: a,
                                n_active: na,
                                n: self.n,
                            }
                            .x86_v4c(simd);
                        });
                    }
                }
                _ => unreachable!(),
            }
            (jobs.into_iter().map(|j| j.val).collect(), table)
        }

        fn neon(self, simd: S) -> Self::Output
        where
            S: Neon,
        {
            let mut jobs = self.jobs.to_vec();
            let count = jobs.len();
            let max_steps = jobs.iter().map(|j| j.steps as usize).max().unwrap_or(0);
            let mut table = if self.record_table {
                vec![0u32; (max_steps + 1) * (self.n / 4) * count]
            } else {
                Vec::new()
            };
            let tbl_opt = self.record_table.then_some((table.as_mut_slice(), count));
            match self.family {
                0 => {
                    if tbl_opt.is_some() {
                        Blake3TableOp {
                            jobs: &mut jobs,
                            n: self.n,
                            table: tbl_opt,
                        }
                        .neon(simd);
                    } else {
                        with_lpt_schedule(&mut jobs, |j, a, na| {
                            Blake3GearOp {
                                jobs: j,
                                active: a,
                                n_active: na,
                                n: self.n,
                            }
                            .neon(simd);
                        });
                    }
                }
                1 => {
                    Sha256ChainsOp {
                        jobs: &mut jobs,
                        n: self.n,
                        table: tbl_opt,
                    }
                    .neon(simd);
                }
                2 => {
                    if tbl_opt.is_some() {
                        Sha3TableOp {
                            jobs: &mut jobs,
                            n: self.n,
                            table: tbl_opt,
                        }
                        .neon(simd);
                    } else {
                        with_lpt_schedule(&mut jobs, |j, a, na| {
                            Sha3GearOp {
                                jobs: j,
                                active: a,
                                n_active: na,
                                n: self.n,
                            }
                            .neon(simd);
                        });
                    }
                }
                _ => unreachable!(),
            }
            (jobs.into_iter().map(|j| j.val).collect(), table)
        }

        fn arm_v9(self, simd: S) -> Self::Output
        where
            S: ArmV9,
        {
            let mut jobs = self.jobs.to_vec();
            let count = jobs.len();
            let max_steps = jobs.iter().map(|j| j.steps as usize).max().unwrap_or(0);
            let mut table = if self.record_table {
                vec![0u32; (max_steps + 1) * (self.n / 4) * count]
            } else {
                Vec::new()
            };
            let tbl_opt = self.record_table.then_some((table.as_mut_slice(), count));
            match self.family {
                0 => {
                    if tbl_opt.is_some() {
                        Blake3TableOp {
                            jobs: &mut jobs,
                            n: self.n,
                            table: tbl_opt,
                        }
                        .arm_v9(simd);
                    } else {
                        with_lpt_schedule(&mut jobs, |j, a, na| {
                            Blake3GearOp {
                                jobs: j,
                                active: a,
                                n_active: na,
                                n: self.n,
                            }
                            .arm_v9(simd);
                        });
                    }
                }
                1 => {
                    Sha256ChainsOp {
                        jobs: &mut jobs,
                        n: self.n,
                        table: tbl_opt,
                    }
                    .arm_v9(simd);
                }
                2 => {
                    if tbl_opt.is_some() {
                        Sha3TableOp {
                            jobs: &mut jobs,
                            n: self.n,
                            table: tbl_opt,
                        }
                        .arm_v9(simd);
                    } else {
                        with_lpt_schedule(&mut jobs, |j, a, na| {
                            Sha3GearOp {
                                jobs: j,
                                active: a,
                                n_active: na,
                                n: self.n,
                            }
                            .arm_v9(simd);
                        });
                    }
                }
                _ => unreachable!(),
            }
            (jobs.into_iter().map(|j| j.val).collect(), table)
        }

        fn portable(self, simd: S) -> Self::Output {
            let mut jobs = self.jobs.to_vec();
            let count = jobs.len();
            let max_steps = jobs.iter().map(|j| j.steps as usize).max().unwrap_or(0);
            let mut table = if self.record_table {
                vec![0u32; (max_steps + 1) * (self.n / 4) * count]
            } else {
                Vec::new()
            };
            let tbl_opt = self.record_table.then_some((table.as_mut_slice(), count));
            match self.family {
                0 => {
                    if tbl_opt.is_some() {
                        Blake3TableOp {
                            jobs: &mut jobs,
                            n: self.n,
                            table: tbl_opt,
                        }
                        .portable(simd);
                    } else {
                        with_lpt_schedule(&mut jobs, |j, a, na| {
                            Blake3GearOp {
                                jobs: j,
                                active: a,
                                n_active: na,
                                n: self.n,
                            }
                            .portable(simd);
                        });
                    }
                }
                1 => {
                    Sha256ChainsOp {
                        jobs: &mut jobs,
                        n: self.n,
                        table: tbl_opt,
                    }
                    .portable(simd);
                }
                2 => {
                    if tbl_opt.is_some() {
                        Sha3TableOp {
                            jobs: &mut jobs,
                            n: self.n,
                            table: tbl_opt,
                        }
                        .portable(simd);
                    } else {
                        with_lpt_schedule(&mut jobs, |j, a, na| {
                            Sha3GearOp {
                                jobs: j,
                                active: a,
                                n_active: na,
                                n: self.n,
                            }
                            .portable(simd);
                        });
                    }
                }
                _ => unreachable!(),
            }
            (jobs.into_iter().map(|j| j.val).collect(), table)
        }
    }

    #[test]
    fn simd_chain_kernels_match_scalar_across_all_backends() {
        let mut rng = TestRng::new(909);
        // Cover mixed lengths including 0 steps, 1 step (Q0), 255 steps, 510 steps (Q2),
        // and >32 jobs to exercise wide gear handoffs.
        let step_sets: &[&[u32]] = &[
            &[1],
            &[0, 1, 2, 17, 255, 510],
            &[
                0, 3, 7, 15, 31, 63, 127, 255, 510, 1, 2, 4, 8, 16, 32, 64, 128, 200, 19, 0, 55,
                99, 144, 211, 13, 29, 41, 88, 173, 240, 255, 5, 11, 23, 37,
            ],
        ];

        for &n in &[16usize, 24, 32] {
            for &steps_list in step_sets {
                let mut jobs = Vec::with_capacity(steps_list.len());
                for (i, &steps) in steps_list.iter().enumerate() {
                    let mut key = [0u8; 32];
                    let mut val = [0u8; MAX_N];
                    rng.fill_bytes(&mut key);
                    rng.fill_bytes(&mut val[..n]);
                    jobs.push(ChainJob {
                        key,
                        val,
                        start_pos: ((i as u32) << 16) | (i as u32),
                        steps,
                    });
                }

                for family in 0u8..3 {
                    let (ref_finals, ref_trace) = match family {
                        0 => run_reference(&jobs, n, blake3_step_ref),
                        1 => run_reference(&jobs, n, sha256_step_ref),
                        2 => run_reference(&jobs, n, sha3_step_ref),
                        _ => unreachable!(),
                    };

                    // Without table (LPT gear / interleaved streams).
                    let (finals, _) = check_dispatch(OwnedChainCheck {
                        family,
                        jobs: &jobs,
                        n,
                        record_table: false,
                    });
                    assert_eq!(finals, ref_finals, "family={family}, n={n}, no-table");

                    // With table recording (check every valid step 0..=job.steps).
                    // Note: Sha256Streams leaves rows beyond job.steps at 0, whereas
                    // lockstep holds the terminal node, so verify each job up to its own steps.
                    let max_steps = jobs.iter().map(|j| j.steps as usize).max().unwrap_or(0);
                    if max_steps <= 510 && jobs.len() <= 6 {
                        let mut jobs_copy = jobs.clone();
                        let count = jobs_copy.len();
                        let mut table = vec![0u32; (max_steps + 1) * (n / 4) * count];
                        match family {
                            0 => blake3_run_chains(&mut jobs_copy, n, Some((&mut table, count))),
                            1 => sha256_run_chains(&mut jobs_copy, n, Some((&mut table, count))),
                            2 => sha3_run_chains(&mut jobs_copy, n, Some((&mut table, count))),
                            _ => unreachable!(),
                        }
                        let words = n / 4;
                        for (j, hist) in ref_trace.iter().enumerate() {
                            assert_eq!(jobs_copy[j].val, ref_finals[j]);
                            for (step, expected_node) in hist.iter().enumerate() {
                                let mut got = [0u8; MAX_N];
                                for w in 0..words {
                                    let word = table[(step * words + w) * count + j];
                                    got[w * 4..w * 4 + 4].copy_from_slice(&word.to_le_bytes());
                                }
                                assert_eq!(
                                    got[..n],
                                    expected_node[..n],
                                    "family={family}, n={n}, job={j}, step={step}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}
