use blake3_servil_core::throughput::{Batch as SvBatch, Block as SvBlock};
use commonware_cryptography::{
    Hasher as _,
    blake3::{Blake3 as RefCwBlake3, Digest},
};
use commonware_cryptography_blake3 as cw_b3;
use commonware_parallel::{Rayon, Sequential, rayon::ThreadPoolBuilder};
use commonware_utils::NZUsize;
use std::hint::black_box;
use std::time::Instant;

use commonware_parallel::Strategy;
use core::num::NonZeroUsize;

pub(crate) fn hash_batches<D, M>(
    messages: &[M],
    lanes: usize,
    strategy: &impl Strategy,
    hash: impl Fn(&[M]) -> Vec<D> + Sync,
) -> Vec<D>
where
    D: Clone + Send,
    M: AsRef<[u8]> + Sync,
{
    if messages.is_empty() {
        return Vec::new();
    }
    let units = messages.len().div_ceil(lanes);
    let bytes = messages.iter().fold(0usize, |bytes, message| {
        bytes.saturating_add(message.as_ref().len())
    });
    strategy.run_batches(units, NonZeroUsize::MIN, bytes.div_ceil(units), |batches| {
        // A serial run hashes the whole input as one batch, whose digests need no copy.
        if batches.is_whole() {
            return hash(messages);
        }
        batches
            .map_collect_vec(
                |ranges| {
                    ranges.into_iter().map(|range| {
                        let end = range.end.saturating_mul(lanes).min(messages.len());
                        &messages[range.start * lanes..end]
                    })
                },
                &hash,
            )
            .concat()
    })
}

use cw_b3::{
    CHUNK_LEN,
    hazmat::{
        ChainingValue, Mode, hash_subtree_non_root, merge_subtrees_non_root, merge_subtrees_root,
    },
};

fn native_many<M: AsRef<[u8]> + Sync>(messages: &[M], strategy: &impl Strategy) -> Vec<Digest> {
    hash_batches(messages, 1, strategy, |part| {
        let mut out = vec![[0; 32]; part.len()];
        cw_b3::hash_many(part, &mut out);
        out.into_iter().map(Digest).collect()
    })
}

use core::{iter::Peekable, ops::Range};

/// The remaining parts and the byte offset of the first one in the message.
#[derive(Clone, Copy)]
struct Input<'a> {
    parts: &'a [&'a [u8]],
    base: usize,
}

impl Input<'_> {
    // Both the batch boundaries and the subtrees within a batch arrive in order.
    fn seek(&mut self, offset: usize) {
        while self.base + self.parts[0].len() <= offset {
            self.base += self.parts[0].len();
            self.parts = &self.parts[1..];
        }
    }

    fn subtree(&mut self, offset: usize, len: usize) -> ChainingValue {
        self.seek(offset);
        let start = offset - self.base;
        hash_subtree_non_root(
            &self.parts[0][start..start + len],
            offset as u64,
            Mode::Hash,
        )
    }

    /// A batch can cross tree boundaries. Hash the largest aligned subtree
    /// that fits at each offset, counting a short final chunk as one chunk.
    ///
    /// ```text
    /// ranges     0..5     5..10      10..14
    /// subtrees   4 + 1    1 + 2 + 2  2 + 2
    /// ```
    fn hash(
        mut self,
        mut range: Range<usize>,
        len: usize,
    ) -> impl Iterator<Item = (usize, ChainingValue)> {
        // The last batch also owns the bytes after the last complete chunk.
        if range.end == len / CHUNK_LEN {
            range.end = len.div_ceil(CHUNK_LEN);
        }
        let mut next = |range: &mut Range<usize>| {
            let count = 1usize << range.start.trailing_zeros().min(range.len().ilog2());
            let offset = range.start * CHUNK_LEN;
            let bytes = (len - offset).min(count * CHUNK_LEN);
            let value = self.subtree(offset, bytes);
            range.start += count;
            (count, value)
        };

        // Keep the first result inline so an aligned subtree needs no allocation.
        let first = next(&mut range);
        let mut rest = Vec::new();
        while !range.is_empty() {
            rest.push(next(&mut range));
        }
        core::iter::once(first).chain(rest)
    }
}

/// Consume one BLAKE3 subtree from the ordered batch results.
fn reduce(
    nodes: &mut Peekable<impl Iterator<Item = (usize, ChainingValue)>>,
    chunks: usize,
    root: bool,
) -> ChainingValue {
    if let Some((_, value)) = nodes.next_if(|(count, _)| *count == chunks) {
        return value;
    }

    // The left child is the largest power of two strictly below the parent size.
    let left = 1usize << (chunks - 1).ilog2();
    let l = reduce(nodes, left, false);
    let r = reduce(nodes, chunks - left, false);

    // Only the final merge sets the BLAKE3 root flag.
    if root {
        *merge_subtrees_root(&l, &r, Mode::Hash).as_bytes()
    } else {
        merge_subtrees_non_root(&l, &r, Mode::Hash)
    }
}

fn hash_across(parts: &[&[u8]], strategy: &impl Strategy) -> Digest {
    // This driver supplies one contiguous buffer to the tree planner.
    assert_eq!(parts.len(), 1);
    let Some(len) = parts
        .iter()
        .try_fold(0usize, |n, part| n.checked_add(part.len()))
    else {
        return Digest(*cw_b3::hash_parts(parts).as_bytes());
    };
    if len <= CHUNK_LEN {
        return Digest(*cw_b3::hash_parts(parts).as_bytes());
    }

    // Plan over complete chunks. Counting a short tail as a full chunk
    // can misalign every batch after the first.
    let full = len / CHUNK_LEN;
    strategy.run_batches(full, NonZeroUsize::MIN, len.div_ceil(full), |batches| {
        if batches.is_whole() {
            return Digest(*cw_b3::hash_parts(parts).as_bytes());
        }

        // Locate each batch in one pass over the parts. Workers borrow the message.
        let mut input = Input { parts, base: 0 };
        let batches = batches.map_collect_vec(
            |ranges| {
                ranges.into_iter().map(move |range| {
                    input.seek(range.start * CHUNK_LEN);
                    (input, range)
                })
            },
            |(input, range)| input.hash(range, len),
        );

        // Batch order is message order, regardless of which worker finished first.
        let mut nodes = batches.into_iter().flatten().peekable();
        Digest(reduce(&mut nodes, len.div_ceil(CHUNK_LEN), true))
    })
}

fn measure_us(mut f: impl FnMut(), min_iters: usize, min_secs: f64) -> f64 {
    for _ in 0..min_iters.clamp(3, 50) {
        f();
    }
    let mut rounds = [0.0f64; 5];
    for r in &mut rounds {
        let mut iters = 0usize;
        let t0 = Instant::now();
        let group = if min_iters >= 100 { 64 } else { 1 };
        while iters < min_iters || t0.elapsed().as_secs_f64() < min_secs {
            for _ in 0..group {
                f();
            }
            iters += group;
        }
        *r = t0.elapsed().as_secs_f64() * 1e6 / (iters as f64);
    }
    rounds.sort_by(|a, b| a.total_cmp(b));
    rounds[2]
}

fn fill_pattern(buf: &mut [u8]) {
    for (i, b) in buf.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(37).wrapping_add(13)) & 0xff) as u8;
    }
}

fn to_sv_blocks(msg: &[u8]) -> Vec<SvBlock> {
    let nblocks = msg.len().div_ceil(64).max(1);
    let mut blocks = vec![SvBlock::ZERO; nblocks];
    SvBlock::bytes_mut(&mut blocks)[..msg.len()].copy_from_slice(msg);
    blocks
}

fn main() {
    let mode = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "single".to_string());
    blake3_servil_core::initialize();

    if mode == "parallel" {
        let threads = std::num::NonZeroUsize::new(8).unwrap();
        blake3_servil::initialize_multithreaded(Some(threads));
        let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(8))).unwrap();
        let ref_pool = rayon::ThreadPoolBuilder::new()
            .num_threads(8)
            .build()
            .unwrap();

        let sv_hash_mt_slice = |msg: &[u8]| {
            let mut h = blake3_servil::convenience::Hasher::new(
                blake3_servil::Mode::Plain,
                Some(msg.len() as u64),
            );
            blake3_servil::throughput::update_multithreaded(&mut h, msg);
            h.finalize()
        };

        let mut rows = Vec::new();
        for &len in &[131_072usize, 262_144, 1_048_576, 16_777_216] {
            let mut msg = vec![0u8; len];
            fill_pattern(&mut msg);
            let sv_blocks = to_sv_blocks(&msg);
            let exp = blake3::hash(&msg);
            assert_eq!(hash_across(&[&msg], &strategy).as_ref(), exp.as_bytes());
            assert_eq!(
                RefCwBlake3::hash_across(&[&msg], &strategy).as_ref(),
                exp.as_bytes()
            );
            assert_eq!(
                ref_pool
                    .install(|| {
                        let mut h = blake3::Hasher::new();
                        h.update_rayon(&msg);
                        h.finalize()
                    })
                    .as_bytes(),
                exp.as_bytes()
            );
            assert_eq!(sv_hash_mt_slice(&msg).as_bytes(), exp.as_bytes());
            assert_eq!(
                blake3_servil::throughput::hash_multithreaded(
                    blake3_servil::Mode::Plain,
                    &sv_blocks,
                    len
                )
                .as_bytes(),
                exp.as_bytes()
            );

            let cw = measure_us(
                || {
                    black_box(hash_across(black_box(&[msg.as_slice()]), &strategy));
                },
                5,
                0.25,
            );
            let rf_rayon = measure_us(
                || {
                    black_box(ref_pool.install(|| {
                        let mut h = blake3::Hasher::new();
                        h.update_rayon(black_box(&msg));
                        h.finalize()
                    }));
                },
                5,
                0.25,
            );
            let rf_cw = measure_us(
                || {
                    black_box(RefCwBlake3::hash_across(
                        black_box(&[msg.as_slice()]),
                        &strategy,
                    ));
                },
                5,
                0.25,
            );
            let sv_slice = measure_us(
                || {
                    black_box(sv_hash_mt_slice(black_box(&msg)));
                },
                5,
                0.25,
            );
            let sv_blk = measure_us(
                || {
                    black_box(blake3_servil::throughput::hash_multithreaded(
                        blake3_servil::Mode::Plain,
                        black_box(&sv_blocks),
                        len,
                    ));
                },
                5,
                0.25,
            );

            rows.push(serde_json::json!({
                "len": len,
                "cw_us": cw,
                "ref_rayon_us": rf_rayon,
                "ref_cw_us": rf_cw,
                "servil_slice_us": sv_slice,
                "servil_blk_us": sv_blk,
                "cw_gbps": (len as f64 / 1e9) / (cw / 1e6),
                "ref_rayon_gbps": (len as f64 / 1e9) / (rf_rayon / 1e6),
                "ref_cw_gbps": (len as f64 / 1e9) / (rf_cw / 1e6),
                "servil_slice_gbps": (len as f64 / 1e9) / (sv_slice / 1e6),
                "servil_blk_gbps": (len as f64 / 1e9) / (sv_blk / 1e6),
            }));
        }

        // Parallel hash_many (count=128, len=64 & 4096)
        let mut hm_rows = Vec::new();
        for &len in &[64usize, 4096] {
            let mut msgs: Vec<Vec<u8>> = (0..128).map(|_| vec![0u8; len]).collect();
            for (i, m) in msgs.iter_mut().enumerate() {
                fill_pattern(m);
                m[0] = i as u8;
            }
            let bpb = len.div_ceil(64).max(1);
            let mut sv_batch_blocks = vec![SvBlock::ZERO; 128 * bpb];
            let sv_batch = SvBatch::from_blocks_with(&mut sv_batch_blocks, len, |i, dst| {
                dst.copy_from_slice(&msgs[i]);
            });
            let mut sv_out = vec![[0u8; 32]; 128];
            blake3_servil::throughput::hash_many_multithreaded(
                blake3_servil::Mode::Plain,
                &sv_batch,
                &mut sv_out,
            );
            let cw_digs = native_many(&msgs, &strategy);
            for i in 0..128 {
                assert_eq!(cw_digs[i].as_ref(), &sv_out[i]);
            }

            let cw = measure_us(
                || {
                    black_box(native_many(black_box(&msgs), &strategy));
                },
                5,
                0.20,
            );
            let rf = measure_us(
                || {
                    black_box(RefCwBlake3::hash_many(black_box(&msgs), &strategy));
                },
                5,
                0.20,
            );
            let sv_pre = measure_us(
                || {
                    blake3_servil::throughput::hash_many_multithreaded(
                        blake3_servil::Mode::Plain,
                        black_box(&sv_batch),
                        black_box(&mut sv_out),
                    );
                },
                5,
                0.20,
            );
            hm_rows.push(serde_json::json!({
                "count": 128, "len": len,
                "cw_us": cw, "ref_us": rf, "servil_pre_us": sv_pre,
            }));
        }

        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "parallel_hash_across": rows,
                "parallel_hash_many": hm_rows,
            }))
            .unwrap()
        );
        return;
    }

    // Single-core benchmarks (run under taskset -c 0)
    let mut single_shot = Vec::new();
    for &len in &[
        32usize, 64, 256, 1024, 4096, 8192, 16_384, 32_768, 65_536, 262_144, 1_048_576, 16_777_216,
    ] {
        let mut msg = vec![0u8; len];
        fill_pattern(&mut msg);
        let sv_blocks = to_sv_blocks(&msg);
        let h_cw = cw_b3::hash(&msg);
        let h_rf = blake3::hash(&msg);
        let h_sv = blake3_servil_core::convenience::hash(&msg);
        let h_sv_blk = blake3_servil_core::throughput::hash_blocks(
            blake3_servil_core::Mode::Plain,
            &sv_blocks,
            len,
        );
        assert_eq!(h_cw.as_bytes(), h_rf.as_bytes());
        assert_eq!(h_sv.as_bytes(), h_rf.as_bytes());
        assert_eq!(h_sv_blk.as_bytes(), h_rf.as_bytes());

        let min_it = if len >= 1_048_576 {
            5
        } else if len >= 65_536 {
            20
        } else {
            200
        };
        let secs = if len >= 16_777_216 { 0.30 } else { 0.15 };
        let cw = measure_us(
            || {
                black_box(cw_b3::hash(black_box(&msg)));
            },
            min_it,
            secs,
        );
        let rf = measure_us(
            || {
                black_box(blake3::hash(black_box(&msg)));
            },
            min_it,
            secs,
        );
        let sv = measure_us(
            || {
                black_box(blake3_servil_core::convenience::hash(black_box(&msg)));
            },
            min_it,
            secs,
        );
        let sv_blk = measure_us(
            || {
                black_box(blake3_servil_core::throughput::hash_blocks(
                    blake3_servil_core::Mode::Plain,
                    black_box(&sv_blocks),
                    len,
                ));
            },
            min_it,
            secs,
        );
        single_shot.push(serde_json::json!({
            "len": len,
            "cw_us": cw, "ref_us": rf, "servil_us": sv, "servil_blk_us": sv_blk,
            "cw_gbps": (len as f64 / 1e9) / (cw / 1e6),
            "ref_gbps": (len as f64 / 1e9) / (rf / 1e6),
            "servil_gbps": (len as f64 / 1e9) / (sv / 1e6),
            "servil_blk_gbps": (len as f64 / 1e9) / (sv_blk / 1e6),
        }));
    }

    // QMDB multi-part shapes
    let mut qbuf = [0u8; 105];
    fill_pattern(&mut qbuf);
    let mut qmdb = Vec::new();
    for (shape, parts) in [
        ("bmt_leaf_36", vec![&qbuf[..4], &qbuf[4..36]]),
        ("mmr_leaf_40", vec![&qbuf[..8], &qbuf[8..40]]),
        ("bmt_node_64", vec![&qbuf[..32], &qbuf[32..64]]),
        ("mmr_node_72", vec![&qbuf[..8], &qbuf[8..40], &qbuf[40..72]]),
        ("unordered_73", vec![&qbuf[..8], &qbuf[8..73]]),
        ("ordered_105", vec![&qbuf[..8], &qbuf[8..105]]),
    ] {
        let mut checked =
            blake3_servil_core::convenience::Hasher::new(blake3_servil_core::Mode::Plain, None);
        for p in &parts {
            checked.update(p);
        }
        let exp = blake3::hash(&parts.concat());
        assert_eq!(cw_b3::hash_parts(&parts).as_bytes(), exp.as_bytes());
        assert_eq!(checked.finalize().as_bytes(), exp.as_bytes());
        let cw = measure_us(
            || {
                black_box(cw_b3::hash_parts(black_box(&parts)));
            },
            500,
            0.15,
        );
        let rf = measure_us(
            || {
                black_box(RefCwBlake3::hash(black_box(&parts)));
            },
            500,
            0.15,
        );
        let sv = measure_us(
            || {
                let mut h = blake3_servil_core::convenience::Hasher::new(
                    blake3_servil_core::Mode::Plain,
                    None,
                );
                for p in black_box(&parts) {
                    h.update(p);
                }
                black_box(h.finalize());
            },
            500,
            0.15,
        );
        qmdb.push(
            serde_json::json!({ "shape": shape, "cw_us": cw, "ref_us": rf, "servil_us": sv }),
        );
    }

    // Batched hash_many (count=64) across QMDB & short sizes (32B, 40B, 64B, 72B, 256B)
    let mut many = Vec::new();
    {
        let mut leaves32 = [[0u8; 32]; 64];
        for (i, l) in leaves32.iter_mut().enumerate() {
            fill_pattern(l);
            l[0] = i as u8;
        }
        let mut out_cw = [[0u8; 32]; 64];
        let mut out_sv = [[0u8; 32]; 64];
        let mut out_rf = [[0u8; 32]; 64];
        cw_b3::hash_many_packed_32(&leaves32, &mut out_cw);
        blake3_servil_core::throughput::hash_many(
            blake3_servil_core::Mode::Plain,
            &leaves32[..],
            &mut out_sv,
        );
        for i in 0..64 {
            out_rf[i] = *blake3::hash(&leaves32[i]).as_bytes();
        }
        assert_eq!(out_cw, out_rf);
        assert_eq!(out_sv, out_rf);

        let cw_packed = measure_us(
            || {
                cw_b3::hash_many_packed_32(black_box(&leaves32), black_box(&mut out_cw));
            },
            100,
            0.15,
        );
        let cw_gen = measure_us(
            || {
                cw_b3::hash_many(black_box(&leaves32), black_box(&mut out_cw));
            },
            100,
            0.15,
        );
        let rf = measure_us(
            || {
                for (inp, dst) in black_box(&leaves32)
                    .iter()
                    .zip(black_box(&mut out_rf).iter_mut())
                {
                    *dst = *blake3::hash(inp).as_bytes();
                }
            },
            100,
            0.15,
        );
        let sv = measure_us(
            || {
                blake3_servil_core::throughput::hash_many(
                    blake3_servil_core::Mode::Plain,
                    black_box(&leaves32[..]),
                    black_box(&mut out_sv),
                );
            },
            100,
            0.15,
        );
        many.push(serde_json::json!({
            "count": 64, "len": 32,
            "cw_us": cw_packed, "cw_generic_us": cw_gen, "ref_us": rf, "servil_us": sv
        }));
    }
    for &len in &[40usize, 64, 72, 256] {
        let mut msgs: Vec<Vec<u8>> = (0..64).map(|_| vec![0u8; len]).collect();
        for (i, m) in msgs.iter_mut().enumerate() {
            fill_pattern(m);
            m[0] = i as u8;
        }
        let mut out_cw = [[0u8; 32]; 64];
        let mut out_rf = [[0u8; 32]; 64];
        let mut out_sv = [[0u8; 32]; 64];

        let bpb = len.div_ceil(64).max(1);
        let mut sv_blocks = vec![SvBlock::ZERO; 64 * bpb];
        let sv_batch = SvBatch::from_blocks_with(&mut sv_blocks, len, |i, dst| {
            dst.copy_from_slice(&msgs[i]);
        });
        cw_b3::hash_many(&msgs, &mut out_cw);
        blake3_servil_core::throughput::hash_many(
            blake3_servil_core::Mode::Plain,
            &sv_batch,
            &mut out_sv,
        );
        assert_eq!(out_cw, out_sv);

        let cw = measure_us(
            || {
                cw_b3::hash_many(black_box(&msgs), black_box(&mut out_cw));
            },
            100,
            0.15,
        );
        let cw_seq = measure_us(
            || {
                black_box(native_many(black_box(&msgs), &Sequential));
            },
            100,
            0.15,
        );
        let rf = measure_us(
            || {
                for (inp, dst) in black_box(&msgs)
                    .iter()
                    .zip(black_box(&mut out_rf).iter_mut())
                {
                    *dst = *blake3::hash(inp).as_bytes();
                }
            },
            100,
            0.15,
        );
        let sv_pre = measure_us(
            || {
                blake3_servil_core::throughput::hash_many(
                    blake3_servil_core::Mode::Plain,
                    black_box(&sv_batch),
                    black_box(&mut out_sv),
                );
            },
            100,
            0.15,
        );
        let mut scratch_blocks = vec![SvBlock::ZERO; 64 * bpb];
        let sv_copy = measure_us(
            || {
                let b = SvBatch::from_blocks_with(&mut scratch_blocks, len, |i, dst| {
                    dst.copy_from_slice(&black_box(&msgs)[i]);
                });
                blake3_servil_core::throughput::hash_many(
                    blake3_servil_core::Mode::Plain,
                    &b,
                    black_box(&mut out_sv),
                );
            },
            100,
            0.15,
        );

        many.push(serde_json::json!({
            "count": 64, "len": len,
            "cw_us": cw, "cw_trait_us": cw_seq, "ref_us": rf,
            "servil_pre_us": sv_pre, "servil_copy_us": sv_copy,
        }));
    }

    // Merkle pairs (64 x 64B): contiguous [[u8; 64]; 64] vs Servil 0.20 direct &[[u8; 64]]
    let mut pairs = [[0u8; 64]; 64];
    for i in 0..64 {
        fill_pattern(&mut pairs[i]);
        pairs[i][0] = i as u8;
    }
    let mut p_out_cw = [[0u8; 32]; 64];
    let mut p_out_rf = [[0u8; 32]; 64];
    let mut p_out_sv = [[0u8; 32]; 64];
    cw_b3::hash_pairs(&pairs, &mut p_out_cw);
    blake3_servil_core::throughput::hash_many(
        blake3_servil_core::Mode::Plain,
        &pairs[..],
        &mut p_out_sv,
    );
    assert_eq!(p_out_cw, p_out_sv);
    for i in 0..64 {
        assert_eq!(&p_out_cw[i], blake3::hash(&pairs[i]).as_bytes());
    }

    let pairs_cw = measure_us(
        || {
            cw_b3::hash_pairs(black_box(&pairs), black_box(&mut p_out_cw));
        },
        100,
        0.15,
    );
    let pairs_rf = measure_us(
        || {
            for (p, o) in black_box(&pairs)
                .iter()
                .zip(black_box(&mut p_out_rf).iter_mut())
            {
                *o = *blake3::hash(p).as_bytes();
            }
        },
        100,
        0.15,
    );
    let pairs_sv = measure_us(
        || {
            blake3_servil_core::throughput::hash_many(
                blake3_servil_core::Mode::Plain,
                black_box(&pairs[..]),
                black_box(&mut p_out_sv),
            );
        },
        100,
        0.15,
    );

    // XOF 16 KiB
    let mut xof_cw = vec![0u8; 16_384];
    let mut xof_rf = vec![0u8; 16_384];
    let mut xof_sv = vec![0u8; 16_384];
    let mut h_cw = cw_b3::Hasher::new();
    h_cw.update(&qbuf[..72]);
    let mut h_rf = blake3::Hasher::new();
    h_rf.update(&qbuf[..72]);
    let mut h_sv =
        blake3_servil_core::convenience::Hasher::new(blake3_servil_core::Mode::Plain, None);
    h_sv.update(&qbuf[..72]);
    h_cw.finalize_xof().fill(&mut xof_cw);
    h_rf.finalize_xof().fill(&mut xof_rf);
    h_sv.finalize_xof().fill(&mut xof_sv);
    assert_eq!(xof_cw, xof_rf);
    assert_eq!(xof_sv, xof_rf);

    let xof_cw_us = measure_us(
        || {
            h_cw.finalize_xof().fill(black_box(&mut xof_cw));
        },
        50,
        0.15,
    );
    let xof_rf_us = measure_us(
        || {
            h_rf.finalize_xof().fill(black_box(&mut xof_rf));
        },
        50,
        0.15,
    );
    let xof_sv_us = measure_us(
        || {
            h_sv.finalize_xof().fill(black_box(&mut xof_sv));
        },
        50,
        0.15,
    );

    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "arch": std::env::consts::ARCH,
            "single_shot": single_shot,
            "qmdb_parts": qmdb,
            "hash_many_64": many,
            "hash_pairs_64": { "cw_us": pairs_cw, "ref_us": pairs_rf, "servil_us": pairs_sv },
            "xof_16k": {
                "cw_us": xof_cw_us, "ref_us": xof_rf_us, "servil_us": xof_sv_us,
                "cw_gbps": (16384.0 / 1e9) / (xof_cw_us / 1e6),
                "ref_gbps": (16384.0 / 1e9) / (xof_rf_us / 1e6),
                "servil_gbps": (16384.0 / 1e9) / (xof_sv_us / 1e6),
            }
        }))
        .unwrap()
    );
}
