//! Point placement, interpolation plans, and reusable shard storage.

use crate::{field, simd::Transform};
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use commonware_simd::{Operation, Simd, dispatch};
use commonware_utils::MAX_ALLOCATION_BYTES;
use core::ops::Range;
use thiserror::Error;

/// Errors returned by the raw codec and the authenticated coding scheme.
#[derive(Debug, Error, Eq, PartialEq)]
pub enum Error {
    #[error("unsupported counts of {originals} original and {recoveries} recovery shards")]
    UnsupportedShardCount { originals: usize, recoveries: usize },
    #[error("expected {0} input shards")]
    InputCount(usize),
    #[error("invalid shard index {0}")]
    InvalidIndex(usize),
    #[error("duplicate shard index {0}")]
    DuplicateIndex(usize),
    #[error("invalid shard width {0}")]
    InvalidShardSize(usize),
    #[error("invalid payload length {0}")]
    InvalidDataLength(usize),
    #[error("invalid inclusion proof")]
    InvalidProof,
    #[error("checked shard belongs to a different commitment or configuration")]
    CommitmentMismatch,
    #[error("inconsistent codeword")]
    Inconsistent,
}

/// Each chunk holds the low bytes of 32 symbols followed by their high bytes.
pub const CHUNK_BYTES: usize = 64;
pub type Chunk = [u8; CHUNK_BYTES];

/// Maximum number of tiles decoded together before switching to separate transforms.
pub(crate) const DIRECT_TILES: usize = 8;

/// Positions in an additive transform. The rounded block has size b.
///
/// ```text
/// low   [ originals | zeros ] [ recoveries ... ] [ unused ]
///       0           k       b
/// high  [ recoveries | unused ] [ originals ... ] [ zeros ]
///       0            m        b
/// ```
#[derive(Clone, Copy, Debug)]
pub struct Layout {
    pub k: usize,
    pub m: usize,
    pub block: usize,
    pub high: bool,
}

impl Layout {
    fn new(k: usize, m: usize) -> Result<Self, Error> {
        if !Plan::supports(k, m) {
            return Err(Error::UnsupportedShardCount {
                originals: k,
                recoveries: m,
            });
        }

        // Place parity first when the rounded original block is larger.
        // Equal block sizes put parity first exactly when k <= m.
        let originals = k.next_power_of_two();
        let recoveries = m.next_power_of_two();
        Ok(Self {
            k,
            m,
            block: originals.min(recoveries),
            high: originals > recoveries || (originals == recoveries && k <= m),
        })
    }

    pub const fn end(self) -> usize {
        self.block + if self.high { self.k } else { self.m }
    }

    const fn point(self, index: usize) -> usize {
        match (self.high, index < self.k) {
            (true, true) => self.block + index,
            (true, false) => index - self.k,
            (false, true) => index,
            (false, false) => self.block + (index - self.k),
        }
    }

    const fn zeros(self) -> Range<usize> {
        if self.high {
            self.end()..self.end().next_power_of_two()
        } else {
            self.k..self.block
        }
    }
}

/// A fixed set of input positions, reusable across shard widths and threads.
///
/// Indices `0..k` identify originals and `k..k+m` identify recovery shards. Any `k` distinct
/// shards of a valid codeword determine the other `m`. The plan does not authenticate them.
/// Verify the inputs before use.
///
/// # Examples
///
/// ```
/// use commonware_coding_reed_solomon::{Plan, Workspace};
///
/// let mut work = Workspace::default();
/// let encode = Plan::encode(2, 1)?;
/// let mut output = encode.apply(&[b"ab", b"cd"], &mut work)?;
/// let (index, parity) = output.next().unwrap();
/// let decode = Plan::decode(2, 1, [index, 1])?;
/// let mut other = Workspace::default();
/// let mut restored = decode.apply(&[parity, b"cd"], &mut other)?;
/// assert_eq!(restored.next(), Some((0, b"ab".as_slice())));
/// # Ok::<(), commonware_coding_reed_solomon::Error>(())
/// ```
#[derive(Debug)]
pub struct Plan {
    pub(crate) layout: Layout,
    pub(crate) interpolation: Option<Interpolation>,
}

#[derive(Debug)]
pub struct Interpolation {
    /// Input points in the caller's order.
    pub inputs: Vec<usize>,
    /// First point of the smallest aligned block containing all inputs.
    pub start: usize,
    /// Range from the first to the last input, relative to the block.
    pub active: Range<usize>,
    /// One inverse product per point in the block, zero at missing points.
    pub weights: Vec<u16>,
    /// Missing points in increasing wire index order.
    pub missing: Vec<Missing>,
}

/// A missing shard's wire index, transform position and final scale factor.
#[derive(Debug)]
pub struct Missing {
    pub index: usize,
    pub point: usize,
    pub factor: u16,
}

impl Plan {
    /// Both counts must be positive. The larger count plus the smaller count
    /// rounded up to a power of two must fit in 65536 points.
    pub const fn supports(k: usize, m: usize) -> bool {
        if k == 0 || m == 0 || k >= field::ORDER || m >= field::ORDER {
            return false;
        }
        if k < m {
            k.next_power_of_two() + m <= field::ORDER
        } else {
            m.next_power_of_two() + k <= field::ORDER
        }
    }

    /// Plans the computation of `m` recovery shards from `k` originals in index order.
    pub fn encode(k: usize, m: usize) -> Result<Self, Error> {
        Ok(Self {
            layout: Layout::new(k, m)?,
            interpolation: None,
        })
    }

    /// Plans recovery of the missing positions from exactly `k` distinct indices.
    /// Supply shards to [Self::apply] in the same order as these indices.
    pub fn decode(
        k: usize,
        m: usize,
        indices: impl IntoIterator<Item = usize>,
    ) -> Result<Self, Error> {
        // Reserve a counter for every point in the padded domain, including fixed zeros.
        let mut plan = Self::encode(k, m)?;
        let layout = plan.layout;
        let size = layout.end().next_power_of_two();
        let mut inputs = Vec::with_capacity(k);
        let mut counts = vec![0; size];
        let (mut first, mut last) = (size, 0);

        // Validate before forming point indices. Stop at the first surplus input
        // even if the iterator has no upper bound.
        for index in indices {
            if inputs.len() == k {
                return Err(Error::InputCount(k));
            }
            if index >= k + m {
                return Err(Error::InvalidIndex(index));
            }
            let point = layout.point(index);
            if counts[point] != 0 {
                return Err(Error::DuplicateIndex(index));
            }
            counts[point] = 1;
            inputs.push(point);
            first = first.min(point);
            last = last.max(point);
        }
        if inputs.len() != k {
            return Err(Error::InputCount(k));
        }

        // Padding contributes fixed zeros to the interpolation polynomial.
        counts[layout.zeros()].fill(1);

        // Keep the common high bits of the input points. The varying bits
        // determine the smallest additive coset containing them all.
        //
        // ```text
        // first = 32    100000
        // last  = 48    110000
        // block         1xxxxx    32..64
        // ```
        let block = ((first ^ last) + 1).next_power_of_two();
        let start = first & !(block - 1);

        // Divide by the block's vanishing polynomial outside the block.
        // Inside it, omitting the point itself gives the derivative, one.
        for count in &mut counts[start..start + block] {
            *count -= 1;
        }

        // Only received points get nonzero weights. All other slots start at zero.
        let products = field::products(counts);
        let mut weights = vec![0; block];
        for &point in &inputs {
            weights[point - start] = field::reciprocal(products[point]);
        }

        // Walk in wire order so the decoder can merge missing shards with the supplied ones.
        let mut missing = Vec::with_capacity(m);
        for index in 0..k + m {
            let point = layout.point(index);
            let local = point ^ start;
            if local >= block || weights[local] == 0 {
                missing.push(Missing {
                    index,
                    point,
                    factor: products[point],
                });
            }
        }
        plan.interpolation = Some(Interpolation {
            inputs,
            start,
            active: first - start..last - start + 1,
            missing,
            weights,
        });
        Ok(plan)
    }

    /// Returns the missing shards in increasing index order. All inputs must have
    /// the same positive, even width in bytes.
    ///
    /// One operation needs at most `2 * (k + m).next_power_of_two()` shards
    /// rounded up to 64 bytes each. The workspace retains its largest allocation.
    /// Bound counts and sizes for untrusted inputs.
    pub fn apply<'a, T: AsRef<[u8]>>(
        &'a self,
        shards: &[T],
        work: &'a mut Workspace,
    ) -> Result<impl ExactSizeIterator<Item = (usize, &'a [u8])> + 'a, Error> {
        // Each planned position needs one shard, and every shard must cover the same columns.
        if shards.len() != self.layout.k {
            return Err(Error::InputCount(self.layout.k));
        }
        let width = shards[0].as_ref().len();
        if shards.iter().any(|shard| shard.as_ref().len() != width) {
            return Err(Error::Inconsistent);
        }

        // Select one backend for every tile of this plan application.
        let output = dispatch(Apply {
            plan: self,
            shards,
            range: 0..width,
            work,
        })?;
        Ok(output.shards())
    }

    /// Number of point slots needed by one transform.
    pub(crate) fn work_count(&self) -> usize {
        let layout = self.layout;
        self.interpolation.as_ref().map_or_else(
            || layout.k.max(layout.m).next_multiple_of(layout.block),
            |plan| layout.end().next_multiple_of(plan.weights.len()),
        )
    }

    /// Keep the transform columns local to a worker's cache. A tile holds
    /// at least one complete chunk per point.
    pub(crate) fn tile(&self) -> usize {
        let points = self.work_count().next_power_of_two();
        (64 * 1024 / CHUNK_BYTES / points).max(1) * CHUNK_BYTES
    }

    fn run<S: Simd, T: AsRef<[u8]>>(
        &self,
        simd: S,
        shards: &[T],
        range: Range<usize>,
        blocks: &mut [Chunk],
        stride: usize,
    ) {
        let width = range.len();

        // A short chunk splits at half its wire width. The transform splits at byte 32.
        // Unused lanes are independent, so gaps can retain bytes from earlier calls.
        //
        // ```text
        // wire (6 bytes)   [L0 L1 L2 H0 H1 H2]
        // work (64 bytes)  [L0 L1 L2 ... | H0 H1 H2 ...]
        //                                  ^ byte 32
        // ```
        let tail = width % CHUNK_BYTES;
        for (i, shard) in shards.iter().enumerate() {
            let position = self.interpolation.as_ref().map_or(i, |p| p.inputs[i]);
            let target = blocks[position * stride..][..stride].as_flattened_mut();
            let source = &shard.as_ref()[range.clone()];
            if tail != 0 {
                let split = width - tail / 2;
                let high = width - tail + CHUNK_BYTES / 2;
                target[..split].copy_from_slice(&source[..split]);
                target[high..high + tail / 2].copy_from_slice(&source[split..]);
            } else {
                target[..width].copy_from_slice(source);
            }
        }

        // All columns of this tile share the same input positions and weights.
        simd.execute(Transform {
            plan: self,
            data: blocks,
            stride,
        });

        // Rejoin the low and high halves before exposing the caller's original width.
        if tail != 0 {
            for i in 0..self.layout.m {
                let (_, position) = self.output(i);
                let target = blocks[position * stride..][..stride].as_flattened_mut();
                let high = width - tail + CHUNK_BYTES / 2;
                target.copy_within(high..high + tail / 2, width - tail / 2);
            }
        }
    }

    fn output(&self, i: usize) -> (usize, usize) {
        self.interpolation.as_ref().map_or_else(
            || (self.layout.k + i, i),
            |plan| (plan.missing[i].index, plan.missing[i].point),
        )
    }
}

/// Apply a plan to a byte range of every input shard on one worker.
pub(crate) struct Apply<'a, 'i, T> {
    pub plan: &'a Plan,
    pub shards: &'i [T],
    pub range: Range<usize>,
    pub work: &'a mut Workspace,
}

impl<'a, S: Simd, T: AsRef<[u8]>> Operation<S> for Apply<'a, '_, T> {
    type Output = Result<Output<'a>, Error>;

    fn portable(self, simd: S) -> Self::Output {
        // Every column must contain a complete two-byte symbol from each shard.
        let Self {
            plan,
            shards,
            range,
            work,
        } = self;
        let layout = plan.layout;
        let width = range.len();
        let count = plan.work_count();
        if width == 0 || !width.is_multiple_of(2) {
            return Err(Error::InvalidShardSize(width));
        }

        // Joining tiles adds an output copy. Reserve it for transforms that
        // revisit a large domain during differentiation.
        let tile = plan.tile();
        let tiled = plan.interpolation.is_some() && width > DIRECT_TILES * tile;
        let stride = width.div_ceil(CHUNK_BYTES);
        let saved = if tiled {
            layout.m.saturating_mul(stride)
        } else {
            0
        };
        let temp = if tiled { tile / CHUNK_BYTES } else { stride };
        let len = saved.saturating_add(count.saturating_mul(temp));
        if len > MAX_ALLOCATION_BYTES / CHUNK_BYTES {
            return Err(Error::InvalidShardSize(width));
        }

        // Only tiled recovery needs a separate prefix for completed outputs.
        // The remaining space holds one transform at a time.
        if work.blocks.len() < len {
            work.blocks.resize(len, [0; CHUNK_BYTES]);
        }
        let (output, scratch) = work.blocks[..len].split_at_mut(saved);

        // Assemble wide outputs in wire order, one tile at a time.
        if tiled {
            for start in range.clone().step_by(tile) {
                let end = (start + tile).min(range.end);
                let cols = (end - start).div_ceil(CHUNK_BYTES);
                let blocks = &mut scratch[..count * cols];
                plan.run(simd, shards, start..end, blocks, cols);
                let offset = (start - range.start) / CHUNK_BYTES;
                for (i, dest) in output.chunks_exact_mut(stride).enumerate() {
                    let (_, pos) = plan.output(i);
                    dest[offset..offset + cols].copy_from_slice(&blocks[pos * cols..][..cols]);
                }
            }
        } else {
            plan.run(simd, shards, range, scratch, stride);
        }

        Ok(Output {
            plan,
            blocks: if tiled { output } else { scratch },
            width,
            tiled,
        })
    }
}

/// A single tile leaves outputs at their transform positions. Joining tiles
/// packs the same outputs in wire order.
pub(crate) struct Output<'a> {
    plan: &'a Plan,
    blocks: &'a [Chunk],
    width: usize,
    tiled: bool,
}

impl<'a> Output<'a> {
    pub fn shards(self) -> impl ExactSizeIterator<Item = (usize, &'a [u8])> + 'a {
        let stride = self.width.div_ceil(CHUNK_BYTES);
        (0..self.plan.layout.m).map(move |i| {
            let (index, position) = self.plan.output(i);
            let pos = if self.tiled { i } else { position };
            let bytes = self.blocks[pos * stride..][..stride].as_flattened();
            (index, &bytes[..self.width])
        })
    }
}

/// Scratch storage reusable across plans and shard widths.
///
/// The allocation grows as needed. Before interpolation, the plan overwrites received
/// symbols and clears missing positions in the input block. Unused bytes can retain
/// earlier data.
#[derive(Default)]
pub struct Workspace {
    blocks: Vec<Chunk>,
}

#[cfg(all(test, feature = "std"))]
impl Workspace {
    pub(crate) const fn capacity_bytes(&self) -> usize {
        self.blocks.capacity() * CHUNK_BYTES
    }
}
