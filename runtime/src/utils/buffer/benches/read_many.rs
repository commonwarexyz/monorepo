//! Benchmark batched reads of cached pages when several blobs share one page cache.
//!
//! Every page is resident, so an item costs a page lookup and a copy on top of the fixed cost of
//! its call. A page resolves through its slot hint unless a page of another blob has taken its
//! hint entry. It then resolves through the fallback lookup.
//!
//! Every blob takes the same share of the reads whatever its size, so a small blob's lost hints
//! weigh as much as a large blob's. Layouts also differ in how close together their reads fall, so
//! a layout's time is comparable across revisions of the cache and not with another layout's.
//! Pages are cached in the order they were appended, which is the best case for a sorted batch.

use super::{PAGE_SIZE, PAGE_SIZE_USIZE, create_append};
use commonware_bench::Inputs;
use commonware_runtime::{
    Runner as _,
    buffer::paged::{CacheRef, Writer},
    deterministic,
};
use commonware_utils::{NZUsize, TestRng};
use criterion::Criterion;
use rand::{RngExt as _, seq::index};
use std::{cell::OnceCell, hint::black_box};

/// Bytes read per item.
const ITEM_SIZE: usize = 64;

/// Items read from one blob per call, each from a different page.
const BATCH: usize = 64;

/// Calls per measured pass.
const BATCHES_PER_PASS: usize = 64;

/// Passes generated per layout. A measurement cycles through them so consecutive passes read
/// different pages.
const PASSES: usize = 256;

/// Batches generated per layout.
const BATCHES: usize = PASSES * BATCHES_PER_PASS;

/// Pages appended per write while populating a blob.
const POPULATE_PAGES: usize = 256;

/// Blobs that share one page cache with every page resident, and the batches to read from them.
struct Layout {
    /// The blobs, in the order they were populated.
    blobs: Vec<Writer<deterministic::Blob>>,

    /// [BATCHES] batches of [BATCH] item offsets. Batch `i` reads blob `i % blobs.len()`. Its
    /// offsets are sorted and fall in distinct pages.
    offsets: Vec<u64>,
}

impl Layout {
    /// Populate one blob per entry of `pages`, in order, each with that many pages, in a
    /// `capacity`-page cache.
    fn new(capacity: usize, pages: &[usize]) -> Self {
        assert!(pages.iter().sum::<usize>() <= capacity, "pages must fit");
        assert!(
            pages.iter().all(|&blob_pages| blob_pages >= BATCH),
            "each blob must hold a batch of pages"
        );
        assert!(
            BATCHES.is_multiple_of(pages.len()),
            "batches must rotate evenly"
        );

        // The blobs outlive the runner because the measured reads are synchronous and served from
        // the cache.
        let blobs = deterministic::Runner::default().start(|ctx| async move {
            // Populate each blob in turn. Appending caches every complete page.
            let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(capacity));
            let chunk = vec![0xABu8; POPULATE_PAGES * PAGE_SIZE_USIZE];
            let mut appends = Vec::with_capacity(pages.len());
            for (blob, &blob_pages) in pages.iter().enumerate() {
                let name = format!("read_many_{blob}").into_bytes();
                let mut append = create_append(&ctx, &name, cache_ref.clone()).await;
                let mut remaining = blob_pages;
                while remaining > 0 {
                    let count = remaining.min(POPULATE_PAGES);
                    (append, _) = append
                        .append(&chunk[..count * PAGE_SIZE_USIZE])
                        .await
                        .unwrap();
                    remaining -= count;
                }
                appends.push(append.sync().await.unwrap());
            }
            appends
        });

        let mut rng = TestRng::new(42);
        let mut offsets = Vec::with_capacity(BATCHES * BATCH);
        for batch in 0..BATCHES {
            let blob_pages = pages[batch % pages.len()];
            let mut sampled = index::sample(&mut rng, blob_pages, BATCH).into_vec();
            sampled.sort_unstable();
            offsets.extend(sampled.into_iter().map(|page| {
                let within = rng.random_range(0..=PAGE_SIZE_USIZE - ITEM_SIZE);
                (page * PAGE_SIZE_USIZE + within) as u64
            }));
        }

        // Every item must be served from the cache.
        let layout = Self { blobs, offsets };
        let mut buf = vec![0u8; BATCH * ITEM_SIZE];
        for batch in 0..BATCHES {
            layout.read(batch, &mut buf);
        }
        layout
    }

    /// Read batch `batch` into `buf`.
    ///
    /// # Panics
    ///
    /// Panics if any item is not served from the cache.
    #[inline]
    fn read(&self, batch: usize, buf: &mut [u8]) {
        let offsets = &self.offsets[batch * BATCH..(batch + 1) * BATCH];
        let misses = self.blobs[batch % self.blobs.len()].try_read_many_sync_into(
            buf,
            offsets,
            NZUsize!(ITEM_SIZE),
        );
        assert!(misses.is_empty(), "populated pages must be cached");
    }
}

/// How a layout divides its pages among its blobs.
#[derive(Clone, Copy)]
enum Shape {
    /// Every blob holds the same number of pages.
    Equal,

    /// Blobs alternate between a large blob and one a sixteenth of its size.
    Mixed,
}

impl Shape {
    const fn name(self) -> &'static str {
        match self {
            Self::Equal => "equal",
            Self::Mixed => "mixed",
        }
    }

    /// The pages each of `blobs` blobs holds, in the order the blobs are populated. Together they
    /// fill three quarters of a `capacity`-page cache.
    fn pages(self, capacity: usize, blobs: usize) -> Vec<usize> {
        let total = capacity * 3 / 4;
        match self {
            Self::Equal => vec![total / blobs; blobs],
            Self::Mixed => {
                assert!(blobs.is_multiple_of(2), "mixed blobs come in pairs");
                let small = total / (17 * (blobs / 2));
                (0..blobs)
                    .map(|blob| if blob % 2 == 0 { 16 * small } else { small })
                    .collect()
            }
        }
    }
}

/// The cache capacities (in pages) to measure, and the shape and blob count of each layout. The
/// largest [Inputs::Full] capacity needs about 16 GiB of memory.
fn layouts() -> (&'static [usize], &'static [(Shape, usize)]) {
    match Inputs::current() {
        Inputs::Smoke => (&[1 << 12], &[(Shape::Equal, 1), (Shape::Mixed, 4)]),
        Inputs::Standard => (
            &[1 << 14, 1 << 18],
            &[
                (Shape::Equal, 1),
                (Shape::Equal, 8),
                (Shape::Mixed, 8),
                (Shape::Mixed, 16),
            ],
        ),
        Inputs::Full => (
            &[1 << 14, 1 << 18, 1 << 20],
            &[
                (Shape::Equal, 1),
                (Shape::Equal, 2),
                (Shape::Equal, 4),
                (Shape::Equal, 8),
                (Shape::Equal, 16),
                (Shape::Equal, 32),
                (Shape::Equal, 64),
                (Shape::Equal, 128),
                (Shape::Mixed, 4),
                (Shape::Mixed, 8),
                (Shape::Mixed, 16),
                (Shape::Mixed, 32),
                (Shape::Mixed, 64),
            ],
        ),
    }
}

pub fn bench(c: &mut Criterion) {
    let (capacities, shapes) = layouts();
    for &capacity in capacities {
        for &(shape, blobs) in shapes {
            // A layout whose smallest blob cannot fill a batch is not measured.
            let pages = shape.pages(capacity, blobs);
            if pages.iter().any(|&blob_pages| blob_pages < BATCH) {
                continue;
            }

            // Populate the layout once, and only when this benchmark is selected.
            let layout = OnceCell::new();
            let mut buf = vec![0u8; BATCH * ITEM_SIZE];
            let mut next = 0;
            c.bench_function(
                &format!(
                    "{}/capacity={capacity} shape={} blobs={blobs}",
                    module_path!(),
                    shape.name()
                ),
                |b| {
                    let layout = layout.get_or_init(|| Layout::new(capacity, &pages));
                    b.iter(|| {
                        for _ in 0..BATCHES_PER_PASS {
                            layout.read(next, &mut buf);
                            black_box(&mut buf);
                            next = (next + 1) % BATCHES;
                        }
                    });
                },
            );
        }
    }
}
