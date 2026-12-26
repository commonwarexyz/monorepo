//! The backend and the strategy of the claims. An auditor reads all of it.

use super::{super::alloc::vec::Vec, harness, model};
use crate::{
    Hasher,
    blake3::{Backend, Digest},
};
use commonware_parallel::{Batches, Sequential, Strategy};
use core::{cmp::Ordering, num::NonZeroUsize, ops::Range};

/// The definition of BLAKE3 as a hasher: it keeps its whole input.
#[derive(Default)]
pub(crate) struct Reference {
    offset: u64,
    input: Vec<u8>,
}

impl Backend for Reference {
    fn start(offset: u64) -> Self {
        Self {
            offset,
            input: Vec::new(),
        }
    }

    fn finish(self) -> [u8; 32] {
        let chunk = self.offset / model::CHUNK as u64;
        model::tree(&model::IV, &self.input, chunk, 0, 0)
    }

    fn hash_subtree(input: &[u8], offset: u64) -> [u8; 32] {
        let mut hasher = Self::start(offset);
        hasher.update(input);
        hasher.finish()
    }

    fn merge(left: &[u8; 32], right: &[u8; 32], root: bool) -> [u8; 32] {
        let root = if root { model::ROOT } else { 0 };
        model::parent(&model::IV, left, right, 0, root)
    }
}

impl Hasher for Reference {
    type Digest = Digest;

    fn hash(parts: &[&[u8]]) -> Digest {
        Digest(model::hash(parts[0]))
    }

    // The claim about `hash_across` calls production's function. A call from here would make this
    // implementation and that of `Backend` refer to each other.
    fn hash_across(parts: &[&[u8]], _: &impl Strategy) -> Digest {
        Self::hash(parts)
    }

    fn hash_pair(left: &[&[u8]], right: &[&[u8]], _: &impl Strategy) -> (Digest, Digest) {
        (Self::hash(left), Self::hash(right))
    }

    fn update(&mut self, message: &[u8]) -> &mut Self {
        harness::append(&mut self.input, message);
        self
    }

    fn finalize(self) -> (Self, Digest) {
        let digest = Digest(model::hash(&self.input));
        (Self::default(), digest)
    }
}

/// A strategy that splits every run at the given cuts, whatever they are: each cut that lies
/// beyond the last and inside the run ends a batch. Every way to split a run into consecutive
/// batches that are not empty is the split at some cuts.
#[derive(Clone, Debug)]
pub(crate) struct Cuts(pub(crate) Vec<usize>);

impl Cuts {
    /// The batches of a run of `len` units.
    fn ranges(&self, len: usize) -> Vec<Range<usize>> {
        let mut ranges = Vec::new();
        let mut start = 0;
        let mut i = 0;
        while i < self.0.len() {
            let cut = self.0[i];
            if start < cut && cut < len {
                ranges.push(start..cut);
                start = cut;
            }
            i += 1;
        }
        ranges.push(start..len);
        ranges
    }
}

// Batches can run in any order, as the functions a claim passes have no effects: the strategy runs
// them one after the other. The claims call only the first two methods.
impl Strategy for Cuts {
    fn run_batches<R, F>(&self, len: usize, _: NonZeroUsize, _: usize, run: F) -> R
    where
        R: Send,
        F: for<'scope> FnOnce(Batches<'scope, Self>) -> R + Send,
    {
        run(Batches::from_ranges(self, self.ranges(len)))
    }

    fn map_collect_vec<I, F, T>(&self, iter: I, map_op: F) -> Vec<T>
    where
        I: IntoIterator<Item: Send>,
        F: Fn(I::Item) -> T + Send + Sync,
        T: Send,
    {
        Sequential.map_collect_vec(iter, map_op)
    }

    fn spawn<F, T>(
        &self,
        _: usize,
        f: F,
    ) -> impl core::future::Future<Output = T> + Send + 'static + use<F, T>
    where
        F: FnOnce(Self) -> T + Send + 'static,
        T: Send + 'static,
    {
        core::future::ready(f(self.clone()))
    }

    fn run<R, SEQ, PAR>(&self, len: usize, serial: SEQ, parallel: PAR) -> R
    where
        R: Send,
        SEQ: FnOnce() -> R + Send,
        PAR: FnOnce() -> R + Send,
    {
        Sequential.run(len, serial, parallel)
    }

    fn try_run<R, E, SEQ, PAR>(&self, len: usize, serial: SEQ, parallel: PAR) -> Result<R, E>
    where
        R: Send,
        E: Send,
        SEQ: FnOnce() -> Result<R, E> + Send,
        PAR: FnOnce() -> Result<R, E> + Send,
    {
        Sequential.try_run(len, serial, parallel)
    }

    fn fold_init<I, INIT, T, R, ID, F, RD>(
        &self,
        iter: I,
        init: INIT,
        identity: ID,
        fold_op: F,
        reduce_op: RD,
    ) -> R
    where
        I: IntoIterator<Item: Send>,
        INIT: Fn() -> T + Send + Sync,
        T: Send,
        R: Send,
        ID: Fn() -> R + Send + Sync,
        F: Fn(R, &mut T, I::Item) -> R + Send + Sync,
        RD: Fn(R, R) -> R + Send + Sync,
    {
        Sequential.fold_init(iter, init, identity, fold_op, reduce_op)
    }

    fn try_fold<I, R, E, ID, F, RD>(
        &self,
        iter: I,
        identity: ID,
        fold_op: F,
        reduce_op: RD,
    ) -> Result<R, E>
    where
        I: IntoIterator<Item: Send>,
        R: Send,
        E: Send,
        ID: Fn() -> R + Send + Sync,
        F: Fn(R, I::Item) -> Result<R, E> + Send + Sync,
        RD: Fn(R, R) -> R + Send + Sync,
    {
        Sequential.try_fold(iter, identity, fold_op, reduce_op)
    }

    fn join<A, B, RA, RB>(&self, a: A, b: B) -> (RA, RB)
    where
        A: FnOnce() -> RA + Send,
        B: FnOnce() -> RB + Send,
        RA: Send,
        RB: Send,
    {
        (a(), b())
    }

    fn sort_by<T, C>(&self, items: &mut [T], compare: C)
    where
        T: Send,
        C: Fn(&T, &T) -> Ordering + Send + Sync,
    {
        items.sort_by(compare);
    }

    fn sort_unstable_by<T, C>(&self, items: &mut [T], compare: C)
    where
        T: Send,
        C: Fn(&T, &T) -> Ordering + Send + Sync,
    {
        items.sort_unstable_by(compare);
    }
}
