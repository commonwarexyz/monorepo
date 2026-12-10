// The shapes of the paged writer under unwind edges (runtime/src/utils/buffer/paged/writer.rs).
// A method that owns the writer awaits a method that borrows it by &mut (sync, start_sync, seal,
// snapshot). The borrowing method drains a local out of the writer, then fails at a checked step
// (flush_internal). A constructor fails at its arithmetic while it holds the blob handle (open).
// An owner holds a handle when a call fails (seal). A method that owns the writer and a buffer
// fails at a checked step (append_owned). A method fails before and after it awaits a method that
// owns the writer (truncate). Each unwind drops the locals of the frame that panicked first, then
// the writer as the borrowing method left it, then the frames above.
use core::future::Future;
use core::sync::atomic::{AtomicUsize, Ordering};

/// A value whose drop appends its number to the log, one decimal digit per drop: the log v
/// becomes 10 v + id.
pub struct D {
    pub log: &'static AtomicUsize,
    pub id: usize,
}

impl Drop for D {
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.id, Ordering::Relaxed);
    }
}

/// A writer: its tip and its blob handle.
pub struct Wr {
    pub tip: D,
    pub blob: D,
}

impl Wr {
    /// The shape of flush_internal: a checked step, the drain of the tip into a local, a wait,
    /// a second checked step while the local is live, then the local goes back into the tip.
    async fn flush<W: Future<Output = ()>>(&mut self, log: &'static AtomicUsize, w: W, n: u64) {
        let pages = n + 1;
        let full = core::mem::replace(&mut self.tip, D { log, id: 3 });
        w.await;
        let _off = pages * 2;
        self.tip = full;
    }

    /// The shape of sync: the method owns the writer and awaits the flush that borrows it.
    pub async fn sync<W: Future<Output = ()>>(
        mut self,
        log: &'static AtomicUsize,
        w: W,
        n: u64,
    ) -> Self {
        self.flush(log, w, n).await;
        self
    }

    /// A checked step that borrows the writer: its panic unwinds through the caller.
    fn size(&self, n: u64) -> u64 {
        n * 4
    }

    /// The shape of seal: a flush, then a handle, then a call that can fail while both live.
    pub async fn seal<W: Future<Output = ()>>(
        mut self,
        log: &'static AtomicUsize,
        w: W,
        n: u64,
    ) -> (u64, D) {
        self.flush(log, w, 0).await;
        let handle = D { log, id: 5 };
        let size = self.size(n);
        (size, handle)
    }

    /// The shape of append_owned: the method owns the writer and a buffer, then fails at a
    /// checked step while both live.
    pub async fn append_owned(self, buf: D, n: u64) -> Self {
        let _fill = n * 5;
        drop(buf);
        self
    }

    /// The shape of truncate: a checked step that borrows the writer, then an await of a method
    /// that owns it, then a checked step while its result lives.
    pub async fn truncate<W: Future<Output = ()>>(
        self,
        log: &'static AtomicUsize,
        w: W,
        n: u64,
        m: u64,
    ) -> Self {
        let _size = self.size(n);
        let wr = self.sync(log, w, 0).await;
        let _t = m * 7;
        wr
    }
}

/// An append of an owned buffer, then the drop of the writer.
pub async fn a(log: &'static AtomicUsize, n: u64) {
    let wr = Wr { tip: D { log, id: 1 }, blob: D { log, id: 2 } };
    let wr = wr.append_owned(D { log, id: 6 }, n).await;
    drop(wr);
}

/// A truncate of a writer, then its drop.
pub async fn t<W: Future<Output = ()>>(log: &'static AtomicUsize, w: W, n: u64, m: u64) {
    let wr = Wr { tip: D { log, id: 1 }, blob: D { log, id: 2 } };
    let wr = wr.truncate(log, w, n, m).await;
    drop(wr);
}

/// A sync of a writer, then its drop. The local g lives in the frame above the writer.
pub async fn f<W: Future<Output = ()>>(log: &'static AtomicUsize, w: W, n: u64) {
    let _g = D { log, id: 9 };
    let wr = Wr { tip: D { log, id: 1 }, blob: D { log, id: 2 } };
    let wr = wr.sync(log, w, n).await;
    drop(wr);
}

/// A seal of a writer, then the drop of its handle.
pub async fn s<W: Future<Output = ()>>(log: &'static AtomicUsize, w: W, n: u64) {
    let wr = Wr { tip: D { log, id: 1 }, blob: D { log, id: 2 } };
    let (_size, h) = wr.seal(log, w, n).await;
    drop(h);
}

/// The shape of open: the blob handle is live while the length of the valid pages is computed.
pub fn open_at(log: &'static AtomicUsize, pages: u64) -> u64 {
    let blob = D { log, id: 7 };
    let len = pages * 3;
    let tip = D { log, id: 8 };
    drop(tip);
    drop(blob);
    len
}
