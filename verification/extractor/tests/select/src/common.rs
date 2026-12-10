//! Values that the select cases share.
use core::sync::atomic::{AtomicUsize, Ordering};

/// Appends its id to a decimal log when it drops, then panics when boom is set: the drops of 1,
/// then 2 leave 12.
pub struct Loud<'a> {
    pub log: &'a AtomicUsize,
    pub id: usize,
    pub boom: bool,
}

impl Drop for Loud<'_> {
    // The log v becomes 10 v + id. The models of atomics have load and fetch_add.
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.id, Ordering::Relaxed);
        if self.boom {
            panic!("a loud drop panics");
        }
    }
}

/// A branch future: it owns l, and waits for wait. Dropped while it waits, it drops l.
pub async fn hold<F: core::future::Future<Output = ()>>(l: Loud<'_>, wait: F) -> usize {
    wait.await;
    l.id
}
