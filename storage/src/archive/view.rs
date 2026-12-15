//! The cell through which an archive hands its readers a view of what it has flushed.
//!
//! An archive is the only writer of its index, and its readers never touch that index. At each
//! flush and prune the archive builds an immutable view of what is flushed and swaps it into a
//! cell. Each read loads the current view.
//!
//! ```text
//! archive                             cell                 reader
//! -------                             ----                 ------
//! put, put, ...
//! start_sync: flush, build view -->  [view 1]  <-- load -- get(7): reads through view 1
//! put, ...
//! prune: build view             -->  [view 2]              (view 1 lives until get(7) ends)
//! drop                          -->  [      ]  <-- load -- get(8): miss
//! ```
//!
//! The archive and its readers hold the cell's lock only to swap or load the view.
//! All I/O happens outside this lock.
//!
//! Consecutive views share everything that did not change between them. A view is built on
//! [Map](crate::radix::Map) so the archive can publish by cloning its maps. The next write
//! copies only the path to the entry it changes.
//!
//! A reader holds the view it loaded until its read ends. While it reads it counts itself only
//! on that view's allocation. Releasing the last reference to a replaced view also releases
//! what the view shares with the archive's maps, which touches the reference counts of the
//! nodes on the paths the archive copied since.

use commonware_utils::sync::Mutex;
use std::sync::Arc;

/// The cell that holds the latest published view while the archive lives.
type Cell<V> = Arc<Mutex<Option<Arc<V>>>>;

/// The archive's end of the cell that holds its latest view.
///
/// The publisher keeps the view under construction. Readers see it only once it is published,
/// and see nothing once the publisher drops.
///
/// Each published view sits in an allocation of its own, and a reader counts itself on that
/// allocation while it reads.
pub(crate) struct Publisher<V: Clone> {
    /// The view the next publish hands to readers.
    view: V,
    cell: Cell<V>,
}

impl<V: Clone> Publisher<V> {
    /// Creates a publisher whose readers start with `view`.
    pub(crate) fn new(view: V) -> Self {
        Self {
            cell: Arc::new(Mutex::new(Some(Arc::new(view.clone())))),
            view,
        }
    }

    /// Returns the view under construction.
    pub(crate) const fn view(&mut self) -> &mut V {
        &mut self.view
    }

    /// Hands the view under construction to readers.
    pub(crate) fn publish(&self) {
        let published = Arc::new(self.view.clone());
        let replaced = self.cell.lock().replace(published);

        // The last reference to a view can release storage, so it drops outside the lock.
        drop(replaced);
    }

    /// Returns a reader's end of the cell.
    pub(crate) fn latest(&self) -> Latest<V> {
        Latest {
            cell: self.cell.clone(),
        }
    }
}

impl<V: Clone> Drop for Publisher<V> {
    fn drop(&mut self) {
        // Without the archive nothing keeps the view current, and an idle reader must not keep
        // its storage open.
        let closed = self.cell.lock().take();
        drop(closed);
    }
}

/// A reader's end of the cell that holds an archive's latest view.
pub(crate) struct Latest<V> {
    cell: Cell<V>,
}

impl<V> Clone for Latest<V> {
    fn clone(&self) -> Self {
        Self {
            cell: self.cell.clone(),
        }
    }
}

impl<V> Latest<V> {
    /// Returns the latest published view, or `None` once the archive is gone.
    ///
    /// A held view keeps the storage it reads open, even across later prunes, so drop it when
    /// the read ends.
    pub(crate) fn load(&self) -> Option<Arc<V>> {
        self.cell.lock().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_publisher_swaps_and_closes() {
        let mut publisher = Publisher::new(1u32);
        let latest = publisher.latest();
        assert_eq!(latest.load().as_deref(), Some(&1));

        // A change is invisible until it is published.
        *publisher.view() = 2;
        let held = latest.load().unwrap();
        assert_eq!(*held, 1);
        publisher.publish();
        assert_eq!(latest.load().as_deref(), Some(&2));

        // Dropping the publisher closes every reader's end. A view loaded earlier stays as it
        // was.
        drop(publisher);
        assert_eq!(latest.load(), None);
        assert_eq!(*held, 1);
    }
}
