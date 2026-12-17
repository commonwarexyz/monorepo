//! An archive publishes a view of its flushed data for concurrent reads.
//!
//! The archive owns the mutable index. Each read loads one immutable view, even if the archive
//! publishes again or drops during the read.
//!
//! ```text
//! archive                             cell                 reader
//! -------                             ----                 ------
//! put, put, ...
//! start_sync: flush, build view -->  [view 1]  <-- load -- get(7) selects a section
//! put, ...
//! prune: build view             -->  [view 2]              get(7) finishes on that section
//! drop                          -->  [      ]  <-- load -- get(8): miss
//! ```
//!
//! The archive and its readers hold the cell's lock only to swap or load the view.
//! All I/O happens outside this lock.
//!
//! Cloning a [map](commonware_utils::radix::Map) shares its root. A write copies only shared
//! nodes on the path it changes. Dropping the last reference to a view releases its unshared
//! nodes and sections.
//!
//! A prunable read needs only the selected section during I/O. An immutable read keeps the view
//! while it follows a cursor from the index to a separate value section.

use commonware_utils::sync::Mutex;
use std::sync::Arc;

/// The cell that holds the latest published view while the archive lives.
type Cell<V> = Arc<Mutex<Option<Arc<V>>>>;

/// The archive's end of the cell that holds its latest view.
///
/// The publisher keeps the view under construction. Readers see it only once it is published,
/// and see nothing once the publisher drops.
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

    /// Returns the owner's view, including any unpublished changes.
    pub(crate) const fn view(&self) -> &V {
        &self.view
    }

    /// Returns the view under construction.
    pub(crate) const fn view_mut(&mut self) -> &mut V {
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
        // Clear the view so idle readers release the archive's storage.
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
    /// A held view keeps every section open. Release it once the read has the handles it needs.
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
        *publisher.view_mut() = 2;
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
