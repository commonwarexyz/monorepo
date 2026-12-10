//! Properties of the public storage API, written as plain Rust functions.
//!
//! A property is an async function that takes a runtime context and inputs, drives the public
//! API and panics when the property fails. It holds for every value of its arguments. An early
//! return is an assumption: the property claims nothing about the runs that take it.
//!
//! A crash is the end of a run. The deterministic runtime crashes storage when the root future of
//! a run ends, and a later run starts from what the crash left. A property that spans a crash is
//! a pair of functions: one for the run before the crash and one for the run after it.
//!
//! ```text
//!   run 1: p1_before(context, inputs)    crash    run 2: p1_after(context, inputs)
//!   open, append, sync, drop an op  ---------->  open, recover, read, assert
//!   run 1 then p1_after in the same run is a reopen without a crash
//! ```

use commonware_macros::select;
use commonware_runtime::{
    Blob, Clock, Error, ReadOptions, Spawner, Storage, Supervisor,
    buffer::paged::{CacheRef, Recovery, Writer},
};
use std::{
    num::{NonZeroU16, NonZeroUsize},
    time::Duration,
};

/// The pages the page cache of a property holds.
const CACHE_PAGES: NonZeroUsize = NonZeroUsize::new(4).unwrap();

/// The bytes each read of the recovery's scan covers at most.
const SCAN_BUFFER: NonZeroUsize = NonZeroUsize::new(1024).unwrap();

/// The operation of the paged writer that P1 drops.
#[derive(Clone, Copy, Debug)]
pub enum Dropped {
    /// `Writer::append` of the tail.
    Append,
    /// `Writer::sync` after the tail was appended.
    Sync,
}

/// Returns whether `error` is a storage failure that the runtime may inject on any call.
fn injected(error: &Error) -> bool {
    matches!(error, Error::Io(_))
}

/// P1 before the crash: writes and syncs `synced`, then starts `dropped` in a select against a
/// timer of `wait`. The select polls in order, so the timer wins only after the operation
/// returned Pending: the operation is then dropped at the await it reached.
///
/// Returns whether the operation was dropped. Assumes that the blob opens empty and that the
/// calls before the select succeed.
pub async fn p1_before<E: Storage + Clock>(
    context: E,
    partition: &str,
    name: &[u8],
    page_size: NonZeroU16,
    capacity: usize,
    synced: &[u8],
    tail: &[u8],
    dropped: Dropped,
    wait: Duration,
) -> bool {
    let cache = CacheRef::new(page_size, CACHE_PAGES);
    let Ok((blob, 0)) = context.open(partition, name).await else {
        return false;
    };
    let Ok(writer) = Writer::new(blob, 0, capacity, cache).await else {
        return false;
    };
    let Ok((writer, _)) = writer.append(synced).await else {
        return false;
    };
    let Ok(writer) = writer.sync().await else {
        return false;
    };
    match dropped {
        Dropped::Append => drop_append(&context, writer, tail, wait).await,
        Dropped::Sync => {
            let Ok((writer, _)) = writer.append(tail).await else {
                return false;
            };
            drop_sync(&context, writer, wait).await
        }
    }
}

/// Races `Writer::append` of `tail` against a timer of `wait`. Returns whether the append was
/// dropped.
async fn drop_append<E: Clock, B: Blob>(
    context: &E,
    writer: Writer<B>,
    tail: &[u8],
    wait: Duration,
) -> bool {
    select! {
        _ = writer.append(tail) => false,
        _ = context.sleep(wait) => true,
    }
}

/// Races `Writer::sync` against a timer of `wait`. Returns whether the sync was dropped.
async fn drop_sync<E: Clock, B: Blob>(context: &E, writer: Writer<B>, wait: Duration) -> bool {
    select! {
        _ = writer.sync() => false,
        _ = context.sleep(wait) => true,
    }
}

/// P1 after the crash or the reopen: the recovery the paged writer documents succeeds unless
/// storage fails, and the bytes it keeps are the synced bytes followed by a prefix of the tail.
///
/// Returns the recovered size. Assumes that the blob opens. A storage failure of the recovery or
/// of the read ends the property early.
pub async fn p1_after<E: Storage>(
    context: E,
    partition: &str,
    name: &[u8],
    page_size: NonZeroU16,
    capacity: usize,
    synced: &[u8],
    tail: &[u8],
) -> Option<u64> {
    let cache = CacheRef::new(page_size, CACHE_PAGES);
    let Ok((blob, size)) = context.open(partition, name).await else {
        return None;
    };
    let writer = match recover(blob, size, capacity, cache).await {
        Ok(writer) => writer,
        Err(error) => {
            assert!(injected(&error), "recovery failed");
            return None;
        }
    };

    // The recovered size lies between the synced bytes and all the bytes.
    let size = writer.size();
    let low = synced.len() as u64;
    let high = low + tail.len() as u64;
    assert!(
        low <= size && size <= high,
        "recovered {size} bytes, not in {low}..={high}"
    );

    // The recovered bytes are the synced bytes followed by a prefix of the tail.
    let bytes = match writer.read_at(0, size as usize).await {
        Ok(bytes) => bytes.coalesce(),
        Err(error) => {
            assert!(injected(&error), "reading the recovered bytes failed");
            return None;
        }
    };
    let (head, rest) = bytes.as_ref().split_at(synced.len());
    assert_eq!(head, synced, "the synced bytes changed");
    assert_eq!(
        rest,
        &tail[..rest.len()],
        "the bytes past the synced ones are not the tail"
    );
    Some(size)
}

/// Opens a writer on a blob that a crash may have left. `Recovery::open` checks only the last
/// page, so the recovery then truncates to the longest prefix whose pages pass their checksums.
async fn recover<B: Blob>(
    blob: B,
    size: u64,
    capacity: usize,
    cache: CacheRef,
) -> Result<Writer<B>, Error> {
    let recovery = Recovery::open(blob, size, capacity, cache).await?;
    let prefix = recovery
        .recoverable_prefix_len(0, SCAN_BUFFER, ReadOptions::default())
        .await?;
    let recovery = recovery.truncate(prefix).await?;
    Ok(recovery.into())
}

/// P2: two tasks each write, sync and read back a blob of their own through one shared page
/// cache, and neither sees the other's bytes.
///
/// Returns how many tasks reached the read. Assumes that each blob opens empty and that each
/// call before the read succeeds.
pub async fn p2<E: Storage + Spawner + Supervisor>(
    context: E,
    partition: String,
    page_size: NonZeroU16,
    capacity: usize,
    first: (Vec<u8>, Vec<u8>),
    second: (Vec<u8>, Vec<u8>),
) -> usize {
    let cache = CacheRef::new(page_size, CACHE_PAGES);
    let task = context.child("first").spawn({
        let (partition, cache) = (partition.clone(), cache.clone());
        move |context| write_sync_read(context, partition, first, capacity, cache)
    });
    let other = context
        .child("second")
        .spawn(move |context| write_sync_read(context, partition, second, capacity, cache));
    let Ok(task) = task.await else {
        panic!("the first task failed");
    };
    let Ok(other) = other.await else {
        panic!("the second task failed");
    };
    usize::from(task) + usize::from(other)
}

/// Opens the blob `name`, appends `data`, syncs, and reads the bytes back. Returns whether it
/// reached the read.
async fn write_sync_read<E: Storage>(
    context: E,
    partition: String,
    (name, data): (Vec<u8>, Vec<u8>),
    capacity: usize,
    cache: CacheRef,
) -> bool {
    let Ok((blob, 0)) = context.open(&partition, &name).await else {
        return false;
    };
    let Ok(writer) = Writer::new(blob, 0, capacity, cache).await else {
        return false;
    };
    let Ok((writer, _)) = writer.append(&data).await else {
        return false;
    };
    let Ok(writer) = writer.sync().await else {
        return false;
    };
    match writer.read_at(0, data.len()).await {
        Ok(bytes) => assert_eq!(bytes.coalesce().as_ref(), &data[..], "read other bytes"),
        Err(error) => assert!(injected(&error), "reading back failed"),
    }
    true
}
