//! Lifecycle checks shared by the filesystem storage backends.

use crate::{
    Blob as _, BlobVersion, Error, IoBufMut, ReadOptions, WriteOptions,
    buffer::Write,
    storage::{Header, Pending},
};
use commonware_utils::{NZUsize, channel::oneshot};
use futures::{FutureExt as _, StreamExt as _};
use std::sync::{Arc, mpsc};

/// An untouched creation leaves no debt for a later open.
pub(crate) async fn check_untouched_creation_leaves_no_debt<S: crate::Storage>(
    storage: &S,
    pending: &Pending,
) {
    let before = pending.completions();
    let (blob, _) = storage.open("durable_creation", b"blob").await.unwrap();
    drop(blob);
    let owed = pending.owes("durable_creation", b"blob");

    let (blob, size) = storage.open("durable_creation", b"blob").await.unwrap();
    drop(blob);
    let completions = pending.completions() - before;
    storage.remove("durable_creation", None).await.unwrap();

    assert!(!owed, "successful creation must leave no durability debt");
    assert_eq!(size, 0);
    assert_eq!(completions, 0, "untouched creation needs no reopen flush");
}

/// Failed creation must not expose an unflushed header as a valid blob.
///
/// An incomplete header is recreated on the next open. A complete header retains the
/// creation failure across repeated opens until the name is removed. Failed creation
/// leaves no payload mutations for a later open to flush.
pub(crate) async fn check_failed_creation<S: crate::Storage>(storage: &S, pending: &Pending) {
    let completions = pending.completions();

    // Stop after writing either a partial or complete header.
    for partial in [true, false] {
        *pending.test.fail_creation_after.lock() = Some(if partial { 1 } else { usize::MAX });
        assert!(matches!(
            storage.open("failed_creation", b"blob").await,
            Err(Error::Closed)
        ));

        // Repeated opens must preserve the failure even though the header is parseable.
        if !partial {
            for _ in 0..2 {
                assert!(
                    matches!(
                        storage.open("failed_creation", b"blob").await,
                        Err(Error::Closed)
                    ),
                    "a parseable header must not hide the failed creation barrier"
                );
            }
            storage
                .remove("failed_creation", Some(b"blob"))
                .await
                .unwrap();
        }

        // Both a torn header and an absent name must yield a fresh, empty blob.
        let (blob, size) = storage.open("failed_creation", b"blob").await.unwrap();
        assert_eq!(size, 0);
        drop(blob);
        storage.remove("failed_creation", None).await.unwrap();
    }
    assert_eq!(
        pending.completions(),
        completions,
        "failed creation must not leave debt"
    );
}

/// A creation that fails while replacing a torn header leaves a blob the next open recreates.
///
/// The torn header carries an older blob version, so its bytes differ from the replacement's.
/// Bytes of the two creations must never combine into a header that is neither valid nor an
/// interrupted creation.
pub(crate) async fn check_failed_creation_over_torn_header<S: crate::Storage>(
    storage: &S,
    pending: &Pending,
) {
    let partition = "torn_header_replacement";
    let name = b"blob";
    let (old, new) = (BlobVersion::new(1), BlobVersion::new(2));

    // Stop the first creation after its checksum, leaving every byte that identifies the old
    // blob version.
    *pending.test.fail_creation_after.lock() = Some(Header::PARSE_LEN);
    assert!(matches!(
        storage.open_versioned(partition, name, old..=old).await,
        Err(Error::Closed)
    ));

    // The replacement stamps the new version. Stop it after its prelude, before any byte of its
    // checksum.
    *pending.test.fail_creation_after.lock() = Some(Header::PRELUDE_SIZE);
    assert!(matches!(
        storage.open_versioned(partition, name, old..=new).await,
        Err(Error::Closed)
    ));

    // The next open creates an empty blob with the new version.
    let (blob, size, version) = storage
        .open_versioned(partition, name, old..=new)
        .await
        .unwrap();
    assert_eq!(size, 0);
    assert_eq!(version, new);
    drop(blob);
    storage.remove(partition, None).await.unwrap();
}

/// Unlinking a dirty blob keeps its handles readable and leaves nothing to flush.
///
/// Covers name and partition removal with the last handle dropped before or after the
/// unlink. Removal forgets the name's debt, so a later open creates a fresh blob
/// without flushing a file that no longer exists.
pub(crate) async fn check_remove_live_dirty_owner<S: crate::Storage>(
    storage: &S,
    pending: &Pending,
) {
    for by_name in [true, false] {
        for unlink_first in [false, true] {
            // The write exceeds the buffer capacity and reaches the blob without a
            // sync, leaving dirty data behind the final handle.
            let partition = "remove_live_dirty";
            let name = b"blob";
            let (blob, size) = storage.open(partition, name).await.unwrap();
            let writer = Write::new(blob, size, NZUsize!(1));
            let writer = writer.write_at(0, b"dirty").await.unwrap();
            let writer = writer.wait_for_sync().await.unwrap();
            let completions = pending.completions();
            let target = by_name.then_some(name.as_slice());

            if unlink_first {
                storage.remove(partition, target).await.unwrap();
                assert_eq!(
                    writer.read_at(0, 5).await.unwrap().coalesce().as_ref(),
                    b"dirty",
                );
                drop(writer);
            } else {
                drop(writer);
                storage.remove(partition, target).await.unwrap();
            }
            assert!(
                !pending.owes(partition, name),
                "removal must forget the name's debt"
            );

            // The name is fresh again and nothing is flushed on its behalf.
            let (blob, size) = storage.open(partition, name).await.unwrap();
            assert_eq!(size, 0);
            drop(blob);
            assert_eq!(pending.completions(), completions);
            storage.remove(partition, None).await.unwrap();
        }
    }
}

/// A write whose future was dropped lands before the next open reports the blob's
/// length or exposes its bytes.
///
/// Reopening must wait for any remaining write and sync work after the last handle
/// drops, even though the caller no longer observes the write's result.
pub(crate) async fn check_orphaned_write<S: crate::Storage>(storage: &S) {
    // Poll once to submit the I/O before abandoning its future and final handle.
    let (blob, _) = storage.open("orphaned_write", b"blob").await.unwrap();
    let mut write = Box::pin(blob.write_at(0, b"orphaned", WriteOptions::default()));
    let _ = futures::poll!(write.as_mut());
    drop(write);
    drop(blob);

    let (blob, len) = storage.open("orphaned_write", b"blob").await.unwrap();
    assert_eq!(len, 8);
    let read = blob.read_at(0, 8, ReadOptions::default()).await.unwrap();
    assert_eq!(read.coalesce().as_ref(), b"orphaned");
    drop(blob);
    storage.remove("orphaned_write", None).await.unwrap();
}

/// A resize whose future was dropped lands before the next open reports the blob's length
/// or exposes its bytes, whether it shrinks or grows the blob.
pub(crate) async fn check_orphaned_resize<S: crate::Storage>(storage: &S) {
    for (len, expected) in [(3, &b"orp"[..]), (10, &b"orphaned\0\0"[..])] {
        let (blob, _) = storage.open("orphaned_resize", b"blob").await.unwrap();
        blob.write_at(0, b"orphaned", WriteOptions::default())
            .await
            .unwrap();

        // Poll once to submit the resize before abandoning its future and final handle.
        let mut resize = Box::pin(blob.resize(len));
        let _ = futures::poll!(resize.as_mut());
        drop(resize);
        drop(blob);

        let (blob, size) = storage.open("orphaned_resize", b"blob").await.unwrap();
        assert_eq!(size, len);
        let read = blob
            .read_at(0, expected.len(), ReadOptions::default())
            .await
            .unwrap();
        assert_eq!(read.coalesce().as_ref(), expected);
        drop(blob);
        storage.remove("orphaned_resize", None).await.unwrap();
    }
}

/// Successful `SYNC` writes leave nothing for a reopen to flush.
///
/// Mixing plain and durable writes must retain any debt the backend's write barrier
/// did not cover, regardless of the order of those writes.
///
/// `range_only` states whether the backend credits a `SYNC` write with only its own range, as
/// after a fused `RWF_DSYNC` write, rather than with the whole file.
pub(crate) async fn check_sync_writes<S: crate::Storage>(
    storage: &S,
    pending: &Pending,
    range_only: bool,
) {
    // The cache hint must not change durability or require a flush on reopen.
    for (case, options) in [
        WriteOptions::SYNC,
        WriteOptions::SYNC | WriteOptions::DONT_CACHE,
    ]
    .into_iter()
    .enumerate()
    {
        let before = pending.completions();
        let (blob, _) = storage.open("durable_writes", &[case as u8]).await.unwrap();
        blob.write_at(0, b"first", options).await.unwrap();
        blob.write_at(5, b"second", options).await.unwrap();
        drop(blob);
        let (blob, size) = storage.open("durable_writes", &[case as u8]).await.unwrap();
        assert_eq!(size, 11);
        assert_eq!(
            blob.read_at(0, 11, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .as_ref(),
            b"firstsecond"
        );
        drop(blob);
        assert_eq!(
            pending.completions(),
            before,
            "successful durable writes need no reopen flush"
        );
    }

    // A durable write cannot hide an uncovered plain write in either order.
    for plain_first in [false, true] {
        let before = pending.completions();
        let name = [2, u8::from(plain_first)];
        let (blob, _) = storage.open("durable_writes", &name).await.unwrap();
        let (first, second) = if plain_first {
            (WriteOptions::default(), WriteOptions::SYNC)
        } else {
            (WriteOptions::SYNC, WriteOptions::default())
        };
        blob.write_at(0, b"first", first).await.unwrap();
        blob.write_at(5, b"second", second).await.unwrap();
        drop(blob);
        let (blob, size) = storage.open("durable_writes", &name).await.unwrap();
        assert_eq!(size, 11);
        assert_eq!(
            blob.read_at(0, 11, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .as_ref(),
            b"firstsecond"
        );
        drop(blob);

        // The backend never credits the plain write after a range-only barrier. After a
        // whole-file sync it credits an earlier plain write, never a later one.
        let needs_flush = !plain_first || range_only;
        assert_eq!(
            pending.completions() - before,
            u64::from(needs_flush),
            "plain_first={plain_first}"
        );
    }
}

/// Reopening a replacement flushes its debt while its own partition and another one remain
/// usable.
///
/// Covers name and partition removal while the old handle remains readable. The
/// replacement's reopen must not return before its own flush completes.
pub(crate) async fn check_recreate_reopen<S: crate::Storage>(storage: &S, pending: &Pending) {
    // Make the independent blob durable so its later open owes nothing.
    let (ready, _) = storage.open("independent", b"ready").await.unwrap();
    ready.sync().await.unwrap();
    drop(ready);
    for remove_name in [true, false] {
        let partition = "recreate_pending";
        let name = b"blob";
        let (old, _) = storage.open(partition, name).await.unwrap();
        old.write_at(0, b"old", WriteOptions::default())
            .await
            .unwrap();
        storage
            .remove(partition, remove_name.then_some(name.as_slice()))
            .await
            .unwrap();
        assert_eq!(
            old.read_at(0, 3, ReadOptions::default())
                .await
                .unwrap()
                .coalesce()
                .as_ref(),
            b"old"
        );

        let (current, len) = storage.open(partition, name).await.unwrap();
        assert_eq!(len, 0);
        let current = Arc::new(current);
        let reader = current.clone();
        current
            .write_at(0, b"new", WriteOptions::default())
            .await
            .unwrap();

        // Block the reopen's flush. A shared owner keeps the replacement alive while the
        // removed open drops, so only the replacement may record debt. Dropping the sender
        // also releases the worker if an assertion unwinds.
        let (entered, entering) = oneshot::channel();
        let (release, gate) = mpsc::channel();
        *pending.test.before_complete.lock() = Some((entered, gate));
        let completions = pending.completions();
        drop(current);
        drop(old);
        drop(reader);

        let mut reopen = Box::pin(storage.open(partition, name));
        commonware_macros::select! {
            entered = entering => entered.expect("reopen dropped its flush gate"),
            _ = &mut reopen => panic!("reopen completed before its flush"),
        }
        assert!(
            (&mut reopen).now_or_never().is_none(),
            "reopen exposed the replacement before its flush"
        );

        // Waiting for this flush must not hold up a scan of the same partition, or scans and
        // opens of another one.
        let clean_progress = async {
            let replaced = storage.scan(partition).await?;
            let names = storage.scan("independent").await?;
            let (blob, len) = storage.open("independent", b"ready").await?;
            drop(blob);
            Ok::<_, Error>((replaced, names, len))
        }
        .await;

        // Release the worker before checking outcomes so failures cannot leave it
        // blocked on the gate.
        drop(release);
        let (reopened, len) = reopen.await.unwrap();
        let bytes = reopened
            .read_at(0, 3, ReadOptions::default())
            .await
            .unwrap()
            .coalesce();
        drop(reopened);
        storage.remove(partition, None).await.unwrap();
        assert_eq!(len, 3);
        assert_eq!(bytes.as_ref(), b"new");
        assert_eq!(
            pending.completions() - completions,
            1,
            "the replacement's debt is flushed once"
        );
        let (replaced, names, len) = clean_progress.unwrap();
        assert_eq!(replaced, vec![name.to_vec()]);
        assert_eq!(names, vec![b"ready".to_vec()]);
        assert_eq!(len, 0);
    }
}

/// A dirty handle to a removed blob records no debt for a clean replacement.
///
/// Covers name and partition removal.
pub(crate) async fn check_recreate_clean<S: crate::Storage>(storage: &S, pending: &Pending) {
    for remove_name in [true, false] {
        let partition = "recreate_clean";
        let name = b"blob";
        let (old, _) = storage.open(partition, name).await.unwrap();
        old.write_at(0, b"old", WriteOptions::default())
            .await
            .unwrap();
        storage
            .remove(partition, remove_name.then_some(name.as_slice()))
            .await
            .unwrap();
        let (current, _) = storage.open(partition, name).await.unwrap();
        current
            .write_at(0, b"new", WriteOptions::SYNC)
            .await
            .unwrap();

        // Drop the removed open while the replacement still owns the name.
        let completions = pending.completions();
        drop(old);
        drop(current);
        let (reopened, len) = storage.open(partition, name).await.unwrap();
        drop(reopened);
        storage.remove(partition, None).await.unwrap();
        assert_eq!(len, 3);
        assert_eq!(
            pending.completions(),
            completions,
            "the removed open recorded debt for its replacement"
        );
    }
}

/// Assert that `result` reports the stopped runtime, naming `operation` if it does not.
fn closed(result: Result<(), Error>, operation: &str) {
    assert!(
        matches!(result, Err(Error::Closed)),
        "{operation}: {result:?}"
    );
}

/// Every operation that needs the stopped runtime returns [Error::Closed], on a storage instance
/// and on a blob. `blob` is an open of `partition` with unsynced writes, so its syncs have work to
/// do.
pub(crate) async fn check_stopped<S: crate::Storage>(storage: &S, partition: &str, blob: &S::Blob) {
    closed(storage.open(partition, b"other").await.map(drop), "open");
    closed(storage.scan(partition).await.map(drop), "scan");
    closed(storage.remove(partition, Some(b"other")).await, "remove");
    closed(storage.remove(partition, None).await, "remove partition");
    let removal = vec![(partition.to_string(), b"other".to_vec())];
    closed(
        storage.start_remove_many(removal, None).await.await,
        "start_remove_many",
    );
    check_stopped_blob(blob).await;
}

/// Every operation on a blob whose runtime has stopped returns [Error::Closed], as
/// [check_stopped] describes, for a backend whose namespace operations do not depend on the
/// stopped runtime.
pub(crate) async fn check_stopped_blob<B: crate::Blob>(blob: &B) {
    // Reads, through the page cache and around it.
    for options in [ReadOptions::default(), ReadOptions::DONT_CACHE] {
        closed(blob.read_at(0, 1, options).await.map(drop), "read_at");
        let buf = IoBufMut::with_capacity(1);
        closed(
            blob.read_at_buf(0, 1, buf, options).await.map(drop),
            "read_at_buf",
        );
        let first = Box::pin(blob.read_many(&[(0, 1)], options)).next().await;
        closed(first.expect("a batch yields").map(drop), "read_many");
        closed(
            blob.start_read_many(&[(0, 1)], options)
                .await
                .await
                .map(drop),
            "start_read_many",
        );
    }

    // Mutations and syncs.
    for options in [WriteOptions::default(), WriteOptions::SYNC] {
        closed(blob.write_at(0, b"x", options).await, "write_at");
    }
    closed(blob.resize(0).await, "resize");
    closed(blob.sync().await, "sync");
    closed(blob.start_sync().await.await, "start_sync");
}

/// Reads, writes, resizes, and syncs keep the kernel's error code, and short reads report
/// insufficient length. An uncached read whose direct read fails for a reason other than the
/// kernel's rejection of direct I/O keeps that error rather than reading buffered.
///
/// Plain writes that fail record no durability failure. A failed durable write (fused or
/// multi-batch data phase) keeps its errno and poisons later durability operations. A failed
/// trailing sync is named like `sync` and poisons later durability operations.
///
/// `open` wraps a descriptor as a blob named after its second argument, `direct` installs a
/// descriptor as a blob's direct descriptor, and `durability` reports whether a blob is dirty and
/// its retained failure. Linux devices supply the failures: `/dev/full` rejects writes with
/// `ENOSPC`, and `/dev/null` accepts writes but rejects syncs with `EINVAL`.
#[cfg(target_os = "linux")]
pub(crate) async fn check_kernel_errors<B: crate::Blob>(
    path: &std::path::Path,
    batch: usize,
    open: impl Fn(std::fs::File, &[u8]) -> B,
    direct: impl Fn(&B, std::fs::File),
    durability: impl Fn(&B) -> (bool, Option<Error>),
) {
    let options = std::fs::File::options;
    std::fs::write(path, b"abc").unwrap();
    let write_only = open(options().write(true).open(path).unwrap(), b"write");
    let read_only = open(options().read(true).open(path).unwrap(), b"read");
    let full = open(options().write(true).open("/dev/full").unwrap(), b"full");
    let multi_full = open(
        options().write(true).open("/dev/full").unwrap(),
        b"multi_full",
    );
    let multi_read_only = open(options().read(true).open(path).unwrap(), b"multi_read_only");
    let null = open(
        options().read(true).write(true).open("/dev/null").unwrap(),
        b"null",
    );
    let batches = || {
        (0..=batch)
            .map(|_| crate::IoBuf::from(b"x"))
            .collect::<crate::IoBufs>()
    };
    let io = |result: Result<(), Error>, code| {
        assert!(
            matches!(&result, Err(Error::Io(error)) if error.raw_os_error() == Some(code)),
            "expected I/O error {code}: {result:?}"
        );
    };
    let sync_failed = |result: Result<(), Error>, code| {
        assert!(
            matches!(&result, Err(Error::BlobSyncFailed(_, _, error))
                if error.raw_os_error() == Some(code)),
            "expected sync failure {code}: {result:?}"
        );
    };

    // Reads keep the kernel's error code, and a short read reaches the end of the file.
    let read = write_only.read_at(0, 1, ReadOptions::default()).await;
    io(read.map(drop), libc::EBADF);
    let bytes = read_only
        .read_at(1, 2, ReadOptions::default())
        .await
        .unwrap();
    assert_eq!(bytes.coalesce().as_ref(), b"bc");
    for (blob, offset) in [(&read_only, 2), (&null, 0)] {
        assert!(matches!(
            blob.read_at(offset, 2, ReadOptions::default()).await,
            Err(Error::BlobInsufficientLength)
        ));
    }

    // A direct read the kernel fails, here on a write-only descriptor standing in for the direct
    // one, fails the uncached read with its error code.
    let direct_fails = open(options().read(true).open(path).unwrap(), b"direct_fails");
    direct(&direct_fails, options().write(true).open(path).unwrap());
    let uncached = ReadOptions::DONT_CACHE;
    io(
        direct_fails.read_at(0, 2, uncached).await.map(drop),
        libc::EBADF,
    );
    let buf = IoBufMut::with_capacity(2);
    io(
        direct_fails
            .read_at_buf(0, 2, buf, uncached)
            .await
            .map(drop),
        libc::EBADF,
    );
    let first = Box::pin(direct_fails.read_many(&[(0, 2)], uncached))
        .next()
        .await;
    io(first.expect("a batch yields").map(drop), libc::EBADF);
    io(
        direct_fails
            .start_read_many(&[(0, 2)], uncached)
            .await
            .await
            .map(drop),
        libc::EBADF,
    );

    // Resizes keep the kernel's error code.
    let result = read_only.resize(1).await;
    assert!(
        matches!(&result, Err(Error::BlobResizeFailed(_, _, error))
            if error.raw_os_error() == Some(libc::EINVAL)),
        "{result:?}"
    );

    // Plain writes keep the kernel's error code and record no durability failure.
    io(
        read_only.write_at(0, b"x", WriteOptions::default()).await,
        libc::EBADF,
    );
    io(
        full.write_at(0, b"x", WriteOptions::default()).await,
        libc::ENOSPC,
    );
    assert!(durability(&read_only).1.is_none());
    assert!(durability(&full).1.is_none());

    // A failed fused SYNC write keeps its error code and poisons later syncs.
    io(
        read_only.write_at(0, b"x", WriteOptions::SYNC).await,
        libc::EBADF,
    );
    assert!(matches!(durability(&read_only), (true, Some(_))));
    sync_failed(read_only.sync().await, libc::EBADF);

    // A failed multi-batch SYNC write data phase keeps its error code and poisons later syncs.
    io(
        multi_full.write_at(0, batches(), WriteOptions::SYNC).await,
        libc::ENOSPC,
    );
    assert!(matches!(durability(&multi_full), (true, Some(_))));
    sync_failed(multi_full.sync().await, libc::ENOSPC);
    io(
        multi_read_only
            .write_at(0, batches(), WriteOptions::SYNC)
            .await,
        libc::EBADF,
    );
    assert!(matches!(durability(&multi_read_only), (true, Some(_))));
    sync_failed(multi_read_only.sync().await, libc::EBADF);

    // A multi-batch SYNC write whose trailing sync fails reports BlobSyncFailed and poisons.
    sync_failed(
        null.write_at(0, batches(), WriteOptions::SYNC).await,
        libc::EINVAL,
    );
    let (dirty, failure) = durability(&null);
    assert!(dirty);
    sync_failed(failure.map_or(Ok(()), Err), libc::EINVAL);
    sync_failed(null.sync().await, libc::EINVAL);
    sync_failed(
        null.write_at(0, b"x", WriteOptions::SYNC).await,
        libc::EINVAL,
    );
}
