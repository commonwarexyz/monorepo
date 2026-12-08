#![no_main]

use arbitrary::Arbitrary;
use commonware_runtime::{
    Blob, ReadOptions, Runner, Storage, WriteOptions,
    buffer::{
        Read, Write,
        paged::{CacheRef, Recovery, Writer},
    },
    deterministic,
};
use commonware_utils::{NZU16, NZUsize, Widen};
use libfuzzer_sys::fuzz_target;

const MAX_SIZE: usize = 1024 * 1024;
const MAX_CACHE_BYTES: usize = 4 * 1024 * 1024;
const SHARED_BLOB: &[u8] = b"buffer_blob";
const MAX_OPERATIONS: usize = 50;

#[derive(Arbitrary, Debug)]
struct FuzzInput {
    seed: u64,
    operations: Vec<FuzzOperation>,
}

#[derive(Arbitrary, Debug)]
enum FuzzOperation {
    CreateRead {
        blob_size: u16,
        buffer_size: u16,
    },
    CreateWrite {
        initial_size: u16,
        capacity: u16,
    },
    CreateAppend {
        initial_size: u16,
        buffer_size: u32,
        cache_page_size: u16,
        cache_capacity: u16,
    },
    Read {
        size: u16,
    },
    ReadSeekTo {
        position: u16,
    },
    ReadResize {
        new_size: u16,
    },
    WriteAt {
        data: Vec<u8>,
        offset: u16,
    },
    WriteResize {
        new_size: u16,
    },
    WriteSync,
    AppendData {
        data: Vec<u8>,
    },
    AppendReopenAtMost {
        new_size: u16,
    },
    AppendSync,
    PageCache {
        data: Vec<u8>,
        offset: u16,
        read_offset: u16,
        read_len: u16,
    },
    ReadPosition,
    ReadBufferRemaining,
    ReadBlobRemaining,
    ReadBlobSize,
    WriteSize,
    WriteReadAt {
        data_size: u16,
        offset: u16,
    },
    AppendSize,
    AppendAsReader {
        buffer_size: u16,
    },
    AppendReadAt {
        data_size: u16,
        offset: u16,
    },
}

fn fuzz(input: FuzzInput) {
    let executor = deterministic::Runner::default();
    executor.start(|context| async move {
        let (blob, initial_size) = context
            .open("test_partition", SHARED_BLOB)
            .await
            .expect("cannot open context");

        let prefill = (input.seed as usize) & 0x0FFF;
        if prefill > 0 && initial_size == 0 {
            let initial_data: Vec<u8> = (0..prefill).map(|i| i as u8).collect();
            let _ = blob
                .write_at(0, initial_data, WriteOptions::default())
                .await;
        }

        let mut read_buffer = None;
        let mut write_buffer = None;
        let mut append_buffer: Option<Writer<<deterministic::Context as Storage>::Blob>> = None;
        let mut cache_ref = None;

        for op in input.operations.into_iter().take(MAX_OPERATIONS) {
            match op {
                FuzzOperation::CreateRead {
                    blob_size,
                    buffer_size,
                } => {
                    let blob_size = blob_size as u64;
                    let buffer_size = (buffer_size as usize).clamp(1, MAX_SIZE);

                    drop(read_buffer.take());
                    let (blob, size) = context
                        .open("test_partition", b"read_blob")
                        .await
                        .expect("cannot open context");

                    if size == 0 && blob_size > 0 {
                        let data: Vec<u8> = (0..blob_size).map(|i| i as u8).collect();
                        if (0u64).checked_add(data.len() as u64).is_some() {
                            blob.write_at(0, data, WriteOptions::default())
                                .await
                                .expect("cannot write");
                        }
                    }

                    read_buffer = Some(Read::new(blob, blob_size.min(size), NZUsize!(buffer_size)));
                }

                FuzzOperation::CreateWrite {
                    initial_size,
                    capacity,
                } => {
                    let capacity = (capacity as usize).clamp(1, MAX_SIZE);

                    drop(write_buffer.take());
                    let (blob, _) = context
                        .open("test_partition", b"write_blob")
                        .await
                        .expect("cannot open context");

                    write_buffer = Some(Write::new(blob, initial_size as u64, NZUsize!(capacity)));
                }

                FuzzOperation::CreateAppend {
                    initial_size,
                    buffer_size,
                    cache_page_size,
                    cache_capacity,
                } => {
                    // Reopening requires exclusive ownership and a durable source tail.
                    if let Some(previous) = append_buffer.take()
                        && previous.sync().await.is_err()
                    {
                        return;
                    }
                    let buffer_size = (buffer_size as usize).clamp(0, MAX_SIZE);
                    let cache_page_size = cache_page_size.max(1);

                    // Cap the page count so the cache holds at most `MAX_CACHE_BYTES`.
                    let max_cache_capacity = (MAX_CACHE_BYTES / cache_page_size as usize).max(1);
                    let cache_capacity =
                        NZUsize!((cache_capacity as usize).clamp(1, max_cache_capacity));

                    let (blob, _) = context
                        .open("test_partition", b"append_blob")
                        .await
                        .expect("cannot open write blob");

                    // Only create a new cache if one doesn't exist. Reusing the same blob with
                    // a different page size would corrupt reads since page size is embedded
                    // in the CRC records.
                    if cache_ref.is_none() {
                        cache_ref = Some(CacheRef::new(NZU16!(cache_page_size), cache_capacity));
                    }

                    if let Some(ref cache) = cache_ref {
                        append_buffer =
                            Writer::new(blob, initial_size as u64, buffer_size, cache.clone())
                                .await
                                .ok();
                    }
                }

                FuzzOperation::Read { size } => {
                    if let Some(ref mut reader) = read_buffer {
                        let size = (size as usize).clamp(0, MAX_SIZE);
                        let current_pos = reader.position();
                        if current_pos.checked_add(size as u64).is_some() {
                            let _ = reader.read(size).await;
                        }
                    }
                }

                FuzzOperation::ReadSeekTo { position } => {
                    if let Some(ref mut reader) = read_buffer {
                        let _ = reader.seek_to(position as u64);
                    }
                }

                FuzzOperation::ReadResize { new_size } => {
                    if let Some(reader) = read_buffer.take() {
                        let _ = reader.resize(new_size as u64).await;
                    }
                }

                FuzzOperation::WriteAt { data, offset } => {
                    // Bound the input before taking ownership of the writer.
                    let data = if data.len() > MAX_SIZE {
                        &data[..MAX_SIZE]
                    } else {
                        &data
                    };
                    let offset = offset as u64;

                    // Retain the writer only after a successful mutation.
                    if offset.checked_add(data.len() as u64).is_some()
                        && let Some(writer) = write_buffer.take()
                    {
                        write_buffer = writer.write_at(offset, data.to_vec()).await.ok();
                    }
                }

                FuzzOperation::WriteResize { new_size } => {
                    // A failed resize drops the writer.
                    if let Some(writer) = write_buffer.take() {
                        write_buffer = writer.resize(new_size as u64).await.ok();
                    }
                }

                FuzzOperation::WriteSync => {
                    // A failed durability barrier drops the writer.
                    if let Some(writer) = write_buffer.take() {
                        write_buffer = writer.sync().await.ok();
                    }
                }

                FuzzOperation::AppendData { data } => {
                    // Bound the append's memory use.
                    let data = if data.len() > MAX_SIZE {
                        data[..MAX_SIZE].to_vec()
                    } else {
                        data
                    };

                    // Skip appends that would overflow. A successful append returns the owner.
                    if let Some(append) = append_buffer
                        .take_if(|append| append.size().checked_add(data.len() as u64).is_some())
                    {
                        let Ok((append, _)) = append.append(&data).await else {
                            return;
                        };
                        append_buffer = Some(append);
                    }
                }

                FuzzOperation::AppendReopenAtMost { new_size } => {
                    // Release the live writer before selecting a shorter durable prefix.
                    if let Some(append) = append_buffer.take() {
                        if append.sync().await.is_err() {
                            return;
                        }

                        // Recover and durably shorten the prefix before resuming appends.
                        let (blob, size) = context
                            .open("test_partition", b"append_blob")
                            .await
                            .unwrap();
                        let recovery = match Recovery::open(
                            blob,
                            size,
                            MAX_SIZE,
                            cache_ref.as_ref().unwrap().clone(),
                        )
                        .await
                        {
                            Ok(recovery) => recovery,
                            Err(_) => return,
                        };
                        let Ok(recovery) = recovery.truncate(new_size as u64).await else {
                            return;
                        };
                        append_buffer = Some(recovery.into());
                    }
                }

                FuzzOperation::AppendSync => {
                    // Resume appends only after the durability barrier succeeds.
                    if let Some(append) = append_buffer.take() {
                        let Ok(append) = append.sync().await else {
                            return;
                        };
                        append_buffer = Some(append);
                    }
                }

                FuzzOperation::PageCache {
                    data,
                    offset,
                    read_offset,
                    read_len,
                } => {
                    // Use a second blob to compete for space in the shared page cache. Its pages
                    // can evict pages cached by the writer in `append_buffer`. Check a range chosen
                    // independently of the prune offset before and after pruning, so reads can
                    // fall below, above, or across the bound while pruned pages stay out of cache.
                    // Dropping the second writer retires its pages for later reclamation.
                    if let Some(ref cache) = cache_ref {
                        let Ok((blob, size)) =
                            context.open("test_partition", b"page_cache_blob").await
                        else {
                            return;
                        };
                        let capacity: usize = cache.page_size().widen();
                        let Ok(writer) = Writer::new(blob, size, capacity, cache.clone()).await
                        else {
                            return;
                        };
                        let Ok((writer, start)) = writer.append(&data).await else {
                            return;
                        };
                        let Ok(writer) = writer.sync().await else {
                            return;
                        };
                        let bound = u64::from(offset);
                        let offset = usize::from(offset) % data.len().max(1);
                        let len = (data.len() - offset).min(MAX_SIZE);
                        let read = writer
                            .read_at(start + Widen::widen(offset), len)
                            .await
                            .unwrap();
                        assert_eq!(read.coalesce().as_ref(), &data[offset..offset + len]);

                        let read_offset = u64::from(read_offset) % writer.size().max(1);
                        let len = (writer.size() - read_offset).min(u64::from(read_len)) as usize;
                        let expected = writer.read_at(read_offset, len).await.unwrap().coalesce();
                        writer.prune(bound);
                        let read = writer.read_at(read_offset, len).await.unwrap().coalesce();
                        assert_eq!(read, expected);
                    }
                }

                FuzzOperation::ReadPosition => {
                    if let Some(ref reader) = read_buffer {
                        let _ = reader.position();
                    }
                }

                FuzzOperation::ReadBufferRemaining => {
                    if let Some(ref reader) = read_buffer {
                        let _ = reader.buffer_remaining();
                    }
                }

                FuzzOperation::ReadBlobRemaining => {
                    if let Some(ref reader) = read_buffer {
                        let _ = reader.blob_remaining();
                    }
                }

                FuzzOperation::ReadBlobSize => {
                    if let Some(ref reader) = read_buffer {
                        let _ = reader.blob_size();
                    }
                }

                FuzzOperation::WriteSize => {
                    if let Some(ref writer) = write_buffer {
                        let _ = writer.size();
                    }
                }

                FuzzOperation::WriteReadAt { data_size, offset } => {
                    if let Some(ref writer) = write_buffer {
                        let size = (data_size as usize).clamp(0, MAX_SIZE);
                        let offset = offset as u64;
                        if offset.checked_add(size as u64).is_some() {
                            let _ = writer.read_at(offset, size).await;
                        }
                    }
                }

                FuzzOperation::AppendSize => {
                    if let Some(append) = append_buffer.as_mut() {
                        let _ = append.size();
                    }
                }

                FuzzOperation::AppendAsReader { buffer_size } => {
                    if let Some(append) = append_buffer.take() {
                        let buffer_size = NZUsize!((buffer_size as usize).clamp(1, MAX_SIZE));

                        // This fuzzer never corrupts data, so CRC validation in replay
                        // should always succeed. A failure here indicates a bug.
                        let (append, _) = append
                            .replay(buffer_size, ReadOptions::default())
                            .await
                            .expect("Failed to create replay");
                        append_buffer = Some(append);
                    }
                }

                FuzzOperation::AppendReadAt { data_size, offset } => {
                    if let Some(append) = append_buffer.as_mut() {
                        let size = (data_size as usize).clamp(0, MAX_SIZE);
                        let offset = offset as u64;
                        if offset.checked_add(size as u64).is_some() {
                            let _ = append.read_at(offset, size).await;
                        }
                    }
                }
            }
        }
    });
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
