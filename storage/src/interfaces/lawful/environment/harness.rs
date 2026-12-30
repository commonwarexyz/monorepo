use super::super::laws::{
    inputs::{self, Call, Edit, JournalCall},
    terms::{Event, PAGE},
};
use crate::{
    Context,
    journal::contiguous::fixed,
    metadata::{Config, Metadata},
};
use commonware_runtime::{
    Buf, IoBufMut, ReadOptions, Runner as _, Storage as _, Supervisor as _,
    buffer::paged::{CacheRef, Recovery, Writer},
    deterministic,
};
use commonware_utils::{NZU16, NZU64, NZUsize};

fn cache() -> CacheRef {
    CacheRef::new(NZU16!(4096), NZUsize!(4))
}

fn config() -> Config<<Vec<u64> as commonware_codec::Read>::Cfg> {
    Config {
        partition: "metadata".into(),
        codec_config: ((0..).into(), ()),
    }
}

/// Seed a valid blob, then recover it using a fresh cache.
async fn recover<E: Context>(
    context: &E,
    initial: &[u8],
) -> Result<Writer<E::Blob>, commonware_runtime::Error> {
    if !initial.is_empty() {
        let (blob, size) = context.open("paged", b"blob").await?;
        let writer = Writer::new(blob, size, PAGE * 2, cache()).await?;
        let (writer, _) = writer.append(initial).await?;
        writer.sync().await?;
    }
    let (blob, size) = context.open("paged", b"blob").await?;
    let recovery = Recovery::open(blob, size, PAGE * 2, cache()).await?;
    let prefix = recovery
        .recoverable_prefix_len(0, NZUsize!(4096), ReadOptions::default())
        .await?;
    Ok(recovery.truncate(prefix).await?.into())
}

pub(in crate::interfaces::lawful) fn paged(
    input: &inputs::OpenScriptHealthy,
    steps: usize,
) -> Option<Vec<Event>> {
    deterministic::Runner::default().start(|context| async move {
        let mut writer = recover(&context, &input.initial).await.ok()?;
        let mut events = vec![Event::Size(writer.size())];
        let mut length = input.initial.len();
        for call in input.calls.get(..steps)? {
            match call {
                Call::Append(data) => {
                    let (next, offset) = writer.append(data).await.ok()?;
                    writer = next;
                    events.push(Event::Position(offset));
                    length += data.len();
                }
                Call::Size => {}
                Call::NeedsSync => events.push(Event::NeedsSync(writer.needs_sync())),
                Call::Read(offset, len) => {
                    let mut buf = vec![0; *len];
                    writer.read_into(&mut buf, *offset as u64).await.ok()?;
                    events.push(Event::Bytes(buf));
                }
                Call::TryRead(offset, len) => {
                    let mut buf = vec![0; *len];
                    if !writer.try_read_sync_into(&mut buf, *offset as u64) {
                        return None;
                    }
                    events.push(Event::Bytes(buf));
                }
                Call::ReadAt(offset, len) => {
                    let bytes = writer.read_at(*offset as u64, *len).await.ok()?.coalesce();
                    events.push(Event::Bytes(bytes.as_ref().to_vec()));
                }
                Call::Sync => {
                    writer = writer.sync().await.ok()?;
                    events.push(Event::NeedsSync(writer.needs_sync()));
                }
                Call::StartSync => {
                    let (next, handle) = writer.start_sync().await.ok()?;
                    drop(handle);
                    writer = next;
                }
                Call::WaitForSync => writer = writer.wait_for_sync().await.ok()?,
            }
            events.push(Event::Size(writer.size()));
        }
        let mut buf = vec![0; length];
        writer.read_into(&mut buf, 0).await.ok()?;
        events.push(Event::Bytes(buf));
        Some(events)
    })
}

fn entries<E: Context>(store: &Metadata<E, u64, Vec<u64>>) -> Option<Event> {
    let mut result = Vec::new();
    for key in store.keys() {
        result.push((*key, store.get(key)?.clone()));
    }
    Some(Event::Entries(result))
}

pub(in crate::interfaces::lawful) fn metadata(
    input: &inputs::MetadataSpecFull,
) -> Option<Vec<Event>> {
    deterministic::Runner::default().start(|context| async move {
        let mut store = Metadata::<_, u64, Vec<u64>>::init(context.child("first"), config())
            .await
            .ok()?;
        let mut events = Vec::new();
        for edit in &input.calls {
            match edit {
                Edit::Put(k, v) => events.push(Event::Previous(store.put(*k, v.clone()))),
                Edit::Remove(k) => events.push(Event::Previous(store.remove(k))),
                Edit::Update(k, x) => {
                    let value = store.get_mut(k);
                    events.push(Event::Present(value.is_some()));
                    if let Some(v) = value {
                        v.push(*x);
                    }
                }
                Edit::Upsert(k, x) => store.upsert(*k, |v| v.push(*x)),
                Edit::RetainFrom(k) => store.retain(|key, _| key >= k),
                Edit::Clear => store.clear(),
                Edit::Sync => store = store.sync().await.ok()?,
                Edit::StartSync => {
                    let (next, handle) = store.start_sync().await.ok()?;
                    handle.await.ok()?;
                    store = next;
                }
                Edit::PutSync(k, v) => store = store.put_sync(*k, v.clone()).await.ok()?,
                Edit::UpsertSync(k, x) => {
                    store = store.upsert_sync(*k, |v| v.push(*x)).await.ok()?
                }
            }
            events.push(entries(&store)?);
        }
        drop(store.sync().await.ok()?);
        let reopened = Metadata::<_, u64, Vec<u64>>::init(context.child("reopen"), config())
            .await
            .ok()?;
        events.push(entries(&reopened)?);
        reopened.destroy().await.ok()?;
        Some(events)
    })
}

pub(in crate::interfaces::lawful) fn snapshot(input: &inputs::PagedSpec) -> Option<Vec<Event>> {
    deterministic::Runner::default().start(|context| async move {
        let mut writer = recover(&context, &[]).await.ok()?;
        let first = writer.try_append(&input.before)?;
        let held = writer.try_snapshot()?;
        let (writer, snapshot) = writer.snapshot().await.ok()?;
        let (writer, offset) = writer.append(&input.after).await.ok()?;
        let mut events = vec![Event::Position(first), Event::Position(offset)];
        let start = input.offset as u64;
        let prefix = input.before.len() - input.offset;
        for view in [held, snapshot] {
            events.push(Event::Size(view.size()));
            let mut buf = vec![0; prefix];
            if !view.try_read_sync_into(&mut buf, start) {
                return None;
            }
            events.push(Event::Bytes(buf));
            let read = view.read_at(start, prefix).await.ok()?.coalesce();
            events.push(Event::Bytes(read.as_ref().to_vec()));
        }
        let (sealed, handle) = writer.seal().await.ok()?;
        handle.await.ok()?;
        events.push(Event::Size(sealed.size()));
        let len = prefix + input.after.len();
        let (read, count) = sealed
            .read_up_to(start, len, IoBufMut::with_capacity(len))
            .await
            .ok()?;
        events.push(Event::Count(count));
        events.push(Event::Bytes(read.as_ref().to_vec()));
        let mut replay = sealed.replay(NZUsize!(4096), ReadOptions::default()).ok()?;
        events.push(Event::Size(replay.blob_size()));
        replay.seek_to(start).ok()?;
        if replay.ensure(len + 1).await.ok()? {
            return None;
        }
        events.push(Event::Exhausted(replay.is_exhausted()));
        events.push(Event::Count(replay.remaining()));
        let mut bytes = Vec::new();
        while replay.remaining() > 0 {
            let chunk = replay.chunk();
            if chunk.is_empty() || chunk.len() > len - bytes.len() {
                return None;
            }
            bytes.extend_from_slice(chunk);
            replay.advance(chunk.len());
        }
        events.push(Event::Bytes(bytes));
        drop(replay);
        drop(sealed);
        let (blob, size) = context.open("paged", b"blob").await.ok()?;
        let page = NZU16!(4096);
        let (logical, tail) = Writer::read_tail(&blob, size, page, len, ReadOptions::default())
            .await
            .ok()?;
        let range = Writer::read_range(&blob, page, start, len, ReadOptions::default())
            .await
            .ok()?;
        events.push(Event::Size(logical));
        events.push(Event::Bytes(tail.coalesce().as_ref().to_vec()));
        events.push(Event::Bytes(range.coalesce().as_ref().to_vec()));
        Some(events)
    })
}

pub(in crate::interfaces::lawful) fn journal(
    input: &inputs::JournalLive,
    steps: usize,
) -> Option<Vec<Event>> {
    deterministic::Runner::default().start(|context| async move {
        let cfg = fixed::Config {
            partition: "journal".into(),
            items_per_blob: NZU64!(512),
            page_cache: cache(),
            write_buffer: NZUsize!(8192),
            replay_buffer: NZUsize!(4096),
        };
        let mut journal = fixed::Journal::<_, u64>::init(context, cfg).await.ok()?;
        let mut events = vec![
            Event::Size(journal.size()),
            Event::Boundary(journal.pruning_boundary()),
        ];
        for call in input.calls.get(..steps)? {
            journal = match call {
                JournalCall::Append(item) => {
                    let (next, position) = journal.append(item).await.ok()?;
                    events.push(Event::Position(position));
                    next
                }
                JournalCall::Commit => journal.commit().await.ok()?,
                JournalCall::Sync => journal.sync().await.ok()?,
            };
            events.push(Event::Size(journal.size()));
            events.push(Event::Boundary(journal.pruning_boundary()));
        }
        Some(events)
    })
}
