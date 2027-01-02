//! Each law compares observations from production with the expected results.

#[path = "laws/inputs.rs"]
pub(crate) mod inputs;
#[path = "laws/terms.rs"]
pub(super) mod terms;

use super::environment::harness;
use commonware_runtime::{IoBuf, IoBufs};
use inputs::{Call, Edit, JournalCall};
use terms::{Event, PAGE};

/// **A held slice survives coalescing.** (Safety.) A slice and its source keep their bytes while a list sharing the slice grows
/// and is consumed. Each list prefix has the sum of its component lengths.
pub(crate) fn buffer_spec(input: &inputs::BufferSpec) -> bool {
    let range = input.start..input.end;
    let Some(expected) = input.bytes.get(range.clone()) else {
        return true;
    };
    let source = IoBuf::copy_from_slice(&input.bytes);
    let held = source.slice(range.clone());
    let mut list = IoBufs::from(source.slice(range));
    let mut model = expected.to_vec();
    if source.len() != input.bytes.len()
        || source.as_ref() != input.bytes
        || !IoBufs::default().is_empty()
        || list.len() != model.len()
    {
        return false;
    }
    for bytes in &input.rest {
        list.append(IoBuf::copy_from_slice(bytes));
        model.extend_from_slice(bytes);
        if list.len() != model.len() || held.as_ref() != expected || source.as_ref() != input.bytes
        {
            return false;
        }
    }
    let joined = list.coalesce();
    if joined.as_ref() != model {
        return false;
    }
    drop(joined);
    drop(source);
    held.len() == expected.len() && held.as_ref() == expected
}

/// **Healthy recovery runs a last-page script.** (Safety and liveness.) Check
/// offsets, sync state and bytes up to the first out-of-scope call.
pub(crate) fn open_script_healthy(input: &inputs::OpenScriptHealthy) -> bool {
    let mut bytes = input.initial.clone();
    let mut synced = bytes.len();
    let mut started = None;
    let mut expected = vec![Event::Size(bytes.len() as u64)];
    let mut steps = 0;
    for call in &input.calls {
        let tail = bytes.len() % PAGE;
        match call {
            Call::Append(data) => {
                if data.len() >= PAGE - tail {
                    break;
                }
                expected.push(Event::Position(bytes.len() as u64));
                bytes.extend_from_slice(data);
            }
            Call::Size => {}
            Call::NeedsSync => expected.push(Event::NeedsSync(bytes.len() != synced)),
            Call::Read(offset, len) | Call::TryRead(offset, len) | Call::ReadAt(offset, len) => {
                if *offset < bytes.len() - tail
                    || *offset > bytes.len()
                    || *len > bytes.len() - offset
                    || matches!(call, Call::ReadAt(_, 0))
                {
                    break;
                }
                expected.push(Event::Bytes(bytes[*offset..*offset + len].to_vec()));
            }
            Call::Sync => {
                synced = bytes.len();
                started = None;
                expected.push(Event::NeedsSync(false));
            }
            Call::StartSync => started = Some(bytes.len()),
            Call::WaitForSync => {
                if let Some(len) = started.take() {
                    synced = len;
                }
            }
        }
        expected.push(Event::Size(bytes.len() as u64));
        steps += 1;
    }
    expected.push(Event::Bytes(bytes));
    harness::paged(input, steps) == Some(expected)
}

/// **Metadata edits agree with a map.** (Safety and liveness.) Every edit
/// preserves the expected entries. A synced reopen recovers the final map.
pub(crate) fn metadata_spec_full(input: &inputs::MetadataSpecFull) -> bool {
    let mut model = Vec::<(u64, Vec<u64>)>::new();
    let mut expected = Vec::new();
    for edit in &input.calls {
        match edit {
            Edit::Put(k, v) | Edit::PutSync(k, v) => {
                let i = terms::lower_bound(&model, *k);
                let previous = if i < model.len() && model[i].0 == *k {
                    Some(std::mem::replace(&mut model[i].1, v.clone()))
                } else {
                    model.insert(i, (*k, v.clone()));
                    None
                };
                if matches!(edit, Edit::Put(..)) {
                    expected.push(Event::Previous(previous));
                }
            }
            Edit::Remove(k) => {
                let i = terms::lower_bound(&model, *k);
                let previous = if i < model.len() && model[i].0 == *k {
                    Some(model.remove(i).1)
                } else {
                    None
                };
                expected.push(Event::Previous(previous));
            }
            Edit::Update(k, x) | Edit::Upsert(k, x) | Edit::UpsertSync(k, x) => {
                let i = terms::lower_bound(&model, *k);
                let present = i < model.len() && model[i].0 == *k;
                if matches!(edit, Edit::Update(..)) {
                    expected.push(Event::Present(present));
                }
                if present {
                    model[i].1.push(*x);
                } else if !matches!(edit, Edit::Update(..)) {
                    model.insert(i, (*k, vec![*x]));
                }
            }
            Edit::RetainFrom(k) => {
                let i = terms::lower_bound(&model, *k);
                model = model.split_off(i);
            }
            Edit::Clear => model.clear(),
            Edit::Sync | Edit::StartSync => {}
        }
        expected.push(Event::Entries(model.clone()));
    }
    expected.push(Event::Entries(model));
    harness::metadata(input) == Some(expected)
}

/// **Snapshots preserve their bytes.** (Safety and liveness.) Both snapshots
/// retain their prefix after append. Seal, replay and raw reads agree.
pub(crate) fn paged_spec(input: &inputs::PagedSpec) -> bool {
    if input.before.len() >= PAGE
        || input.after.len() >= PAGE - input.before.len()
        || input.offset > input.before.len()
    {
        return true;
    }
    let offset = input.before.len() as u64;
    let prefix = &input.before[input.offset..];
    let mut suffix = prefix.to_vec();
    suffix.extend_from_slice(&input.after);
    let size = (input.before.len() + input.after.len()) as u64;
    let mut expected = vec![Event::Position(0), Event::Position(offset)];
    for _ in 0..2 {
        expected.push(Event::Size(offset));
        expected.push(Event::Bytes(prefix.to_vec()));
        expected.push(Event::Bytes(prefix.to_vec()));
    }
    expected.push(Event::Size(size));
    expected.push(Event::Count(suffix.len()));
    expected.push(Event::Bytes(suffix.clone()));
    expected.push(Event::Size(size));
    expected.push(Event::Exhausted(true));
    expected.push(Event::Count(suffix.len()));
    expected.push(Event::Bytes(suffix.clone()));
    expected.push(Event::Size(size));
    expected.push(Event::Bytes(suffix.clone()));
    expected.push(Event::Bytes(suffix));
    harness::snapshot(input) == Some(expected)
}

/// **Journal barriers preserve positions.** (Safety and liveness.) Check size
/// and pruning boundary through the last append that leaves a partial page.
pub(crate) fn journal_live(input: &inputs::JournalLive) -> bool {
    let mut expected = vec![Event::Size(0), Event::Boundary(0)];
    let mut size = 0;
    let mut steps = 0;
    for call in &input.calls {
        if matches!(call, JournalCall::Append(_)) {
            if size == 511 {
                break;
            }
            expected.push(Event::Position(size));
            size += 1;
        }
        expected.push(Event::Size(size));
        expected.push(Event::Boundary(0));
        steps += 1;
    }
    harness::journal(input, steps) == Some(expected)
}
