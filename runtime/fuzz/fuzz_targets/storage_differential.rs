//! Differential fuzzing of the deterministic and tokio storage backends.
//!
//! One sequence of [Storage] and [Blob] operations runs on the deterministic runtime (memory
//! storage) and on the tokio runtime (filesystem storage). The sequence is split into sessions at
//! its `Restart` operations: each session is one deterministic runner start, recovered from the
//! previous session's checkpoint, and one tokio runner start on the same directory.
//!
//! Each backend is judged against its own contract model, and the two traces are compared with
//! each other wherever both models agree on the state an operation depends on. Failures are
//! collected during the run and reported after it, with the operation trace and both
//! observations of every operation, so a crash is triageable from its log.
//!
//! The operations and the contract model live in `commonware_runtime_fuzz::storage_model`. See
//! `runtime/fuzz/SPEC.md` for the design.

#![no_main]

use bytes::Buf as _;
use commonware_runtime::{
    Blob, BlobLayout, BlobVersion, Error, IoBuf, IoBufMut, IoBufs, IoBufsMut, ReadOptions,
    Runner as _, Storage, WriteOptions, deterministic, tokio,
};
use commonware_runtime_fuzz::storage_model::*;
use commonware_utils::{FuzzRng, NZUsize};
use futures::StreamExt as _;
use libfuzzer_sys::fuzz_target;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::{self, Write as _},
    io::IoSlice,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

/// Base directory for tokio storage, defaulting to the system temporary directory.
const DIR_ENV: &str = "COMMONWARE_RUNTIME_FUZZ_DIR";

#[derive(Debug)]
enum Value {
    Unit,
    Opened { size: u64, version: u16 },
    Bytes(Vec<Vec<u8>>),
    Names(Vec<Vec<u8>>),
}

#[derive(Debug)]
enum Outcome {
    Skipped,
    Dropped,
    Ok(Value),
    Err(String),
}

impl Outcome {
    fn err(error: &Error) -> Self {
        Self::Err(format!("{error:?}"))
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Skipped => write!(f, "skipped (slot empty)"),
            Self::Dropped => write!(f, "handle dropped"),
            Self::Ok(Value::Unit) => write!(f, "Ok"),
            Self::Ok(Value::Opened { size, version }) => {
                write!(f, "Ok(size={size}, version={version})")
            }
            Self::Ok(Value::Bytes(bufs)) => {
                write!(f, "Ok([")?;
                for (i, buf) in bufs.iter().enumerate() {
                    let head = &buf[..buf.len().min(8)];
                    let sep = if i == 0 { "" } else { ", " };
                    write!(f, "{sep}len={} {head:02x?}", buf.len())?;
                }
                write!(f, "])")
            }
            Self::Ok(Value::Names(names)) => write!(
                f,
                "Ok([{}])",
                names
                    .iter()
                    .map(|name| display_name(name))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Self::Err(error) => write!(f, "Err({error})"),
        }
    }
}

/// Generate the failure classes, each with a stable tag and its own cold panic function, so
/// that the top frame of a crash and the start of its message name the class.
macro_rules! classes {
    ($($(#[$doc:meta])* $variant:ident => $name:ident,)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Class {
            $($(#[$doc])* $variant,)*
        }

        impl Class {
            fn fail(self, report: &str) -> ! {
                match self {
                    $(Self::$variant => $name(report),)*
                }
            }
        }

        $(
            #[cold]
            #[inline(never)]
            fn $name(report: &str) -> ! {
                panic!("[{}] {report}", stringify!($name))
            }
        )*
    };
}

classes! {
    /// An open's Ok/Err differs across backends.
    CrossOpen => cross_backend_open,
    /// A remove's Ok/Err differs across backends.
    CrossRemove => cross_backend_remove,
    /// A scan's Ok/Err differs across backends.
    CrossScan => cross_backend_scan,
    /// A read's Ok/Err or known bytes differ across backends.
    CrossRead => cross_backend_read,
    /// A write, resize or sync's Ok/Err differs across backends.
    CrossMutation => cross_backend_mutation,
    /// A read returned bytes that differ from known model bytes.
    ReadBytes => model_read_bytes,
    /// A read succeeded past the size, failed inside it, or returned the wrong length.
    ReadLen => model_read_len,
    /// `read_many` or `start_read_many` yielded ranges other than each exactly once.
    ReadMany => model_read_many,
    /// `read_at_buf` did not return the caller's buffers with their layout.
    Layout => model_layout,
    /// An open failed or succeeded against the model's prediction.
    OpenError => model_open_error,
    /// A reopen returned a size or version the model rules out.
    Reopen => model_reopen,
    /// A creation returned a size or version other than a new blob's.
    Create => model_create,
    /// A scan disagreed with the model.
    Scan => model_scan,
    /// A remove disagreed with the model.
    Remove => model_remove,
    /// A mutation through a live, checked handle failed.
    MutationFailed => model_mutation_failed,
}

/// The cross-backend class of an operation.
const fn cross_class(op: &Op) -> Class {
    match op {
        Op::Open { .. } => Class::CrossOpen,
        Op::Remove { .. } => Class::CrossRemove,
        Op::Scan { .. } => Class::CrossScan,
        Op::Write { .. } | Op::Resize { .. } | Op::Sync { .. } | Op::StartSync { .. } => {
            Class::CrossMutation
        }
        Op::ReadAt { .. }
        | Op::ReadAtBuf { .. }
        | Op::ReadMany { .. }
        | Op::StartReadMany { .. } => Class::CrossRead,
        // Never compared, so never classed.
        Op::Drop { .. } | Op::Restart { .. } => Class::CrossRead,
    }
}

/// Model state an operation's outcome depends on, compared across backends.
#[derive(Debug, PartialEq, Eq)]
enum Compare {
    /// Never compared.
    None,
    /// An operation through a checked handle: the blob's size before the operation, and the
    /// model's known value of every byte each range returns.
    Blob {
        len: u64,
        expected: Vec<Vec<Option<u8>>>,
    },
    /// A namespace operation and the model state it depends on.
    State(State),
}

#[derive(Debug, PartialEq, Eq)]
enum State {
    Open { existing: Option<(u16, bool)> },
    Remove { partition: bool, blob: Option<bool> },
    Scan { names: Option<BTreeSet<Vec<u8>>> },
}

struct Record {
    outcome: Outcome,
    /// Parameters resolved against the backend's model, such as size-relative offsets.
    resolved: String,
    /// Model state before the operation.
    state: String,
    compare: Compare,
}

impl Record {
    fn skipped() -> Self {
        Self {
            outcome: Outcome::Skipped,
            resolved: String::new(),
            state: String::new(),
            compare: Compare::None,
        }
    }
}

/// One backend's model, trace and model violations.
struct Backend {
    model: Model,
    records: Vec<Record>,
    violations: Vec<(usize, Class, String)>,
}

impl Backend {
    const fn new(kind: Kind) -> Self {
        Self {
            model: Model::new(kind),
            records: Vec::new(),
            violations: Vec::new(),
        }
    }

    fn violation(&mut self, index: usize, class: Class, message: String) {
        self.violations.push((index, class, message));
    }

    /// Within the size caps, a mutation through a live, checked handle has no reason to fail. A
    /// failure is reported, and the blob is unchecked from then on either way.
    fn mutated(
        &mut self,
        index: usize,
        generation: u64,
        compare: &Compare,
        result: &Result<(), Error>,
    ) {
        let Err(e) = result else {
            return;
        };
        if matches!(compare, Compare::Blob { .. }) {
            self.violation(
                index,
                Class::MutationFailed,
                format!("mutation through a live handle failed with {e:?}"),
            );
        }
        self.model.blobs.get_mut(&generation).unwrap().unchecked = true;
    }

    /// Run one session's operations. Every handle is dropped before this returns, so none
    /// outlives its runner.
    async fn run<S: Storage>(&mut self, storage: &S, base: usize, ops: &[Op]) {
        let mut slots: [Option<S::Blob>; SLOTS] = Default::default();
        for (i, op) in ops.iter().enumerate() {
            let record = self.step(storage, &mut slots, base + i, op).await;
            self.records.push(record);
        }
        drop(slots);
        for slot in 0..SLOTS {
            self.model.close_slot(slot);
        }
    }

    async fn step<S: Storage>(
        &mut self,
        storage: &S,
        slots: &mut [Option<S::Blob>; SLOTS],
        index: usize,
        op: &Op,
    ) -> Record {
        match op {
            Op::Open {
                slot,
                partition,
                name,
                versions,
            } => {
                self.open(storage, slots, index, *slot, *partition, *name, *versions)
                    .await
            }
            Op::Write {
                slot,
                offset,
                chunks,
                sync,
                dont_cache,
            } => {
                let Some(blob) = slots[*slot].as_ref() else {
                    return Record::skipped();
                };
                let generation = self.model.slots[*slot].expect("open slot is modeled");
                let model = &self.model.blobs[&generation];
                let state = model.summary();
                let offset = offset.resolve(model.len(), MAX_OFFSET);
                let compare = self.mutation_compare(generation);
                let total: usize = chunks.iter().sum();
                let data: Vec<u8> = (0..total as u64)
                    .map(|i| value(index, offset + i))
                    .collect();
                let mut bufs = Vec::with_capacity(chunks.len());
                let mut start = 0;
                for len in chunks {
                    bufs.push(IoBuf::from(data[start..start + len].to_vec()));
                    start += len;
                }
                let mut options = WriteOptions::default();
                if *sync {
                    options |= WriteOptions::SYNC;
                }
                if *dont_cache {
                    options |= WriteOptions::DONT_CACHE;
                }
                let result = blob.write_at(offset, IoBufs::from(bufs), options).await;
                self.mutated(index, generation, &compare, &result);
                let model = self.model.blobs.get_mut(&generation).unwrap();
                if model.removed || result.is_err() {
                    model.unchecked = true;
                } else if total > 0 {
                    model.write(offset, &data, *sync);
                }
                Record {
                    outcome: result
                        .map_or_else(|e| Outcome::err(&e), |()| Outcome::Ok(Value::Unit)),
                    resolved: format!("offset={offset} len={total}"),
                    state,
                    compare,
                }
            }
            Op::ReadAt {
                slot,
                offset,
                len,
                dont_cache,
            } => {
                let Some(blob) = slots[*slot].as_ref() else {
                    return Record::skipped();
                };
                let generation = self.model.slots[*slot].expect("open slot is modeled");
                let size = self.model.blobs[&generation].len();
                let range = (offset.resolve(size, u64::MAX), *len);
                let result = blob
                    .read_at(range.0, range.1, read_options(*dont_cache))
                    .await
                    .map(|buf| vec![buf.coalesce().as_ref().to_vec()]);
                self.judge_reads(index, generation, &[range], result)
            }
            Op::ReadAtBuf {
                slot,
                offset,
                len,
                chunks,
                dont_cache,
            } => {
                let Some(blob) = slots[*slot].as_ref() else {
                    return Record::skipped();
                };
                let generation = self.model.slots[*slot].expect("open slot is modeled");
                let size = self.model.blobs[&generation].len();
                let range = (offset.resolve(size, u64::MAX), *len);
                let bufs: Vec<IoBufMut> =
                    chunks.iter().map(|c| IoBufMut::with_capacity(*c)).collect();
                // Construction keeps only the chunks with capacity.
                let starts: Vec<*const u8> = bufs
                    .iter()
                    .filter(|buf| buf.capacity() > 0)
                    .map(|buf| buf.as_ref().as_ptr())
                    .collect();
                let result = blob
                    .read_at_buf(
                        range.0,
                        range.1,
                        IoBufsMut::from(bufs),
                        read_options(*dont_cache),
                    )
                    .await;
                if let Ok(buf) = &result
                    && let Some(message) = buf_layout(buf, chunks, &starts, range.1)
                {
                    self.violation(index, Class::Layout, message);
                }
                let result = result.map(|buf| vec![buf.coalesce().as_ref().to_vec()]);
                self.judge_reads(index, generation, &[range], result)
            }
            Op::ReadMany {
                slot,
                ranges,
                dont_cache,
            } => {
                let Some(blob) = slots[*slot].as_ref() else {
                    return Record::skipped();
                };
                let generation = self.model.slots[*slot].expect("open slot is modeled");
                let ranges = self.resolve_ranges(generation, ranges);
                let stream = blob.read_many(&ranges, read_options(*dont_cache));
                let mut stream = std::pin::pin!(stream);
                let mut bufs: Vec<Option<Vec<u8>>> = vec![None; ranges.len()];
                let mut error = None;
                while let Some(item) = stream.next().await {
                    match item {
                        Ok((i, buf)) => match bufs.get_mut(i) {
                            Some(entry @ None) => *entry = Some(buf.coalesce().as_ref().to_vec()),
                            Some(Some(_)) => {
                                self.violation(
                                    index,
                                    Class::ReadMany,
                                    format!("read_many yielded range {i} twice"),
                                );
                            }
                            None => {
                                self.violation(
                                    index,
                                    Class::ReadMany,
                                    format!("read_many yielded range {i} of {}", ranges.len()),
                                );
                            }
                        },
                        Err(e) => {
                            error = Some(e);
                            break;
                        }
                    }
                }
                let result = match error {
                    Some(e) => Err(e),
                    None => {
                        let missing: Vec<usize> =
                            (0..bufs.len()).filter(|i| bufs[*i].is_none()).collect();
                        if !missing.is_empty() {
                            self.violation(
                                index,
                                Class::ReadMany,
                                format!("read_many ended without an error or ranges {missing:?}"),
                            );
                        }
                        Ok(bufs.into_iter().map(Option::unwrap_or_default).collect())
                    }
                };
                self.judge_reads(index, generation, &ranges, result)
            }
            Op::StartReadMany {
                slot,
                ranges,
                dont_cache,
                wait,
            } => {
                let Some(blob) = slots[*slot].as_ref() else {
                    return Record::skipped();
                };
                let generation = self.model.slots[*slot].expect("open slot is modeled");
                let ranges = self.resolve_ranges(generation, ranges);
                let handle = blob
                    .start_read_many(&ranges, read_options(*dont_cache))
                    .await;
                if !*wait {
                    drop(handle);
                    return Record {
                        outcome: Outcome::Dropped,
                        resolved: format!("ranges={ranges:?}"),
                        state: self.model.blobs[&generation].summary(),
                        compare: Compare::None,
                    };
                }
                let result = handle.await.map(|bufs| {
                    bufs.into_iter()
                        .map(|buf| buf.coalesce().as_ref().to_vec())
                        .collect::<Vec<_>>()
                });
                if let Ok(bufs) = &result
                    && bufs.len() != ranges.len()
                {
                    self.violation(
                        index,
                        Class::ReadMany,
                        format!(
                            "start_read_many returned {} buffers for {} ranges",
                            bufs.len(),
                            ranges.len()
                        ),
                    );
                }
                self.judge_reads(index, generation, &ranges, result)
            }
            Op::Resize { slot, len } => {
                let Some(blob) = slots[*slot].as_ref() else {
                    return Record::skipped();
                };
                let generation = self.model.slots[*slot].expect("open slot is modeled");
                let model = &self.model.blobs[&generation];
                let state = model.summary();
                let len = len.resolve(model.len(), MAX_OFFSET);
                let compare = self.mutation_compare(generation);
                let result = blob.resize(len).await;
                self.mutated(index, generation, &compare, &result);
                let model = self.model.blobs.get_mut(&generation).unwrap();
                if model.removed || result.is_err() {
                    model.unchecked = true;
                } else {
                    model.resize(len);
                }
                Record {
                    outcome: result
                        .map_or_else(|e| Outcome::err(&e), |()| Outcome::Ok(Value::Unit)),
                    resolved: format!("len={len}"),
                    state,
                    compare,
                }
            }
            Op::Sync { slot } => {
                let Some(blob) = slots[*slot].as_ref() else {
                    return Record::skipped();
                };
                let generation = self.model.slots[*slot].expect("open slot is modeled");
                let state = self.model.blobs[&generation].summary();
                let compare = self.mutation_compare(generation);
                let result = blob.sync().await;
                self.mutated(index, generation, &compare, &result);
                self.synced(generation, result.is_ok());
                Record {
                    outcome: result
                        .map_or_else(|e| Outcome::err(&e), |()| Outcome::Ok(Value::Unit)),
                    resolved: String::new(),
                    state,
                    compare,
                }
            }
            Op::StartSync { slot, wait } => {
                let Some(blob) = slots[*slot].as_ref() else {
                    return Record::skipped();
                };
                let generation = self.model.slots[*slot].expect("open slot is modeled");
                let state = self.model.blobs[&generation].summary();
                let compare = self.mutation_compare(generation);
                let handle = blob.start_sync().await;
                if !*wait {
                    // A dropped handle's sync may or may not complete, so the model is unchanged.
                    drop(handle);
                    let model = self.model.blobs.get_mut(&generation).unwrap();
                    if model.removed {
                        model.unchecked = true;
                    }
                    return Record {
                        outcome: Outcome::Dropped,
                        resolved: String::new(),
                        state,
                        compare: Compare::None,
                    };
                }
                let result = handle.await;
                self.mutated(index, generation, &compare, &result);
                self.synced(generation, result.is_ok());
                Record {
                    outcome: result
                        .map_or_else(|e| Outcome::err(&e), |()| Outcome::Ok(Value::Unit)),
                    resolved: String::new(),
                    state,
                    compare,
                }
            }
            Op::Remove { partition, name } => {
                let partition = partition.get();
                let name = name.map(BlobName::get);
                let state = self.model.partition_summary(&partition);
                // Removing a name, or a partition holding a name, that a failed creation may
                // have left behind has no outcome the model can predict.
                let uncertain = self.model.uncertain_names(&partition);
                let compare = if name
                    .as_ref()
                    .map_or(!uncertain.is_empty(), |name| uncertain.contains(name))
                {
                    Compare::None
                } else {
                    Compare::State(State::Remove {
                        partition: self.model.partitions.contains_key(&partition),
                        blob: name
                            .as_ref()
                            .map(|name| self.model.current(&partition, name).is_some()),
                    })
                };
                // Removing a blob or partition the model holds has no reason to fail, unless a
                // failed creation left the partition's contents uncertain.
                let held = name.as_ref().map_or_else(
                    || self.model.partitions.contains_key(&partition),
                    |name| self.model.current(&partition, name).is_some(),
                );
                let result = storage.remove(&partition, name.as_deref()).await;
                let rule = names_error(&partition, name.as_deref());
                match (&result, rule) {
                    (Ok(()), Some(rule)) => {
                        self.violation(
                            index,
                            Class::Remove,
                            format!("remove succeeded, expected {rule:?}"),
                        );
                    }
                    (Ok(()), None) => self.model.unlink(&partition, name.as_deref()),
                    (Err(e), Some(rule)) if !rule.matches(e) => {
                        self.violation(
                            index,
                            Class::Remove,
                            format!("remove failed with {e:?}, expected {rule:?}"),
                        );
                    }
                    (Err(e), None) if held && uncertain.is_empty() => {
                        self.violation(
                            index,
                            Class::Remove,
                            format!("remove of a held target failed with {e:?}"),
                        );
                    }
                    (Err(_), _) => {}
                }
                Record {
                    outcome: result
                        .map_or_else(|e| Outcome::err(&e), |()| Outcome::Ok(Value::Unit)),
                    resolved: String::new(),
                    state,
                    compare,
                }
            }
            Op::Scan { partition } => {
                let partition = partition.get();
                let state = self.model.partition_summary(&partition);
                let names = self.model.names(&partition);
                // A failed creation may have left its name, and its partition, behind.
                let uncertain = self.model.uncertain_names(&partition);
                let result = storage.scan(&partition).await;
                let rule = names_error(&partition, None);
                match (&result, rule) {
                    (Ok(_), Some(rule)) => {
                        self.violation(
                            index,
                            Class::Scan,
                            format!("scan succeeded, expected {rule:?}"),
                        );
                    }
                    (Ok(got), None) => {
                        let got: BTreeSet<Vec<u8>> = got.iter().cloned().collect();
                        let expected = names.clone().unwrap_or_default();
                        if !expected.is_subset(&got)
                            || got
                                .iter()
                                .any(|n| !expected.contains(n) && !uncertain.contains(n))
                        {
                            self.violation(
                                index,
                                Class::Scan,
                                format!(
                                    "scan returned {:?}, model holds {:?} and may hold {:?}",
                                    got.iter().map(|n| display_name(n)).collect::<Vec<_>>(),
                                    expected.iter().map(|n| display_name(n)).collect::<Vec<_>>(),
                                    uncertain
                                        .iter()
                                        .map(|n| display_name(n))
                                        .collect::<Vec<_>>(),
                                ),
                            );
                        }
                    }
                    (Err(e), Some(rule)) => {
                        if !rule.matches(e) {
                            self.violation(
                                index,
                                Class::Scan,
                                format!("scan failed with {e:?}, expected {rule:?}"),
                            );
                        }
                    }
                    (Err(e), None) if names.is_some() => {
                        self.violation(
                            index,
                            Class::Scan,
                            format!("scan of an existing partition failed with {e:?}"),
                        );
                    }
                    (Err(_), None) => {}
                }
                Record {
                    outcome: match result {
                        Ok(names) => Outcome::Ok(Value::Names(names)),
                        Err(e) => Outcome::err(&e),
                    },
                    resolved: String::new(),
                    state,
                    compare: if uncertain.is_empty() {
                        Compare::State(State::Scan { names })
                    } else {
                        Compare::None
                    },
                }
            }
            Op::Drop { slot } => {
                let Some(blob) = slots[*slot].take() else {
                    return Record::skipped();
                };
                drop(blob);
                let generation = self.model.slots[*slot].expect("open slot is modeled");
                let state = self.model.blobs[&generation].summary();
                self.model.close_slot(*slot);
                Record {
                    outcome: Outcome::Ok(Value::Unit),
                    resolved: String::new(),
                    state,
                    compare: Compare::None,
                }
            }
            Op::Restart { .. } => unreachable!("sessions end at restarts"),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn open<S: Storage>(
        &mut self,
        storage: &S,
        slots: &mut [Option<S::Blob>; SLOTS],
        index: usize,
        slot: usize,
        partition: PartitionName,
        name: BlobName,
        (lo, hi): (u16, u16),
    ) -> Record {
        // Opening into an occupied slot first drops its handle.
        drop(slots[slot].take());
        self.model.close_slot(slot);

        let partition = partition.get();
        let name = name.get();
        let existing = self.model.current(&partition, &name);
        let state = existing.map_or_else(
            || self.model.partition_summary(&partition),
            |generation| self.model.blobs[&generation].summary(),
        );

        // Documented errors the model predicts. Several may apply at once, and any of them is
        // accepted then.
        let mut documented = Vec::new();
        let rule = names_error(&partition, Some(&name));
        if let Some(rule) = rule {
            documented.push(rule);
        } else if let Some(generation) = existing {
            let blob = &self.model.blobs[&generation];
            if !(lo..=hi).contains(&blob.version) {
                documented.push(Documented::VersionMismatch);
            }
            match blob.layout {
                Some(layout) if self.model.kind == Kind::Tokio => {
                    if !self.model.layouts.contains(&layout) {
                        documented.push(Documented::LayoutMismatch);
                    }
                }
                // An unknown layout may mismatch on tokio, so the error is accepted whenever
                // another one is predicted.
                None if self.model.kind == Kind::Tokio && !documented.is_empty() => {
                    documented.push(Documented::LayoutMismatch);
                }
                _ => {}
            }
            if blob.open {
                documented.push(Documented::AlreadyOpen);
            }
        }
        let layout_unknown = self.model.kind == Kind::Tokio
            && existing.is_some_and(|generation| self.model.blobs[&generation].layout.is_none());

        // Documented errors whose precondition the model rules out. A reopen after a removal is
        // a new blob, and a removed generation's handle does not count as open. The version and
        // layout of a name whose creation failed, or of an unchecked blob, are not certain.
        let uncertain = self
            .model
            .uncertain
            .contains(&(partition.clone(), name.clone()));
        let mut excluded = Vec::new();
        if self.model.kind == Kind::Deterministic {
            excluded.push(Documented::LayoutMismatch);
        }
        if rule.is_none() {
            excluded.push(Documented::NameInvalid);
        }
        if valid_partition(&partition) {
            excluded.push(Documented::PartitionInvalid);
            match existing.map(|generation| &self.model.blobs[&generation]) {
                None => {
                    excluded.push(Documented::AlreadyOpen);
                    if !uncertain {
                        excluded.push(Documented::VersionMismatch);
                        excluded.push(Documented::LayoutMismatch);
                    }
                }
                Some(blob) => {
                    if !blob.open {
                        excluded.push(Documented::AlreadyOpen);
                    }
                    if !blob.unchecked {
                        if (lo..=hi).contains(&blob.version) {
                            excluded.push(Documented::VersionMismatch);
                        }
                        if blob
                            .layout
                            .is_some_and(|layout| self.model.layouts.contains(&layout))
                        {
                            excluded.push(Documented::LayoutMismatch);
                        }
                    }
                }
            }
        }

        // Memory reads every layout by design, so a mismatch predicted or possible on tokio is not
        // compared. Nor is a name whose creation failed, which may hold state of a different shape
        // on each backend.
        let compare =
            if uncertain || layout_unknown || documented.contains(&Documented::LayoutMismatch) {
                Compare::None
            } else {
                Compare::State(State::Open {
                    existing: existing.map(|generation| {
                        let blob = &self.model.blobs[&generation];
                        (blob.version, blob.open)
                    }),
                })
            };

        let result = storage
            .open_versioned(
                &partition,
                &name,
                BlobVersion::new(lo)..=BlobVersion::new(hi),
            )
            .await;
        let outcome = match &result {
            Ok((_, size, version)) => Outcome::Ok(Value::Opened {
                size: *size,
                version: version.get(),
            }),
            Err(e) => Outcome::err(e),
        };
        match result {
            Err(e) => {
                if let Some(rule) = excluded.iter().find(|d| d.matches(&e)) {
                    self.violation(
                        index,
                        Class::OpenError,
                        format!("open failed with {e:?}, which the model rules out ({rule:?})"),
                    );
                } else if !documented.is_empty() && !documented.iter().any(|d| d.matches(&e)) {
                    self.violation(
                        index,
                        Class::OpenError,
                        format!("open failed with {e:?}, expected one of {documented:?}"),
                    );
                } else if documented.is_empty() {
                    // Any open the model expects to succeed must, except a name whose creation
                    // already failed and an unchecked blob.
                    let expected = !uncertain
                        && existing
                            .is_none_or(|generation| !self.model.blobs[&generation].unchecked);
                    if expected && !Documented::ALL.iter().any(|d| d.matches(&e)) {
                        self.violation(
                            index,
                            Class::OpenError,
                            format!("open the model expects to succeed failed with {e:?}"),
                        );
                    }
                    if existing.is_none() {
                        self.model.uncertain.insert((partition, name));
                    }
                }
            }
            Ok((blob, _, _)) if !documented.is_empty() => {
                drop(blob);
                self.violation(
                    index,
                    Class::OpenError,
                    format!("open succeeded, expected one of {documented:?}"),
                );
            }
            Ok((blob, size, version)) => {
                let generation = match existing {
                    Some(generation) => {
                        let model = &self.model.blobs[&generation];
                        let recorded = model.version;
                        let (min, max) = model.allowed_sizes();
                        let unchecked = model.unchecked;
                        if version.get() != recorded {
                            self.violation(
                                index,
                                Class::Reopen,
                                format!(
                                    "reopen returned version {}, blob holds {recorded}",
                                    version.get(),
                                ),
                            );
                        }
                        if !unchecked && !(min..=max).contains(&size) {
                            self.violation(
                                index,
                                Class::Reopen,
                                format!("reopen returned size {size}, allowed {min}..={max}"),
                            );
                        }
                        generation
                    }
                    None => {
                        // Creation with the range's highest version is implementation behaviour
                        // (`Header::create` uses `versions.end()`), not a documented guarantee.
                        if !uncertain && (size != 0 || version.get() != hi) {
                            self.violation(
                                index, Class::Create,
                                format!(
                                    "creation returned size {size} and version {}, expected size 0 and version {hi}",
                                    version.get()
                                ),
                            );
                        }
                        self.model
                            .uncertain
                            .remove(&(partition.clone(), name.clone()));
                        // A name whose earlier creation failed may hold a blob that this open
                        // adopted, so its returned version is recorded and its layout is unknown.
                        if uncertain {
                            let version = version.get();
                            self.model.create(partition, name, version, None)
                        } else {
                            let layout = self.model.create_layout();
                            self.model.create(partition, name, hi, Some(layout))
                        }
                    }
                };
                let model = self.model.blobs.get_mut(&generation).unwrap();
                model.reopen(size);
                model.open = true;
                slots[slot] = Some(blob);
                self.model.slots[slot] = Some(generation);
            }
        }
        Record {
            outcome,
            resolved: String::new(),
            state,
            compare,
        }
    }

    /// Mutations through a removed or unchecked handle have no specified outcome, so they are
    /// not compared. A mutation through a removed handle makes it unchecked.
    fn mutation_compare(&mut self, generation: u64) -> Compare {
        let model = self.model.blobs.get_mut(&generation).unwrap();
        if model.removed {
            model.unchecked = true;
        }
        if model.unchecked {
            return Compare::None;
        }
        Compare::Blob {
            len: model.len(),
            expected: Vec::new(),
        }
    }

    fn synced(&mut self, generation: u64, ok: bool) {
        let model = self.model.blobs.get_mut(&generation).unwrap();
        if ok && !model.unchecked {
            model.sync();
        }
    }

    fn resolve_ranges(&self, generation: u64, ranges: &[(Offset, usize)]) -> Vec<(u64, usize)> {
        let size = self.model.blobs[&generation].len();
        ranges
            .iter()
            .map(|(offset, len)| (offset.resolve(size, u64::MAX), *len))
            .collect()
    }

    /// Judge the result of reading `ranges` against the model and record it.
    fn judge_reads(
        &mut self,
        index: usize,
        generation: u64,
        ranges: &[(u64, usize)],
        result: Result<Vec<Vec<u8>>, Error>,
    ) -> Record {
        let model = &self.model.blobs[&generation];
        let state = model.summary();
        let resolved = format!("ranges={ranges:?}");
        let checked = !model.unchecked;
        let size = model.len();
        let expected: Vec<Vec<Option<u8>>> = ranges
            .iter()
            .map(|(offset, len)| model.expected(*offset, *len))
            .collect();

        let mut violations = Vec::new();
        if let Ok(bufs) = &result {
            for (i, (buf, (_, len))) in bufs.iter().zip(ranges).enumerate() {
                if buf.len() != *len {
                    violations.push((
                        Class::ReadLen,
                        format!("range {i} returned {} bytes, requested {len}", buf.len()),
                    ));
                }
            }
        }
        if checked {
            let expect = ranges
                .iter()
                .map(|(offset, len)| read_expect(size, *offset, *len))
                .fold(Expect::Ok, |acc, e| match (acc, e) {
                    (Expect::Err, _) | (_, Expect::Err) => Expect::Err,
                    (Expect::Any, _) | (_, Expect::Any) => Expect::Any,
                    _ => Expect::Ok,
                });
            match (&result, expect) {
                (Ok(_), Expect::Err) => {
                    violations.push((
                        Class::ReadLen,
                        format!("read that must fail at len {size} succeeded"),
                    ));
                }
                (Err(e), Expect::Ok) => {
                    violations.push((
                        Class::ReadLen,
                        format!("read that must succeed at len {size} failed with {e:?}"),
                    ));
                }
                _ => {}
            }
            if let Ok(bufs) = &result {
                for (i, (buf, known)) in bufs.iter().zip(&expected).enumerate() {
                    let mismatches: Vec<usize> = buf
                        .iter()
                        .zip(known)
                        .enumerate()
                        .filter(|(_, (got, want))| want.is_some_and(|want| want != **got))
                        .map(|(j, _)| j)
                        .collect();
                    if let Some(&first) = mismatches.first() {
                        let offset = ranges[i].0 + first as u64;
                        violations.push((Class::ReadBytes, format!(
                            "range {i} differs from known model bytes at {} positions, first at blob offset {offset}: got {:#04x}, model {:#04x} (flags {:#04b})",
                            mismatches.len(),
                            buf[first],
                            known[first].unwrap(),
                            model.flags[offset as usize],
                        )));
                    }
                }
            }
        }
        for (class, message) in violations {
            self.violation(index, class, message);
        }

        // A byte whose only flag is STABLE was readable at the last reopen, which makes it
        // durable (`Storage` durability), and no mutation has touched it since, so every later
        // read must return the value observed now. Removed handles and blobs adopted from a
        // failed creation are left alone.
        let model = self.model.blobs.get_mut(&generation).unwrap();
        if checked
            && !model.removed
            && model.layout.is_some()
            && let Ok(bufs) = &result
        {
            for (buf, (offset, len)) in bufs.iter().zip(ranges) {
                if buf.len() != *len {
                    continue;
                }
                for (j, value) in buf.iter().enumerate() {
                    let Some(position) = offset
                        .checked_add(j as u64)
                        .and_then(|position| usize::try_from(position).ok())
                    else {
                        break;
                    };
                    if let Some(flag) = model.flags.get_mut(position)
                        && *flag == STABLE
                    {
                        *flag = KNOWN | STABLE;
                        model.data[position] = *value;
                    }
                }
            }
        }

        Record {
            outcome: match result {
                Ok(bufs) => Outcome::Ok(Value::Bytes(bufs)),
                Err(e) => Outcome::err(&e),
            },
            resolved,
            state,
            compare: if checked {
                Compare::Blob {
                    len: size,
                    expected,
                }
            } else {
                Compare::None
            },
        }
    }
}

/// Check that `read_at_buf` returned the caller's buffers with their chunk layout preserved
/// (`Blob::read_at_buf`): the same total capacity and the same single-chunk shape, given that
/// construction keeps only the chunks with capacity. The readable length of each chunk is also
/// checked against filling `len` bytes into the chunks in order. That is implementation behaviour
/// (every backend fills the buffers through `IoBufsMut::set_len`), not a documented guarantee.
/// Each readable chunk must start at the caller's chunk in the same position, so the buffers
/// returned are the ones passed in. Chunks left without readable bytes expose no address and are
/// not checked.
fn buf_layout(
    buf: &IoBufsMut,
    chunks: &[usize],
    starts: &[*const u8],
    len: usize,
) -> Option<String> {
    let capacities: Vec<usize> = chunks.iter().copied().filter(|c| *c > 0).collect();
    let capacity: usize = capacities.iter().sum();
    let single = capacities.len() <= 1;
    let mut remaining = len;
    let expected: Vec<usize> = capacities
        .iter()
        .map(|c| {
            let filled = remaining.min(*c);
            remaining -= filled;
            filled
        })
        .filter(|filled| *filled > 0)
        .collect();
    let mut slices = [IoSlice::new(&[]); MAX_CHUNKS + 1];
    let count = buf.chunks_vectored(&mut slices);
    let readable: Vec<usize> = slices[..count].iter().map(|s| s.len()).collect();
    let moved: Vec<usize> = slices[..count]
        .iter()
        .zip(starts)
        .enumerate()
        .filter(|(_, (slice, start))| slice.as_ptr() != **start)
        .map(|(i, _)| i)
        .collect();
    (buf.capacity() != capacity
        || buf.is_single() != single
        || readable != expected
        || !moved.is_empty())
    .then(|| {
        format!(
            "read_at_buf changed the chunk layout of capacities {capacities:?}: returned capacity {} (expected {capacity}), single {} (expected {single}), readable chunks {readable:?} (expected {expected:?}), chunks {moved:?} are not the caller's buffers",
            buf.capacity(),
            buf.is_single(),
        )
    })
}

fn read_options(dont_cache: bool) -> ReadOptions {
    if dont_cache {
        ReadOptions::DONT_CACHE
    } else {
        ReadOptions::default()
    }
}

/// Compare one operation, `det` on the deterministic backend and `tok` on tokio. Ok/Err must agree
/// when both models hold the same state, and returned bytes must agree wherever both models know
/// the same value.
fn compare(det: &Record, tok: &Record) -> Option<String> {
    let (a, b) = (det, tok);
    let comparable = match (&a.compare, &b.compare) {
        (Compare::Blob { len: la, .. }, Compare::Blob { len: lb, .. }) => la == lb,
        (Compare::State(sa), Compare::State(sb)) => sa == sb,
        _ => false,
    };
    if !comparable {
        return None;
    }
    match (&a.outcome, &b.outcome) {
        (Outcome::Ok(Value::Bytes(ba)), Outcome::Ok(Value::Bytes(bb))) => {
            let (Compare::Blob { expected: ea, .. }, Compare::Blob { expected: eb, .. }) =
                (&a.compare, &b.compare)
            else {
                return None;
            };
            for (i, (((xa, xb), ka), kb)) in ba.iter().zip(bb).zip(ea).zip(eb).enumerate() {
                for (j, (((va, vb), ka), kb)) in xa.iter().zip(xb).zip(ka).zip(kb).enumerate() {
                    if ka.is_some() && ka == kb && va != vb {
                        return Some(format!(
                            "range {i} byte {j} differs where both models know {:#04x}: {va:#04x} against {vb:#04x}",
                            ka.unwrap()
                        ));
                    }
                }
            }
            None
        }
        (Outcome::Ok(_), Outcome::Err(_)) | (Outcome::Err(_), Outcome::Ok(_)) => {
            Some("one backend succeeded and the other failed".into())
        }
        _ => None,
    }
}

/// Panic with the earliest failure, both observations of it, the model state, and the trace.
fn report(ops: &[Op], det: &Backend, tok: &Backend) {
    // Each op's failures in a fixed priority: deterministic model violations, tokio model
    // violations, then the cross-backend mismatch, each in recorded order. The first one classes
    // the crash.
    let mut failures: BTreeMap<usize, Vec<(Class, String)>> = BTreeMap::new();
    for (index, class, message) in &det.violations {
        failures
            .entry(*index)
            .or_default()
            .push((*class, format!("deterministic model violation: {message}")));
    }
    for (index, class, message) in &tok.violations {
        failures
            .entry(*index)
            .or_default()
            .push((*class, format!("tokio model violation: {message}")));
    }
    for (index, (a, b)) in det.records.iter().zip(&tok.records).enumerate() {
        if let Some(message) = compare(a, b) {
            failures.entry(index).or_default().push((
                cross_class(&ops[index]),
                format!("cross-backend mismatch: {message}"),
            ));
        }
    }
    let Some((&index, reasons)) = failures.iter().next() else {
        return;
    };

    let mut out = String::new();
    let _ = writeln!(
        out,
        "storage_differential failure at op {index}: {:?}",
        ops[index]
    );
    for (_, reason) in reasons {
        let _ = writeln!(out, "  {reason}");
    }
    for (name, backend) in [("deterministic", det), ("tokio", tok)] {
        let record = &backend.records[index];
        let _ = writeln!(out, "  {name}: {} {}", record.outcome, record.resolved);
        let _ = writeln!(out, "    before: {}", record.state);
    }
    let _ = writeln!(out, "trace:");
    for (i, op) in ops.iter().enumerate().take(index + 1) {
        let _ = writeln!(out, "  #{i} {op:?}");
        for (name, backend) in [("det", det), ("tok", tok)] {
            let record = &backend.records[i];
            let _ = writeln!(out, "      {name}: {} {}", record.outcome, record.resolved);
        }
    }
    reasons[0].0.fail(&out);
}

/// A fresh tokio storage directory for one input.
fn tokio_dir() -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let base = std::env::var_os(DIR_ENV).map_or_else(std::env::temp_dir, PathBuf::from);
    let dir = base.join(format!(
        "commonware_runtime_fuzz_{}_{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn fuzz(input: FuzzInput) {
    // Split the operations into sessions at their restarts. A restart carries the layouts the
    // next tokio session accepts. The first session accepts every layout.
    let mut sessions = Vec::new();
    let mut start = 0;
    let mut layouts = BlobLayout::ALL;
    for (i, op) in input.ops.iter().enumerate() {
        if let Op::Restart { layouts: next } = op {
            sessions.push((start, &input.ops[start..i], layouts, true));
            start = i + 1;
            layouts = next.range();
        }
    }
    sessions.push((start, &input.ops[start..], layouts, false));

    let dir = tokio_dir();
    let mut det = Backend::new(Kind::Deterministic);
    let mut tok = Backend::new(Kind::Tokio);
    let cfg = deterministic::Config::new().with_rng(FuzzRng::from(input.entropy));
    let mut runner = deterministic::Runner::new(cfg);
    for (base, ops, layouts, restart) in sessions {
        let (det_ref, tok_ref, dir_ref) = (&mut det, &mut tok, &dir);
        let ((), checkpoint) = runner.start_and_recover(|context| async move {
            det_ref.run(&context, base, ops).await;
            drop(context);

            let cfg = tokio::Config::new()
                .with_storage_directory(dir_ref.clone())
                .with_storage_blob_layouts(layouts.clone())
                .with_worker_threads(NZUsize!(1))
                .with_catch_panics(false);
            tok_ref.model.layouts = layouts;
            tokio::Runner::new(cfg).start(|context| async move {
                tok_ref.run(&context, base, ops).await;
            });
        });
        runner = deterministic::Runner::from(checkpoint);
        if restart {
            for backend in [&mut det, &mut tok] {
                backend.records.push(Record {
                    outcome: Outcome::Ok(Value::Unit),
                    resolved: String::new(),
                    state: String::new(),
                    compare: Compare::None,
                });
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(det.records.len(), input.ops.len());
    assert_eq!(tok.records.len(), input.ops.len());
    report(&input.ops, &det, &tok);
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
