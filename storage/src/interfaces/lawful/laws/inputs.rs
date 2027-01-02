#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "fuzzing", derive(Debug))]
pub struct BufferSpec {
    pub bytes: Vec<u8>,
    pub start: usize,
    pub end: usize,
    pub rest: Vec<Vec<u8>>,
}

#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "fuzzing", derive(Debug))]
pub struct OpenScriptHealthy {
    pub initial: Vec<u8>,
    pub calls: Vec<Call>,
}

#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "fuzzing", derive(Debug))]
pub enum Call {
    Append(Vec<u8>),
    Size,
    NeedsSync,
    Read(usize, usize),
    TryRead(usize, usize),
    ReadAt(usize, usize),
    Sync,
    StartSync,
    WaitForSync,
}

#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "fuzzing", derive(Debug))]
pub struct MetadataSpecFull {
    pub calls: Vec<Edit>,
}

#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "fuzzing", derive(Debug))]
pub enum Edit {
    Put(u64, Vec<u64>),
    Remove(u64),
    Update(u64, u64),
    Upsert(u64, u64),
    RetainFrom(u64),
    Clear,
    Sync,
    StartSync,
    PutSync(u64, Vec<u64>),
    UpsertSync(u64, u64),
}

#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "fuzzing", derive(Debug))]
pub struct PagedSpec {
    pub before: Vec<u8>,
    pub after: Vec<u8>,
    pub offset: usize,
}

#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "fuzzing", derive(Debug))]
pub struct JournalLive {
    pub calls: Vec<JournalCall>,
}

#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "fuzzing", derive(Debug))]
pub enum JournalCall {
    Append(u64),
    Commit,
    Sync,
}
