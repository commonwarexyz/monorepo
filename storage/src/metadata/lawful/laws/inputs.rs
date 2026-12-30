#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "fuzzing", derive(Debug))]
pub struct MetadataCreated {
    pub key: u64,
}

#[cfg(any(test, lawful))]
pub(crate) struct Crash<Disk, Request> {
    pub disk: Disk,
    pub request: Request,
    pub candidate: Disk,
}
