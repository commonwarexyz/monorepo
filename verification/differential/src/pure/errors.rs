//! The tokens of an error: the lowercase variant name, then each payload field that is data,
//! a string as the hex of its UTF-8 bytes. An I/O error and a range of blob layouts or versions
//! are compared by variant only. Every match is exhaustive, so a new variant does not compile
//! until it is rendered here and in `Commonware/Differential/Pure.lean`.

use crate::hex;
use commonware_storage::{journal, metadata};

/// A string payload.
fn s(v: &str) -> String {
    hex(v.as_bytes())
}

/// A runtime error.
pub(crate) fn runtime(e: &commonware_runtime::Error) -> String {
    use commonware_runtime::Error as E;
    match e {
        E::Exited => "exited".into(),
        E::Closed => "closed".into(),
        E::Aborted => "aborted".into(),
        E::Timeout => "timeout".into(),
        E::BindFailed => "bindfailed".into(),
        E::ConnectionFailed => "connectionfailed".into(),
        E::WriteFailed => "writefailed".into(),
        E::ReadFailed => "readfailed".into(),
        E::SendFailed => "sendfailed".into(),
        E::RecvFailed => "recvfailed".into(),
        E::ResolveFailed(a) => format!("resolvefailed {}", s(a)),
        E::PartitionNameInvalid(a) => format!("partitionnameinvalid {}", s(a)),
        E::PartitionCreationFailed(a) => format!("partitioncreationfailed {}", s(a)),
        E::PartitionMissing(a) => format!("partitionmissing {}", s(a)),
        E::PartitionCorrupt(a) => format!("partitioncorrupt {}", s(a)),
        E::BlobAlreadyOpen(p, n) => format!("bloballreadyopen {} {}", s(p), s(n)),
        E::BlobOpenFailed(p, n, _) => format!("blobopenfailed {} {}", s(p), s(n)),
        E::BlobMissing(p, n) => format!("blobmissing {} {}", s(p), s(n)),
        E::BlobResizeFailed(p, n, _) => format!("blobresizefailed {} {}", s(p), s(n)),
        E::BlobSyncFailed(p, n, _) => format!("blobsyncfailed {} {}", s(p), s(n)),
        E::BlobInsufficientLength => "blobinsufficientlength".into(),
        E::BlobCorrupt(p, n, m) => format!("blobcorrupt {} {} {}", s(p), s(n), s(m)),
        E::BlobLayoutMismatch { .. } => "bloblayoutmismatch".into(),
        E::BlobVersionMismatch { .. } => "blobversionmismatch".into(),
        E::InvalidChecksum => "invalidchecksum".into(),
        E::OffsetOverflow => "offsetoverflow".into(),
        E::Io(_) => "io".into(),
    }
}

/// A codec error.
pub(super) fn codec(e: &commonware_codec::Error) -> String {
    use commonware_codec::Error as E;
    match e {
        E::EndOfBuffer => "endofbuffer".into(),
        E::ExtraData(n) => format!("extradata {n}"),
        E::InvalidVarint(n) => format!("invalidvarint {n}"),
        E::InvalidUsize => "invalidusize".into(),
        E::InvalidBool => "invalidbool".into(),
        E::InvalidEnum(n) => format!("invalidenum {n}"),
        E::InvalidLength(n) => format!("invalidlength {n}"),
        E::Invalid(a, b) => format!("invalid {} {}", s(a), s(b)),
        E::Wrapped(a, _) => format!("wrapped {}", s(a)),
    }
}

/// A metadata error.
pub(crate) fn metadata(e: &metadata::Error) -> String {
    use metadata::Error as E;
    match e {
        E::Runtime(e) => format!("runtime {}", runtime(e)),
        E::Corruption(m) => format!("corruption {}", s(m)),
    }
}

/// A journal error.
pub(crate) fn journal(e: &journal::Error) -> String {
    use journal::Error as E;
    match e {
        E::Runtime(e) => format!("runtime {}", runtime(e)),
        E::Codec(e) => format!("codec {}", codec(e)),
        E::Metadata(e) => format!("metadata {}", metadata(e)),
        E::InvalidBlobName(a) => format!("invalidblobname {}", s(a)),
        E::InvalidBlobSize(a, b) => format!("invalidblobsize {a} {b}"),
        E::ItemTooLarge(n) => format!("itemtoolarge {n}"),
        E::AlreadyPrunedToSection(n) => format!("alreadyprunedtosection {n}"),
        E::SectionOutOfRange(n) => format!("sectionoutofrange {n}"),
        E::OffsetOverflow => "offsetoverflow".into(),
        E::ReplayInterrupted => "replayinterrupted".into(),
        E::ReplayFailed => "replayfailed".into(),
        E::SizeOverflow => "sizeoverflow".into(),
        E::ItemOutOfRange(n) => format!("itemoutofrange {n}"),
        E::ItemPruned(n) => format!("itempruned {n}"),
        E::CompressionFailed => "compressionfailed".into(),
        E::DecompressionFailed => "decompressionfailed".into(),
        E::ValueTooLarge => "valuetoolarge".into(),
        E::Corruption(m) => format!("corruption {}", s(m)),
        E::OffsetDataMismatch {
            section,
            offset,
            expected_len,
            actual_len,
        } => format!("offsetdatamismatch {section} {offset} {expected_len} {actual_len}"),
        E::InvalidConfiguration(a) => format!("invalidconfiguration {}", s(a)),
        E::ChecksumMismatch(a, b) => format!("checksummismatch {a} {b}"),
        E::EmptyAppend => "emptyappend".into(),
    }
}
