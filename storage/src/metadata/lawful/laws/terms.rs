//! Postconditions for observations selected by the Lean storage model.
//! The model quantifies over executions, crash disks, keys and byte positions.
//! Arbitrary observations may fail these checks.

/// A public length agrees with the represented byte count.
pub(crate) fn length(actual: u64, represented: u64) -> bool {
    actual == represented
}

/// Both coordinates of a fixed journal refer to the same view.
pub(crate) fn journal(size: u64, boundary: u64, end: u64, start: u64) -> bool {
    size == end && boundary == start
}

/// At each position, recovery must keep every synced byte. Extra bytes are allowed.
pub(crate) fn prefix_byte(synced: Option<u8>, recovered: Option<u8>) -> bool {
    match (synced, recovered) {
        (None, _) => true,
        (Some(x), Some(y)) => x == y,
        (Some(_), None) => false,
    }
}

/// The recovered entries must form one complete synced or staged snapshot.
/// A different image needs a torn copy that passes the reopen check.
pub(crate) fn pinned(opens: bool, synced: bool, staged: bool, verified_torn: bool) -> bool {
    (opens && (synced || staged)) || verified_torn
}

/// A lookup must expose the represented entry for every queried key.
pub(crate) fn entry(expected: Option<u64>, actual: Option<u64>) -> bool {
    match (expected, actual) {
        (None, None) => true,
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// A blob with no version can still be initialized.
pub(crate) fn default_version(version: Option<u64>) -> bool {
    matches!(version, None | Some(0))
}

/// A nonempty copy needs an eight-byte version and a four-byte CRC trailer.
pub(crate) fn intact_copy(length: u64, trailer: u32, computed: u32) -> bool {
    length == 0 || (length >= 12 && trailer == computed)
}

/// A healthy script must return a writer successfully.
pub(crate) fn healthy(returned: bool, error: bool) -> bool {
    returned && !error
}
