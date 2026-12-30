//! Portable snapshots of the synced storage of a run, and the fixtures that
//! carry them from one release of the code to a later one.
//!
//! A snapshot is every blob of a set of partitions, read through the public
//! [`Storage`] interface with its contents version. A [`Fixture`] is a
//! snapshot with the release that wrote it, the scenario that produced it,
//! the scenario's seed, and the facts the scenario recorded about the
//! snapshot (such as the records a voter journal held). A fixture lives in
//! a directory `<root>/<release>/<scenario>/`:
//!
//! ```text
//! manifest.txt   ASCII lines `key=value`: the fixture fields and facts, then one
//!                line per blob in (partition, name) order
//! blobs/0000.bin the bytes of the first blob, and so on
//! ```
//!
//! A blob line is
//! `blob=<file> partition=<partition> name=<hex> version=<u16> len=<bytes> sha256=<hex>`.
//! Reading a fixture checks each blob's length and SHA-256 digest, so a
//! fixture that changed on disk fails to load before any code reads its
//! storage. [`restore`] writes the blobs of a fixture into a fresh storage
//! with their contents versions and syncs each one.

use commonware_cryptography::{Hasher as _, Sha256};
use commonware_runtime::{
    Blob as _, BlobVersion, Error as RuntimeError, ReadOptions, Storage, WriteOptions, reschedule,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::{Path, PathBuf},
};

/// The version of the manifest format this module reads and writes.
pub const SCHEMA_VERSION: u32 = 1;

/// The name of a fixture's manifest file.
pub const MANIFEST: &str = "manifest.txt";

/// The name of the directory of a fixture's blob files.
pub const BLOBS: &str = "blobs";

/// The most blobs one fixture holds: the blob files are named by a 4-digit
/// index.
pub const MAX_BLOBS: usize = 10_000;

/// The most executor passes [`snapshot`] waits for an aborted owner to
/// release a blob, as [`crate::JOURNAL_RELEASE_PASSES`] for a voter journal.
pub const RELEASE_PASSES: u32 = crate::JOURNAL_RELEASE_PASSES;

/// Why a fixture cannot be written, read, captured or restored.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file or directory of the fixture cannot be read or written.
    #[error("{path}: {source}")]
    Io {
        /// The path of the failed operation.
        path: PathBuf,
        /// The failure.
        source: io::Error,
    },
    /// The storage refused an operation on a partition.
    #[error("storage of partition {partition}: {source}")]
    Storage {
        /// The partition of the failed operation.
        partition: String,
        /// The failure.
        source: RuntimeError,
    },
    /// A line of the manifest is malformed or missing.
    #[error("manifest line {line}: {reason}")]
    Manifest {
        /// The 1-based line number, or 0 for the manifest as a whole.
        line: usize,
        /// What is wrong.
        reason: String,
    },
    /// A blob file does not match its manifest line.
    #[error("blob {file}: {reason}")]
    Blob {
        /// The blob file name.
        file: String,
        /// What is wrong.
        reason: String,
    },
    /// The fixture's fields are invalid.
    #[error("invalid fixture: {0}")]
    Invalid(String),
    /// No fixture of a scenario exists under a root.
    #[error("no fixture of scenario {scenario} under {root}")]
    Missing {
        /// The searched root.
        root: PathBuf,
        /// The scenario looked for.
        scenario: String,
    },
}

/// One blob of a snapshot: where it lives, its contents version, and its
/// bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredBlob {
    /// The partition that holds the blob.
    pub partition: String,
    /// The blob's name in its partition.
    pub name: Vec<u8>,
    /// The blob's contents version ([`Storage::open_versioned`]).
    pub version: u16,
    /// The blob's logical bytes.
    pub bytes: Vec<u8>,
}

/// A snapshot with the release that wrote it, its scenario, the scenario's
/// seed and the facts the scenario recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fixture {
    /// The release whose code wrote the storage, such as `v2026.12.0`.
    pub release: String,
    /// The scenario that produced the storage.
    pub scenario: String,
    /// The seed of the scenario's deterministic runtime.
    pub seed: u64,
    /// What the scenario recorded about the storage, by key.
    pub facts: BTreeMap<String, String>,
    /// The blobs, in (partition, name) order.
    pub blobs: Vec<StoredBlob>,
}

/// Whether `token` is a release, scenario or fact key: an ASCII letter or
/// digit, then ASCII letters, digits, `.`, `_` and `-`. A token is never a
/// path segment such as `.` or `..`.
pub fn is_token(token: &str) -> bool {
    token
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphanumeric())
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Whether `partition` is a name the runtime accepts: 1 to 255 ASCII
/// letters, digits, `_` and `-`.
fn is_partition(partition: &str) -> bool {
    !partition.is_empty()
        && partition.len() <= 255
        && partition
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Whether `value` fits on one manifest line: printable ASCII and spaces.
fn is_value(value: &str) -> bool {
    value.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
}

/// The lowercase hex spelling of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// The bytes of a lowercase hex spelling, or `None` for any other text.
pub fn from_hex(text: &str) -> Option<Vec<u8>> {
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|&[high, low]| Some((digit(high)? << 4) | digit(low)?))
        .collect()
}

/// The SHA-256 digest of `bytes`, in lowercase hex.
fn digest(bytes: &[u8]) -> String {
    hex(Sha256::hash(&[bytes]).as_ref())
}

/// The file name of the blob at `index`.
fn blob_file(index: usize) -> String {
    format!("{index:04}.bin")
}

impl Fixture {
    /// A fixture of `blobs`, checked: the release, scenario and fact keys are
    /// tokens, the fact values fit on a line, there is at least one blob and
    /// at most [`MAX_BLOBS`], every partition is valid, and the blobs are in
    /// strictly increasing (partition, name) order.
    pub fn new(
        release: &str,
        scenario: &str,
        seed: u64,
        facts: BTreeMap<String, String>,
        blobs: Vec<StoredBlob>,
    ) -> Result<Self, Error> {
        let fixture = Self {
            release: release.to_string(),
            scenario: scenario.to_string(),
            seed,
            facts,
            blobs,
        };
        fixture.check()?;
        Ok(fixture)
    }

    fn check(&self) -> Result<(), Error> {
        if !is_token(&self.release) {
            return Err(Error::Invalid(format!("release {:?}", self.release)));
        }
        if !is_token(&self.scenario) {
            return Err(Error::Invalid(format!("scenario {:?}", self.scenario)));
        }
        for (key, value) in &self.facts {
            if !is_token(key) || !is_value(value) {
                return Err(Error::Invalid(format!("fact {key:?}={value:?}")));
            }
        }
        if self.blobs.is_empty() {
            return Err(Error::Invalid("no blob".to_string()));
        }
        if self.blobs.len() > MAX_BLOBS {
            return Err(Error::Invalid(format!("{} blobs", self.blobs.len())));
        }
        for blob in &self.blobs {
            if !is_partition(&blob.partition) || blob.name.is_empty() || blob.name.len() > 127 {
                return Err(Error::Invalid(format!(
                    "blob {}/{}",
                    blob.partition,
                    hex(&blob.name)
                )));
            }
        }
        for pair in self.blobs.windows(2) {
            if (&pair[0].partition, &pair[0].name) >= (&pair[1].partition, &pair[1].name) {
                return Err(Error::Invalid(format!(
                    "blob {}/{} out of order",
                    pair[1].partition,
                    hex(&pair[1].name)
                )));
            }
        }
        Ok(())
    }

    /// The fact recorded under `key`.
    pub fn fact(&self, key: &str) -> Result<&str, Error> {
        self.facts
            .get(key)
            .map(String::as_str)
            .ok_or_else(|| Error::Invalid(format!("no fact {key}")))
    }

    /// The partitions the fixture holds blobs of.
    pub fn partitions(&self) -> BTreeSet<&str> {
        self.blobs
            .iter()
            .map(|blob| blob.partition.as_str())
            .collect()
    }

    /// The text of the fixture's manifest.
    pub fn manifest(&self) -> String {
        let mut text = format!(
            "schema_version={SCHEMA_VERSION}\nrelease={}\nscenario={}\nseed={}\n",
            self.release, self.scenario, self.seed
        );
        for (key, value) in &self.facts {
            text.push_str(&format!("fact.{key}={value}\n"));
        }
        for (index, blob) in self.blobs.iter().enumerate() {
            text.push_str(&format!(
                "blob={} partition={} name={} version={} len={} sha256={}\n",
                blob_file(index),
                blob.partition,
                hex(&blob.name),
                blob.version,
                blob.bytes.len(),
                digest(&blob.bytes),
            ));
        }
        text
    }

    /// Parses a manifest, reading each blob's bytes by its file name with
    /// `read_blob` and checking their length and digest. A blob line past
    /// [`MAX_BLOBS`] fails before its bytes are read.
    pub fn from_manifest(
        text: &str,
        mut read_blob: impl FnMut(&str) -> Result<Vec<u8>, Error>,
    ) -> Result<Self, Error> {
        let malformed = |line: usize, reason: String| Error::Manifest { line, reason };
        let mut lines = text
            .lines()
            .enumerate()
            .map(|(index, line)| (index + 1, line));
        let mut field = |key: &str| {
            let (number, line) = lines
                .next()
                .ok_or_else(|| malformed(0, format!("missing {key}")))?;
            line.strip_prefix(key)
                .and_then(|rest| rest.strip_prefix('='))
                .map(|value| (number, value))
                .ok_or_else(|| malformed(number, format!("expected {key}=")))
        };
        let (number, schema) = field("schema_version")?;
        if schema != SCHEMA_VERSION.to_string() {
            return Err(malformed(number, format!("schema version {schema}")));
        }
        let (_, release) = field("release")?;
        let (_, scenario) = field("scenario")?;
        let (number, seed) = field("seed")?;
        let seed = seed
            .parse()
            .map_err(|_| malformed(number, format!("seed {seed}")))?;

        let mut facts = BTreeMap::new();
        let mut blobs = Vec::new();
        for (number, line) in text.lines().enumerate().skip(4) {
            let number = number + 1;
            if let Some(fact) = line.strip_prefix("fact.") {
                if !blobs.is_empty() {
                    return Err(malformed(number, "fact after a blob".to_string()));
                }
                let (key, value) = fact
                    .split_once('=')
                    .ok_or_else(|| malformed(number, "fact without =".to_string()))?;
                if facts.insert(key.to_string(), value.to_string()).is_some() {
                    return Err(malformed(number, format!("repeated fact {key}")));
                }
                continue;
            }
            if blobs.len() == MAX_BLOBS {
                return Err(malformed(number, format!("more than {MAX_BLOBS} blobs")));
            }
            let mut tokens = line.split(' ');
            let mut token = |key: &str| {
                tokens
                    .next()
                    .and_then(|token| token.strip_prefix(key))
                    .and_then(|rest| rest.strip_prefix('='))
                    .ok_or_else(|| malformed(number, format!("expected {key}=")))
            };
            let file = token("blob")?;
            let partition = token("partition")?;
            let name = token("name")?;
            let version = token("version")?;
            let len = token("len")?;
            let sha256 = token("sha256")?;
            if tokens.next().is_some() {
                return Err(malformed(number, "trailing token".to_string()));
            }
            if file != blob_file(blobs.len()) {
                return Err(malformed(number, format!("blob file {file}")));
            }
            let name = from_hex(name).ok_or_else(|| malformed(number, format!("name {name}")))?;
            let version = version
                .parse()
                .map_err(|_| malformed(number, format!("version {version}")))?;
            let len: usize = len
                .parse()
                .map_err(|_| malformed(number, format!("len {len}")))?;
            let bytes = read_blob(file)?;
            if bytes.len() != len {
                return Err(Error::Blob {
                    file: file.to_string(),
                    reason: format!("{} bytes, manifest says {len}", bytes.len()),
                });
            }
            let actual = digest(&bytes);
            if actual != sha256 {
                return Err(Error::Blob {
                    file: file.to_string(),
                    reason: format!("sha256 {actual}, manifest says {sha256}"),
                });
            }
            blobs.push(StoredBlob {
                partition: partition.to_string(),
                name,
                version,
                bytes,
            });
        }
        Self::new(release, scenario, seed, facts, blobs)
    }

    /// Writes the fixture into `dir`, which must not exist yet. Fails
    /// without writing when the fixture is not one [`Self::new`] accepts.
    pub fn write(&self, dir: &Path) -> Result<(), Error> {
        let io = |path: &Path| {
            let path = path.to_path_buf();
            move |source| Error::Io { path, source }
        };
        self.check()?;
        if dir.exists() {
            return Err(Error::Io {
                path: dir.to_path_buf(),
                source: io::Error::from(io::ErrorKind::AlreadyExists),
            });
        }
        let blobs = dir.join(BLOBS);
        fs::create_dir_all(&blobs).map_err(io(&blobs))?;
        for (index, blob) in self.blobs.iter().enumerate() {
            let path = blobs.join(blob_file(index));
            fs::write(&path, &blob.bytes).map_err(io(&path))?;
        }
        let path = dir.join(MANIFEST);
        fs::write(&path, self.manifest()).map_err(io(&path))
    }

    /// Reads the fixture in `dir` and checks every blob against its
    /// manifest line.
    pub fn read(dir: &Path) -> Result<Self, Error> {
        let path = dir.join(MANIFEST);
        let text = fs::read_to_string(&path).map_err(|source| Error::Io { path, source })?;
        let blobs = dir.join(BLOBS);
        Self::from_manifest(&text, |file| {
            let path = blobs.join(file);
            fs::read(&path).map_err(|source| Error::Io { path, source })
        })
    }
}

/// Reads every fixture of `scenario` under `root`, one per release
/// directory that holds a `<scenario>` entry, in release-name order. Each
/// fixture's manifest must name the release and the scenario of its
/// directory.
///
/// Fails when no release holds the scenario, or when a fixture fails to
/// read, including a `<scenario>` entry without a manifest.
pub fn load_releases(root: &Path, scenario: &str) -> Result<Vec<Fixture>, Error> {
    let entries = fs::read_dir(root).map_err(|source| Error::Io {
        path: root.to_path_buf(),
        source,
    })?;
    let mut releases = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| Error::Io {
            path: root.to_path_buf(),
            source,
        })?;
        let dir = entry.path().join(scenario);
        if dir.exists() {
            releases.push((entry.file_name(), dir));
        }
    }
    if releases.is_empty() {
        return Err(Error::Missing {
            root: root.to_path_buf(),
            scenario: scenario.to_string(),
        });
    }
    releases.sort();
    releases
        .into_iter()
        .map(|(release, dir)| {
            let fixture = Fixture::read(&dir)?;
            if Some(fixture.release.as_str()) != release.to_str() || fixture.scenario != scenario {
                return Err(Error::Invalid(format!(
                    "{} names release {} and scenario {}",
                    dir.display(),
                    fixture.release,
                    fixture.scenario
                )));
            }
            Ok(fixture)
        })
        .collect()
}

/// Every blob of `partitions` in `storage`, in (partition, name) order. A
/// partition that does not exist holds no blob.
///
/// While the runtime reports a blob as open, the read yields to the executor
/// and tries again, at most [`RELEASE_PASSES`] times, so a caller can read
/// right after it aborted and awaited the blob's owner.
pub async fn snapshot<S: Storage>(
    storage: &S,
    partitions: &[String],
) -> Result<Vec<StoredBlob>, Error> {
    let partitions: BTreeSet<&String> = partitions.iter().collect();
    let mut blobs = Vec::new();
    for partition in partitions {
        let failed = |source| Error::Storage {
            partition: partition.clone(),
            source,
        };
        let mut names = match storage.scan(partition).await {
            Ok(names) => names,
            Err(RuntimeError::PartitionMissing(_)) => continue,
            Err(source) => return Err(failed(source)),
        };
        names.sort();
        for name in names {
            let mut passes = 0;
            let (blob, len, version) = loop {
                match storage
                    .open_versioned(
                        partition,
                        &name,
                        BlobVersion::new(0)..=BlobVersion::new(u16::MAX),
                    )
                    .await
                {
                    Err(RuntimeError::BlobAlreadyOpen(..)) if passes < RELEASE_PASSES => {
                        passes += 1;
                        reschedule().await;
                    }
                    opened => break opened.map_err(failed)?,
                }
            };
            let len = usize::try_from(len).map_err(|_| Error::Invalid(format!("{len} bytes")))?;
            let bytes = if len == 0 {
                Vec::new()
            } else {
                blob.read_at(0, len, ReadOptions::DONT_CACHE)
                    .await
                    .map_err(failed)?
                    .coalesce()
                    .as_ref()
                    .to_vec()
            };
            blobs.push(StoredBlob {
                partition: partition.clone(),
                name,
                version: version.get(),
                bytes,
            });
        }
    }
    Ok(blobs)
}

/// Writes `blobs` into `storage`, each with its contents version, and syncs
/// each one. Every blob must be new: one that already holds bytes fails the
/// restore.
pub async fn restore<S: Storage>(storage: &S, blobs: &[StoredBlob]) -> Result<(), Error> {
    for blob in blobs {
        let failed = |source| Error::Storage {
            partition: blob.partition.clone(),
            source,
        };
        let version = BlobVersion::new(blob.version);
        let (handle, len, _) = storage
            .open_versioned(&blob.partition, &blob.name, version..=version)
            .await
            .map_err(failed)?;
        if len != 0 {
            return Err(Error::Invalid(format!(
                "blob {}/{} already holds {len} bytes",
                blob.partition,
                hex(&blob.name)
            )));
        }
        if !blob.bytes.is_empty() {
            handle
                .write_at(0, blob.bytes.clone(), WriteOptions::default())
                .await
                .map_err(failed)?;
        }
        handle.sync().await.map_err(failed)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{Runner as _, deterministic};

    fn blob(partition: &str, name: &[u8], version: u16, bytes: &[u8]) -> StoredBlob {
        StoredBlob {
            partition: partition.to_string(),
            name: name.to_vec(),
            version,
            bytes: bytes.to_vec(),
        }
    }

    fn fixture(release: &str) -> Fixture {
        Fixture::new(
            release,
            "scenario_a",
            7,
            BTreeMap::from([
                ("node.0.height".to_string(), "12".to_string()),
                ("node.0.root".to_string(), "ab cd=ef".to_string()),
            ]),
            vec![
                blob("p-a", &[0, 0, 0, 1], 0, b"first"),
                blob("p-a", &[0, 0, 0, 2], 3, b""),
                blob("p_b", &[9], 0, &[0xff; 300]),
            ],
        )
        .unwrap()
    }

    /// The blob files of `fixture`, by name, as `write` lays them out.
    fn files(fixture: &Fixture) -> BTreeMap<String, Vec<u8>> {
        fixture
            .blobs
            .iter()
            .enumerate()
            .map(|(index, blob)| (blob_file(index), blob.bytes.clone()))
            .collect()
    }

    fn parse(manifest: &str, files: &BTreeMap<String, Vec<u8>>) -> Result<Fixture, Error> {
        Fixture::from_manifest(manifest, |file| {
            files.get(file).cloned().ok_or_else(|| Error::Blob {
                file: file.to_string(),
                reason: "missing".to_string(),
            })
        })
    }

    #[test]
    fn hex_round_trips_and_rejects_other_spellings() {
        let bytes = [0x00, 0x01, 0x9a, 0xff];
        assert_eq!(hex(&bytes), "00019aff");
        assert_eq!(from_hex("00019aff").unwrap(), bytes);
        for invalid in ["0", "0g", "AB", "0x00", "00 01"] {
            assert_eq!(from_hex(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn a_manifest_round_trips_every_field_blob_and_fact() {
        let fixture = fixture("v1.2.3");
        let parsed = parse(&fixture.manifest(), &files(&fixture)).unwrap();
        assert_eq!(parsed, fixture);
    }

    /// A manifest with one blob line past the bound fails on that line,
    /// having read only the blobs within the bound.
    #[test]
    fn a_blob_past_the_bound_fails_before_its_bytes_are_read() {
        let empty = digest(&[]);
        let mut manifest =
            format!("schema_version={SCHEMA_VERSION}\nrelease=v1\nscenario=scenario_a\nseed=0\n");
        for index in 0..=MAX_BLOBS {
            manifest.push_str(&format!(
                "blob={} partition=p name={index:08x} version=0 len=0 sha256={empty}\n",
                blob_file(index)
            ));
        }
        let mut reads = 0;
        let error = Fixture::from_manifest(&manifest, |_| {
            reads += 1;
            Ok(Vec::new())
        })
        .unwrap_err();
        assert!(
            matches!(&error, Error::Manifest { line, .. } if *line == MAX_BLOBS + 5),
            "{error}"
        );
        assert_eq!(reads, MAX_BLOBS);
    }

    #[test]
    fn a_changed_blob_byte_fails_its_digest() {
        let fixture = fixture("v1.2.3");
        let mut files = files(&fixture);
        files.get_mut("0002.bin").unwrap()[17] ^= 1;
        let error = parse(&fixture.manifest(), &files).unwrap_err();
        assert!(
            matches!(&error, Error::Blob { file, reason } if file == "0002.bin" && reason.starts_with("sha256")),
            "{error}"
        );
    }

    #[test]
    fn a_blob_of_another_length_fails_to_load() {
        let fixture = fixture("v1.2.3");
        let mut files = files(&fixture);
        files.get_mut("0000.bin").unwrap().push(0);
        let error = parse(&fixture.manifest(), &files).unwrap_err();
        assert!(
            matches!(&error, Error::Blob { file, .. } if file == "0000.bin"),
            "{error}"
        );
    }

    #[test]
    fn a_missing_or_empty_release_is_rejected() {
        let fixture = fixture("v1.2.3");
        let files = files(&fixture);
        let manifest = fixture.manifest();
        let empty = manifest.replace("release=v1.2.3\n", "release=\n");
        assert!(matches!(parse(&empty, &files), Err(Error::Invalid(_))));
        let missing = manifest.replace("release=v1.2.3\n", "");
        assert!(matches!(
            parse(&missing, &files),
            Err(Error::Manifest { line: 2, .. })
        ));
        assert!(matches!(
            Fixture::new("", "scenario_a", 0, BTreeMap::new(), fixture.blobs.clone()),
            Err(Error::Invalid(_))
        ));
    }

    #[test]
    fn a_manifest_of_another_schema_is_rejected() {
        let fixture = fixture("v1.2.3");
        let manifest = fixture
            .manifest()
            .replace("schema_version=1\n", "schema_version=2\n");
        assert!(matches!(
            parse(&manifest, &files(&fixture)),
            Err(Error::Manifest { line: 1, .. })
        ));
    }

    #[test]
    fn a_fixture_needs_ordered_blobs_and_at_least_one() {
        assert!(matches!(
            Fixture::new("v1", "s", 0, BTreeMap::new(), Vec::new()),
            Err(Error::Invalid(_))
        ));
        let unordered = vec![blob("p", &[2], 0, b"x"), blob("p", &[1], 0, b"y")];
        assert!(matches!(
            Fixture::new("v1", "s", 0, BTreeMap::new(), unordered),
            Err(Error::Invalid(_))
        ));
        let repeated = vec![blob("p", &[1], 0, b"x"), blob("p", &[1], 0, b"y")];
        assert!(matches!(
            Fixture::new("v1", "s", 0, BTreeMap::new(), repeated),
            Err(Error::Invalid(_))
        ));
        let invalid = vec![blob("p/q", &[1], 0, b"x")];
        assert!(matches!(
            Fixture::new("v1", "s", 0, BTreeMap::new(), invalid),
            Err(Error::Invalid(_))
        ));
    }

    #[test]
    fn a_fixture_round_trips_through_its_directory() {
        let root = tempfile::tempdir().unwrap();
        let fixture = fixture("v1.2.3");
        let dir = root.path().join("v1.2.3").join("scenario_a");
        fixture.write(&dir).unwrap();
        assert_eq!(Fixture::read(&dir).unwrap(), fixture);
        assert!(matches!(fixture.write(&dir), Err(Error::Io { .. })));
    }

    #[test]
    fn releases_load_in_name_order_and_an_empty_root_fails() {
        let root = tempfile::tempdir().unwrap();
        assert!(matches!(
            load_releases(root.path(), "scenario_a"),
            Err(Error::Missing { .. })
        ));
        for release in ["v2.0.0", "v1.0.0", "v1.10.0"] {
            fixture(release)
                .write(&root.path().join(release).join("scenario_a"))
                .unwrap();
        }
        fs::create_dir_all(root.path().join("v3.0.0").join("scenario_b")).unwrap();
        let releases: Vec<String> = load_releases(root.path(), "scenario_a")
            .unwrap()
            .into_iter()
            .map(|fixture| fixture.release)
            .collect();
        assert_eq!(releases, ["v1.0.0", "v1.10.0", "v2.0.0"]);
        assert!(matches!(
            load_releases(root.path(), "scenario_c"),
            Err(Error::Missing { .. })
        ));
    }

    #[test]
    fn a_release_whose_scenario_has_no_manifest_fails_to_load() {
        let root = tempfile::tempdir().unwrap();
        fixture("v1.0.0")
            .write(&root.path().join("v1.0.0").join("scenario_a"))
            .unwrap();
        fs::create_dir_all(root.path().join("v2.0.0").join("scenario_a")).unwrap();
        let error = load_releases(root.path(), "scenario_a").unwrap_err();
        assert!(
            matches!(&error, Error::Io { path, .. } if path.ends_with("v2.0.0/scenario_a/manifest.txt")),
            "{error}"
        );
    }

    #[test]
    fn a_dot_segment_is_no_release_scenario_or_fact_key() {
        let blobs = fixture("v1").blobs;
        for token in [".", "..", ".hidden", "-v1", "_v1"] {
            assert!(!is_token(token), "{token}");
            assert!(matches!(
                Fixture::new(token, "s", 0, BTreeMap::new(), blobs.clone()),
                Err(Error::Invalid(_))
            ));
            assert!(matches!(
                Fixture::new("v1", token, 0, BTreeMap::new(), blobs.clone()),
                Err(Error::Invalid(_))
            ));
        }
        for token in ["v1", "1.2", "a..b", "node.0.key"] {
            assert!(is_token(token), "{token}");
        }
    }

    #[test]
    fn an_invalid_fixture_is_not_written() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("written");
        let mut dotted = fixture("v1.2.3");
        dotted.release = "..".to_string();
        assert!(matches!(dotted.write(&dir), Err(Error::Invalid(_))));
        assert!(!dir.exists());
        let mut multiline = fixture("v1.2.3");
        multiline
            .facts
            .insert("node.0.note".to_string(), "two\nlines".to_string());
        assert!(matches!(multiline.write(&dir), Err(Error::Invalid(_))));
        assert!(!dir.exists());
    }

    #[test]
    fn a_fixture_in_the_directory_of_another_release_fails_to_load() {
        let root = tempfile::tempdir().unwrap();
        fixture("v1.0.0")
            .write(&root.path().join("v2.0.0").join("scenario_a"))
            .unwrap();
        assert!(matches!(
            load_releases(root.path(), "scenario_a"),
            Err(Error::Invalid(_))
        ));
    }

    #[test]
    fn a_snapshot_restores_every_blob_with_its_version() {
        let blobs = fixture("v1").blobs;
        let partitions = vec!["p_b".to_string(), "p-a".to_string(), "missing".to_string()];
        let taken = deterministic::Runner::default().start(|context| {
            let blobs = blobs.clone();
            async move {
                restore(&context, &blobs).await.unwrap();
                snapshot(&context, &partitions).await.unwrap()
            }
        });
        assert_eq!(taken, blobs);
    }

    #[test]
    fn a_restore_over_a_blob_that_holds_bytes_fails() {
        let blobs = fixture("v1").blobs;
        deterministic::Runner::default().start(|context| async move {
            restore(&context, &blobs).await.unwrap();
            assert!(matches!(
                restore(&context, &blobs[..1]).await,
                Err(Error::Invalid(_))
            ));
        });
    }

    #[test]
    fn a_snapshot_keeps_only_what_a_sync_covered_under_call_order() {
        let config = deterministic::Config::new().with_storage_fault_config(
            commonware_runtime::deterministic::FaultConfig::in_call_order(),
        );
        let taken = deterministic::Runner::new(config).start(|context| async move {
            let (blob, _) = context.open("p", b"a").await.unwrap();
            blob.write_at(0, b"synced".to_vec(), WriteOptions::default())
                .await
                .unwrap();
            blob.sync().await.unwrap();
            blob.write_at(6, b"unsynced".to_vec(), WriteOptions::default())
                .await
                .unwrap();
            drop(blob);
            snapshot(&context, &["p".to_string()]).await.unwrap()
        });
        assert_eq!(taken, vec![blob("p", b"a", 0, b"synced")]);
    }
}
