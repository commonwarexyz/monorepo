//! Durable aggregation certificate journal.

use super::{
    scheme,
    types::{Certificate, RecoveryNamespace, Scope},
};
use crate::types::{Epoch, Height};
use bytes::BufMut;
use commonware_codec::{Buf, Encode, EncodeSize, Error as CodecError, Read, ReadExt, Write};
use commonware_cryptography::{
    Digest, Hasher, Sha256, certificate::Scheme as CertificateScheme,
    sha256::Digest as Sha256Digest,
};
use commonware_parallel::Strategy;
use commonware_runtime::{Metrics, ReadOptions, Storage, buffer::paged::CacheRef};
use commonware_storage::journal::{
    Error as StorageError,
    segmented::variable::{Config as StorageConfig, Journal as StorageJournal},
};
use commonware_utils::futures::rebind;
use rand_core::CryptoRng;
use std::num::{NonZeroU64, NonZeroUsize};

const VERSION: u8 = 1;
const COMMITTEE_DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_AGGREGATION_JOURNAL_COMMITTEE_V1";

/// Scope and identity durably bound to an aggregation journal.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Identity {
    namespace: RecoveryNamespace,
    committee: Sha256Digest,
    scope: Scope,
}

impl Identity {
    fn new<S: scheme::Scheme<D>, D: Digest>(scheme: &S, config: &JournalConfig) -> Self {
        let participants = scheme.participants().encode();
        Self {
            namespace: scheme.recovery_namespace(),
            committee: Sha256::hash(&[COMMITTEE_DOMAIN, participants.as_ref()]),
            scope: config.scope,
        }
    }
}

// The scope is written as its flattened epoch, first, and last fields.
impl Write for Identity {
    fn write(&self, writer: &mut impl BufMut) {
        self.namespace.write(writer);
        self.committee.write(writer);
        self.scope.epoch().write(writer);
        self.scope.first().write(writer);
        self.scope.last().write(writer);
    }
}

impl Read for Identity {
    type Cfg = ();

    fn read_cfg(reader: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let namespace = RecoveryNamespace::read(reader)?;
        let committee = Sha256Digest::read(reader)?;
        let epoch = Epoch::read(reader)?;
        let first = Height::read(reader)?;
        let last = Height::read(reader)?;
        let scope = Scope::new(epoch, first, last)
            .ok_or(CodecError::Invalid("aggregation::Identity", "empty range"))?;
        Ok(Self {
            namespace,
            committee,
            scope,
        })
    }
}

impl EncodeSize for Identity {
    fn encode_size(&self) -> usize {
        self.namespace.encode_size()
            + self.committee.encode_size()
            + self.scope.epoch().encode_size()
            + self.scope.first().encode_size()
            + self.scope.last().encode_size()
    }
}

/// Storage and scope configuration for an aggregation journal.
#[derive(Clone)]
pub(crate) struct JournalConfig {
    /// Storage partition.
    pub partition: String,
    /// Epoch and inclusive range represented by the journal.
    pub scope: Scope,
    /// Write-buffer size.
    pub write_buffer: NonZeroUsize,
    /// Replay-buffer size.
    pub replay_buffer: NonZeroUsize,
    /// Number of positions assigned to each journal section.
    pub positions_per_section: NonZeroU64,
    /// Compression level.
    pub compression: Option<u8>,
    /// Page cache.
    pub page_cache: CacheRef,
}

/// Errors returned when opening or writing an aggregation journal.
#[derive(Debug, thiserror::Error)]
pub(crate) enum JournalError {
    /// The journal storage operation failed.
    #[error("aggregation journal storage error: {0}")]
    Storage(#[from] StorageError),
    /// The journal does not begin with an identity header.
    #[error("aggregation journal header missing")]
    MissingHeader,
    /// The journal contains more than one identity header.
    #[error("duplicate aggregation journal header")]
    DuplicateHeader,
    /// The format version differs.
    #[error("aggregation journal version mismatch")]
    VersionMismatch,
    /// The namespace, committee, epoch, or range differs.
    #[error("aggregation journal identity mismatch")]
    IdentityMismatch,
    /// A certificate does not belong to the configured scope or fails verification.
    #[error("aggregation journal certificate verification failed")]
    InvalidCertificate,
}

#[derive(Clone, Debug)]
enum Record<S: CertificateScheme, D: Digest> {
    Header(u8, Identity),
    Certificate(Certificate<S, D>),
}

impl<S: CertificateScheme, D: Digest> Write for Record<S, D> {
    fn write(&self, writer: &mut impl BufMut) {
        match self {
            Self::Header(version, identity) => {
                0u8.write(writer);
                version.write(writer);
                identity.write(writer);
            }
            Self::Certificate(certificate) => {
                1u8.write(writer);
                certificate.write(writer);
            }
        }
    }
}

impl<S: CertificateScheme, D: Digest> Read for Record<S, D> {
    type Cfg = <S::Certificate as Read>::Cfg;

    fn read_cfg(reader: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, CodecError> {
        match u8::read(reader)? {
            0 => Ok(Self::Header(u8::read(reader)?, Identity::read(reader)?)),
            1 => Ok(Self::Certificate(Certificate::read_cfg(reader, cfg)?)),
            tag => Err(CodecError::InvalidEnum(tag)),
        }
    }
}

impl<S: CertificateScheme, D: Digest> EncodeSize for Record<S, D> {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Header(version, identity) => version.encode_size() + identity.encode_size(),
            Self::Certificate(value) => value.encode_size(),
        }
    }
}

/// Identity-checked journal of aggregation certificates.
pub(crate) struct Journal<E, S, D>
where
    E: Storage + Metrics,
    S: CertificateScheme,
    D: Digest,
{
    inner: Option<StorageJournal<E, Record<S, D>>>,
    positions_per_section: NonZeroU64,
    restarted: bool,
}

impl<E, S, D> Journal<E, S, D>
where
    E: Storage + Metrics,
    S: scheme::Scheme<D>,
    D: Digest,
{
    /// Opens a journal, returning its fully verified, durable certificates.
    ///
    /// An empty partition is initialized with the identity derived from `scheme` and `config`,
    /// then synced before return. An existing partition with a different identity is rejected.
    pub async fn init<R, T>(
        context: E,
        config: JournalConfig,
        verifier: &mut R,
        scheme: &S,
        strategy: &T,
    ) -> Result<(Self, Vec<Certificate<S, D>>), JournalError>
    where
        R: CryptoRng,
        T: Strategy,
    {
        let identity = Identity::new(scheme, &config);
        let storage_config = StorageConfig {
            partition: config.partition,
            compression: config.compression,
            codec_config: scheme.certificate_codec_config(),
            page_cache: config.page_cache,
            write_buffer: config.write_buffer,
            replay_buffer: config.replay_buffer,
        };
        let mut replay =
            StorageJournal::init(context, storage_config, ReadOptions::DONT_CACHE).await?;
        let mut header = false;
        let mut restarted = false;
        let mut certificates = Vec::new();
        while let Some(record) = replay.next().await {
            let (_, _, _, record) = record?;
            restarted = true;
            match (header, record) {
                (false, Record::Header(version, stored)) => {
                    if version != VERSION {
                        return Err(JournalError::VersionMismatch);
                    }
                    if stored != identity {
                        return Err(JournalError::IdentityMismatch);
                    }
                    header = true;
                }
                (false, Record::Certificate(_)) => return Err(JournalError::MissingHeader),
                (true, Record::Header(..)) => return Err(JournalError::DuplicateHeader),
                (true, Record::Certificate(certificate)) => {
                    if !certificate.verify_for(verifier, scheme, identity.scope, strategy) {
                        return Err(JournalError::InvalidCertificate);
                    }
                    certificates.push(certificate);
                }
            }
        }
        let mut journal = replay.finish()?;
        // A crash during initialization can leave an empty section without a durable header.
        if !restarted {
            let (next, _, _) = journal
                .append(0, &Record::Header(VERSION, identity))
                .await?;
            journal = next;
        }
        let journal = journal.sync_all().await?;
        Ok((
            Self {
                inner: Some(journal),
                positions_per_section: config.positions_per_section,
                restarted,
            },
            certificates,
        ))
    }

    pub const fn restarted(&self) -> bool {
        self.restarted
    }

    pub async fn append(&mut self, certificate: Certificate<S, D>) -> Result<(), JournalError> {
        let section = certificate.item.position.get() / self.positions_per_section;
        let record = Record::Certificate(certificate);
        rebind(&mut self.inner, |journal| journal.append(section, &record)).await?;
        rebind(&mut self.inner, |journal| journal.sync(section)).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aggregation::{
        scheme::ed25519,
        types::{Ack, Item},
    };
    use commonware_codec::DecodeExt as _;
    use commonware_cryptography::{
        certificate::{Roster as _, UnboundedCodec, Verifier, mocks::Fixture},
        ed25519::PublicKey,
    };
    use commonware_macros::test_traced;
    use commonware_parallel::Sequential;
    use commonware_runtime::{
        Blob as _, Runner as _, Supervisor as _, WriteOptions, deterministic,
        mocks::SyncFaultContext,
    };
    use commonware_utils::{NZU16, NZUsize, TestRng, non_empty, ordered::Quorum as _, probability};

    const NAMESPACE: &[u8] = b"aggregation journal test";
    const EPOCH: Epoch = Epoch::new(3);
    const FIRST: Height = Height::new(10);
    const LAST: Height = Height::new(12);

    fn scope(epoch: Epoch, first: Height, last: Height) -> Scope {
        Scope::new(epoch, first, last).unwrap()
    }

    fn config(_context: &deterministic::Context, partition: &str) -> JournalConfig {
        JournalConfig {
            partition: partition.into(),
            scope: scope(EPOCH, FIRST, LAST),
            write_buffer: NZUsize!(4096),
            replay_buffer: NZUsize!(4096),
            positions_per_section: NonZeroU64::new(2).unwrap(),
            compression: None,
            page_cache: CacheRef::new(NZU16!(1024), NZUsize!(10)),
        }
    }

    fn certificate(
        fixture: &Fixture<ed25519::Scheme<PublicKey>>,
        position: Height,
    ) -> Certificate<ed25519::Scheme<PublicKey>, Sha256Digest> {
        let item = Item {
            epoch: EPOCH,
            position,
            digest: Sha256::hash(&[&position.get().to_be_bytes()]),
        };
        let quorum = fixture.schemes[0]
            .participants()
            .quorum::<<ed25519::Scheme<PublicKey> as Verifier>::Faults>();
        let quorum = usize::try_from(quorum).unwrap();
        let acks: Vec<_> = fixture.schemes[..quorum]
            .iter()
            .map(|scheme| Ack::sign(scheme, item.clone()).unwrap())
            .collect();
        Certificate::from_acks(&fixture.schemes[0], non_empty![@acks.iter()], &Sequential).unwrap()
    }

    async fn open(
        context: &mut deterministic::Context,
        config: JournalConfig,
        scheme: &ed25519::Scheme<PublicKey>,
    ) -> Result<
        (
            Journal<deterministic::Context, ed25519::Scheme<PublicKey>, Sha256Digest>,
            Vec<Certificate<ed25519::Scheme<PublicKey>, Sha256Digest>>,
        ),
        JournalError,
    > {
        let journal_context = context.child("journal");
        Journal::init(journal_context, config, context, scheme, &Sequential).await
    }

    async fn write_raw(
        context: &deterministic::Context,
        config: &JournalConfig,
        records: &[Record<ed25519::Scheme<PublicKey>, Sha256Digest>],
    ) {
        let storage_config = StorageConfig {
            partition: config.partition.clone(),
            compression: config.compression,
            codec_config:
                <ed25519::Scheme<PublicKey> as UnboundedCodec>::certificate_codec_config_unbounded(),
            page_cache: config.page_cache.clone(),
            write_buffer: config.write_buffer,
            replay_buffer: config.replay_buffer,
        };
        let mut replay =
            StorageJournal::<_, Record<ed25519::Scheme<PublicKey>, Sha256Digest>>::init(
                context.child("raw"),
                storage_config,
                ReadOptions::DONT_CACHE,
            )
            .await
            .unwrap();
        assert!(replay.next().await.is_none());
        let mut journal = replay.finish().unwrap();
        for record in records {
            let (next, _, _) = journal.append(0, record).await.unwrap();
            journal = next;
        }
        journal.sync_all().await.unwrap();
    }

    #[test]
    fn test_record_rejects_unknown_tags() {
        let cfg =
            <ed25519::Scheme<PublicKey> as UnboundedCodec>::certificate_codec_config_unbounded();
        for tag in [2u8, u8::MAX] {
            let mut reader = tag.encode();
            assert!(matches!(
                Record::<ed25519::Scheme<PublicKey>, Sha256Digest>::read_cfg(&mut reader, &cfg),
                Err(CodecError::InvalidEnum(actual)) if actual == tag
            ));
        }
    }

    #[test]
    fn test_identity_flattens_scope() {
        let mut rng = commonware_utils::test_rng();
        let fixture = ed25519::fixture(&mut rng, NAMESPACE, 4);
        let config = JournalConfig {
            partition: "unused".into(),
            write_buffer: NZUsize!(4096),
            replay_buffer: NZUsize!(4096),
            positions_per_section: NonZeroU64::new(2).unwrap(),
            compression: None,
            page_cache: CacheRef::new(NZU16!(1024), NZUsize!(10)),
            scope: scope(EPOCH, FIRST, LAST),
        };
        let identity = Identity::new::<_, Sha256Digest>(&fixture.schemes[0], &config);

        // The header layout is the namespace, committee, epoch, first, and last.
        let mut expected = Vec::new();
        identity.namespace.write(&mut expected);
        identity.committee.write(&mut expected);
        EPOCH.write(&mut expected);
        FIRST.write(&mut expected);
        LAST.write(&mut expected);
        let encoded = identity.encode();
        assert_eq!(encoded.as_ref(), expected.as_slice());
        assert_eq!(identity.encode_size(), expected.len());
        assert_eq!(Identity::decode(encoded).unwrap(), identity);

        // A header with an empty range does not decode.
        let mut empty = Vec::new();
        identity.namespace.write(&mut empty);
        identity.committee.write(&mut empty);
        EPOCH.write(&mut empty);
        LAST.write(&mut empty);
        FIRST.write(&mut empty);
        assert!(matches!(
            Identity::decode(bytes::Bytes::from(empty)),
            Err(CodecError::Invalid(_, _))
        ));
    }

    #[test_traced]
    fn test_replays_verified_certificates() {
        deterministic::Runner::default().start(|mut context| async move {
            let fixture = ed25519::fixture(&mut context, NAMESPACE, 4);
            let scheme = &fixture.schemes[0];
            let config = config(&context, "replay");

            let (mut journal, certificates) =
                open(&mut context, config.clone(), scheme).await.unwrap();
            assert!(!journal.restarted());
            assert!(certificates.is_empty());
            journal.append(certificate(&fixture, FIRST)).await.unwrap();
            journal.append(certificate(&fixture, LAST)).await.unwrap();
            drop(journal);

            let (journal, certificates) = open(&mut context, config, scheme).await.unwrap();
            assert!(journal.restarted());
            let positions: Vec<_> = certificates
                .iter()
                .map(|certificate| certificate.item.position)
                .collect();
            assert_eq!(positions, [FIRST, LAST]);
        });
    }

    #[test_traced]
    fn test_reopened_unsynced_certificates_require_sync() {
        let runtime_config = deterministic::Config::default().with_storage_fault_config(
            deterministic::FaultConfig::default().write(deterministic::WriteConfig {
                failure_rate: probability!(0.0),
                retention_rate: probability!(1.0),
                mode: deterministic::PartialWriteMode::Prefix,
            }),
        );
        let ((fixture, config), checkpoint) = deterministic::Runner::new(runtime_config)
            .start_and_recover(|mut context| async move {
                let fixture = ed25519::fixture(&mut context, NAMESPACE, 4);
                let scheme = &fixture.schemes[0];
                let mut config = config(&context, "source");
                let (mut journal, _) = open(&mut context, config.clone(), scheme).await.unwrap();
                for position in [FIRST, LAST] {
                    journal
                        .append(certificate(&fixture, position))
                        .await
                        .unwrap();
                }
                drop(journal);

                // Copy the complete sections without syncing them to simulate a crash before sync.
                config.partition = "unsynced".into();
                for name in context.scan("source").await.unwrap() {
                    let (source, len) = context.open("source", &name).await.unwrap();
                    let bytes = source
                        .read_at(0, len.try_into().unwrap(), ReadOptions::DONT_CACHE)
                        .await
                        .unwrap();
                    let (target, _) = context.open(&config.partition, &name).await.unwrap();
                    target
                        .write_at(0, bytes.freeze(), WriteOptions::default())
                        .await
                        .unwrap();
                }
                (fixture, config)
            });

        deterministic::Runner::from(checkpoint).start(|mut context| async move {
            let scheme = &fixture.schemes[0];
            let faulty = SyncFaultContext {
                inner: context.child("reopen"),
                fail_partition: config.partition.clone(),
            };
            let result = Journal::<_, _, Sha256Digest>::init(
                faulty,
                config,
                &mut context,
                scheme,
                &Sequential,
            )
            .await;
            if let Ok((_, certificates)) = &result {
                assert_eq!(certificates.len(), 2, "crash must retain the complete tail");
            }
            assert!(matches!(result, Err(JournalError::Storage(_))));
        });
    }

    #[test_traced]
    fn test_reopen_verifies_before_sync() {
        deterministic::Runner::default().start(|mut context| async move {
            let fixture = ed25519::fixture(&mut context, NAMESPACE, 4);
            let other = ed25519::fixture(&mut context, NAMESPACE, 4);
            let scheme = &fixture.schemes[0];
            for invalid_identity in [true, false] {
                let mut config = config(
                    &context,
                    if invalid_identity {
                        "identity_sync"
                    } else {
                        "certificate_sync"
                    },
                );
                let identity = Identity::new::<_, Sha256Digest>(scheme, &config);
                write_raw(
                    &context,
                    &config,
                    &[
                        Record::Header(VERSION, identity),
                        Record::Certificate(certificate(&other, FIRST)),
                    ],
                )
                .await;
                if invalid_identity {
                    config.scope = scope(EPOCH.next(), FIRST, LAST);
                }
                let faulty = SyncFaultContext {
                    inner: context.child("reopen"),
                    fail_partition: config.partition.clone(),
                };
                let result = Journal::<_, _, Sha256Digest>::init(
                    faulty,
                    config,
                    &mut context,
                    scheme,
                    &Sequential,
                )
                .await;
                if invalid_identity {
                    assert!(matches!(result, Err(JournalError::IdentityMismatch)));
                } else {
                    assert!(matches!(result, Err(JournalError::InvalidCertificate)));
                }
            }
        });
    }

    #[test_traced]
    fn test_recovers_interrupted_initialization() {
        deterministic::Runner::default().start(|mut context| async move {
            let fixture = ed25519::fixture(&mut context, NAMESPACE, 4);
            let scheme = &fixture.schemes[0];
            let config = config(&context, "interrupted");

            // Leave an existing section with no durable header.
            let (blob, _) = context
                .open(&config.partition, &0u64.to_be_bytes())
                .await
                .unwrap();
            blob.sync().await.unwrap();
            drop(blob);

            let (mut journal, certificates) =
                open(&mut context, config.clone(), scheme).await.unwrap();
            assert!(!journal.restarted());
            assert!(certificates.is_empty());
            journal.append(certificate(&fixture, FIRST)).await.unwrap();
            drop(journal);

            let (journal, certificates) = open(&mut context, config, scheme).await.unwrap();
            assert!(journal.restarted());
            assert_eq!(certificates.len(), 1);
        });
    }

    #[test_traced]
    fn test_rejects_identity_mismatch() {
        deterministic::Runner::default().start(|mut context| async move {
            let fixture = ed25519::fixture(&mut TestRng::new(7), NAMESPACE, 4);
            let other = ed25519::fixture(&mut context, NAMESPACE, 4);
            let scheme = &fixture.schemes[0];
            let config = config(&context, "identity");
            open(&mut context, config.clone(), scheme).await.unwrap();

            // Use the same participant names and signing keys under a different namespace.
            let renamespaced = ed25519::fixture(&mut TestRng::new(7), b"other namespace", 4);
            let schemes = [
                ("namespace", renamespaced.schemes[0].clone()),
                ("committee", other.schemes[0].clone()),
            ];
            for (name, scheme) in &schemes {
                let result = open(&mut context, config.clone(), scheme).await;
                assert!(
                    matches!(result, Err(JournalError::IdentityMismatch)),
                    "{name}"
                );
            }

            let mismatches = [
                (
                    "epoch",
                    JournalConfig {
                        scope: scope(EPOCH.next(), FIRST, LAST),
                        ..config.clone()
                    },
                ),
                (
                    "first",
                    JournalConfig {
                        scope: scope(EPOCH, FIRST.next(), LAST),
                        ..config.clone()
                    },
                ),
                (
                    "last",
                    JournalConfig {
                        scope: scope(EPOCH, FIRST, LAST.next()),
                        ..config.clone()
                    },
                ),
            ];
            for (name, mismatch) in mismatches {
                let result = open(&mut context, mismatch, scheme).await;
                assert!(
                    matches!(result, Err(JournalError::IdentityMismatch)),
                    "{name}"
                );
            }

            // Rejection must not modify the journal.
            open(&mut context, config, scheme).await.unwrap();
        });
    }

    #[test_traced]
    fn test_rejects_certificate_from_other_committee() {
        deterministic::Runner::default().start(|mut context| async move {
            let fixture = ed25519::fixture(&mut context, NAMESPACE, 4);
            let other = ed25519::fixture(&mut context, NAMESPACE, 4);
            let config = config(&context, "tampered");
            let (mut journal, _) = open(&mut context, config.clone(), &fixture.schemes[0])
                .await
                .unwrap();
            journal.append(certificate(&other, FIRST)).await.unwrap();
            drop(journal);

            let result = open(&mut context, config, &fixture.schemes[0]).await;
            assert!(matches!(result, Err(JournalError::InvalidCertificate)));
        });
    }

    #[test_traced]
    fn test_rejects_malformed_headers() {
        deterministic::Runner::default().start(|mut context| async move {
            let fixture = ed25519::fixture(&mut context, NAMESPACE, 4);
            let scheme = &fixture.schemes[0];
            let base = config(&context, "unused");
            let identity = Identity::new::<_, Sha256Digest>(scheme, &base);
            let header = |version| Record::Header(version, identity.clone());
            let cases = [
                (
                    "missing",
                    vec![Record::Certificate(certificate(&fixture, FIRST))],
                    JournalError::MissingHeader,
                ),
                (
                    "duplicate",
                    vec![header(VERSION), header(VERSION)],
                    JournalError::DuplicateHeader,
                ),
                (
                    "version",
                    vec![header(VERSION + 1)],
                    JournalError::VersionMismatch,
                ),
            ];
            for (name, records, expected) in cases {
                let config = config(&context, name);
                write_raw(&context, &config, &records).await;
                let error = open(&mut context, config, scheme).await.err().unwrap();
                assert_eq!(
                    std::mem::discriminant(&error),
                    std::mem::discriminant(&expected),
                    "{name}: {error}"
                );
            }
        });
    }
}
