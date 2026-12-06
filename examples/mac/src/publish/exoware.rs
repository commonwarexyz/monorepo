//! Exoware SDK adapter implementing [`Store`] and [`Subscription`].

use crate::publish::store::{Batch, Error, Store, Subscription};
use bytes::Bytes;
use exoware_sdk::{
    ClientBuildError, ClientError, ErrorCode, PrefixedStoreClient, RangeMode, StoreClient,
    StoreWriteBatch, StreamSubscription, kv_codec::Utf8, selector::Selector,
    stream_filter::StreamFilter,
};
use std::time::Duration;

/// Default RPC timeout applied to unary calls and stream openings.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

const STREAM_ERROR_DOMAIN: &str = "log.stream";
const REASON_BATCH_EVICTED: &str = "BATCH_EVICTED";
const METADATA_OLDEST_RETAINED: &str = "oldest_retained";
const MATCH_ALL_PAYLOAD_REGEX: &str = "(?s).*";

/// [`Store`] backed by the Exoware Rust SDK over an unprefixed client.
///
/// The SDK requires a Tokio runtime and must be driven on a Tokio runner.
#[derive(Clone, Debug)]
pub struct ExowareStore {
    client: StoreClient,
    unprefixed: PrefixedStoreClient,
}

impl ExowareStore {
    /// Builds a store client targeting `url` with [`DEFAULT_REQUEST_TIMEOUT`] and an optional API
    /// key.
    pub fn new(url: &str, api_key: Option<&str>) -> Result<Self, ClientBuildError> {
        let mut builder = StoreClient::builder()
            .url(url)
            .request_timeout(DEFAULT_REQUEST_TIMEOUT);
        if let Some(key) = api_key {
            builder = builder.api_key(key);
        }
        let client = builder.build()?;
        let unprefixed = client.unprefixed();
        Ok(Self { client, unprefixed })
    }
}

/// Active subscription backed by an Exoware SDK [`StreamSubscription`].
pub struct ExowareSubscription {
    inner: StreamSubscription,
}

impl Subscription for ExowareSubscription {
    async fn next(&mut self) -> Result<Batch, Error> {
        match self.inner.next().await.map_err(map_error)? {
            Some(batch) => Ok(Batch {
                sequence: batch.sequence_number,
                entries: batch
                    .entries
                    .into_iter()
                    .map(|entry| (entry.key, entry.value))
                    .collect(),
            }),
            None => Err(Error::Unavailable("stream closed".to_string())),
        }
    }
}

impl Store for ExowareStore {
    type Subscription = ExowareSubscription;

    async fn put(&self, entries: Vec<(Bytes, Bytes)>) -> Result<(), Error> {
        if entries.is_empty() {
            return Err(Error::Unavailable("empty put batch".to_string()));
        }
        let mut batch = StoreWriteBatch::new();
        batch.reserve(entries.len());
        for (key, value) in entries {
            batch
                .push(&self.unprefixed, &key, value)
                .map_err(map_error)?;
        }
        batch.commit(&self.client).await.map_err(map_error)?;
        Ok(())
    }

    async fn last(&self, start: Bytes, end: Bytes) -> Result<Option<(Bytes, Bytes)>, Error> {
        if end.is_empty() {
            return Err(Error::Unavailable(
                "end bound must not be empty".to_string(),
            ));
        }
        if start > end {
            return Ok(None);
        }
        let rows = self
            .unprefixed
            .query()
            .range_with_mode(&start, &end, 1, RangeMode::Reverse)
            .await
            .map_err(map_error)?;
        Ok(rows.into_iter().next())
    }

    async fn subscribe(
        &self,
        prefix: Bytes,
        since: Option<u64>,
    ) -> Result<Self::Subscription, Error> {
        let filter = StreamFilter {
            selectors: vec![Selector {
                prefix,
                payload_regex: Utf8::from(MATCH_ALL_PAYLOAD_REGEX),
            }],
            value_filters: Vec::new(),
        };
        let inner = self
            .unprefixed
            .stream()
            .subscribe(filter, since)
            .await
            .map_err(map_error)?;
        Ok(ExowareSubscription { inner })
    }
}

fn map_error(err: ClientError) -> Error {
    if let Ok(Some(decoded)) = err.decoded_rpc_error()
        && decoded.code == ErrorCode::OutOfRange
        && let Some(info) = decoded.error_info
        && info.domain == STREAM_ERROR_DOMAIN
        && info.reason == REASON_BATCH_EVICTED
    {
        let oldest_retained = info
            .metadata
            .get(METADATA_OLDEST_RETAINED)
            .and_then(|value| value.parse::<u64>().ok());
        return Error::Evicted { oldest_retained };
    }
    Error::Unavailable(err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        publish::{
            record::{KEY_PREFIX, PublishedBlock, SignedBlock, encode_key},
            stream::{BlockStream, StreamConfig},
        },
        scheme::MlDsaPrivateKey,
        types::{Account, Transaction, ValidatorKey},
    };
    use commonware_codec::Encode;
    use commonware_consensus::types::{Epoch, Height};
    use commonware_cryptography::{Signer as _, sha256::Digest as Sha256Digest};
    use commonware_macros::select;
    use commonware_math::algebra::Random as _;
    use commonware_runtime::{Clock as _, Runner as _, Supervisor as _, tokio as cw_tokio};
    use commonware_utils::{Participant, ordered::Set, test_rng};

    fn sample_block(height: u64, nonce: u64) -> PublishedBlock {
        PublishedBlock {
            height: Height::new(height),
            executed: Sha256Digest::from([height as u8; 32]),
            transactions: vec![(
                Transaction {
                    account: Account::from_bytes([1u8; 32]),
                    epoch: Epoch::new(0),
                    nonce,
                    to: Account::from_bytes([2u8; 32]),
                    amount: 50,
                },
                true,
            )],
        }
    }

    #[test]
    fn simulator_store_put_last_replay_and_live() {
        let runner = cw_tokio::Runner::new(cw_tokio::Config::default().with_worker_threads(2));
        runner.start(|context| async move {
            let (sim_handle, sim_url) = exoware_simulator::server::open_temp()
                .await
                .expect("start exoware simulator");

            let store = ExowareStore::new(&sim_url, None).expect("build ExowareStore");

            // A lone multi-entry put arrives in one frame with whole 13-byte keys.
            let k1 = Bytes::copy_from_slice(&encode_key(Participant::new(0), Height::new(1)));
            let k2 = Bytes::copy_from_slice(&encode_key(Participant::new(0), Height::new(2)));
            let k3 = Bytes::copy_from_slice(&encode_key(Participant::new(1), Height::new(1)));
            store
                .put(vec![
                    (k1.clone(), Bytes::from_static(b"rec-1")),
                    (k2.clone(), Bytes::from_static(b"rec-2")),
                ])
                .await
                .expect("put batch 1");

            // Inclusive bounds on last() isolate validator 0's range.
            let v0_start = Bytes::copy_from_slice(&encode_key(Participant::new(0), Height::new(1)));
            let v0_end =
                Bytes::copy_from_slice(&encode_key(Participant::new(0), Height::new(u64::MAX)));
            assert_eq!(
                store
                    .last(v0_start.clone(), k1.clone())
                    .await
                    .expect("last [1,1]"),
                Some((k1.clone(), Bytes::from_static(b"rec-1")))
            );
            assert_eq!(
                store
                    .last(v0_start.clone(), v0_end.clone())
                    .await
                    .expect("last [1,MAX]"),
                Some((k2.clone(), Bytes::from_static(b"rec-2")))
            );
            let v1_start = Bytes::copy_from_slice(&encode_key(Participant::new(1), Height::new(1)));
            let v1_end =
                Bytes::copy_from_slice(&encode_key(Participant::new(1), Height::new(u64::MAX)));
            assert_eq!(
                store.last(v1_start, v1_end).await.expect("last empty v1"),
                None
            );

            // Live subscription (None) skips seq 1 while Some(1) replays seq 1 then continues live.
            let mut live = store
                .subscribe(Bytes::from_static(&[KEY_PREFIX]), None)
                .await
                .expect("live subscribe");
            let mut replay = store
                .subscribe(Bytes::from_static(&[KEY_PREFIX]), Some(1))
                .await
                .expect("replay subscribe");

            let replayed = replay.next().await.expect("replay frame 1");
            assert_eq!(replayed.sequence, 1);
            assert_eq!(
                replayed.entries,
                vec![
                    (k1, Bytes::from_static(b"rec-1")),
                    (k2, Bytes::from_static(b"rec-2")),
                ]
            );

            let live_idle = select! {
                _ = context.sleep(Duration::from_millis(100)) => true,
                _ = live.next() => false,
            };
            assert!(live_idle, "live subscription must not replay seq 1");

            store
                .put(vec![(k3.clone(), Bytes::from_static(b"rec-3"))])
                .await
                .expect("put batch 2");

            let live_frame = live.next().await.expect("live frame 2");
            let replay_live_frame = replay.next().await.expect("replay live frame 2");
            assert_eq!(live_frame.sequence, 2);
            assert_eq!(live_frame.entries, vec![(k3, Bytes::from_static(b"rec-3"))]);
            assert_eq!(replay_live_frame, live_frame);

            sim_handle.abort();
        });
    }

    #[test]
    fn simulator_block_stream_accepts_f_plus_one_over_wire() {
        let runner = cw_tokio::Runner::new(cw_tokio::Config::default().with_worker_threads(2));
        runner.start(|context| async move {
            let (sim_handle, sim_url) = exoware_simulator::server::open_temp()
                .await
                .expect("start exoware simulator");

            let mut rng = test_rng();
            let mut pairs: Vec<(ValidatorKey, MlDsaPrivateKey)> = (0..6)
                .map(|_| {
                    let sk = MlDsaPrivateKey::random(&mut rng);
                    (sk.public_key(), sk)
                })
                .collect();
            pairs.sort_by(|a, b| a.0.cmp(&b.0));
            let signers: Vec<MlDsaPrivateKey> = pairs.iter().map(|(_, sk)| sk.clone()).collect();
            let participants =
                Set::try_from(pairs.into_iter().map(|(pk, _)| pk).collect::<Vec<_>>())
                    .expect("unique validator keys");

            let store = ExowareStore::new(&sim_url, None).expect("build ExowareStore");
            let mut stream = BlockStream::new(
                store.clone(),
                context.child("stream"),
                participants,
                16,
                Some(1),
                StreamConfig::default(),
            );

            let block = sample_block(1, 0);
            let k0 = Bytes::copy_from_slice(&encode_key(Participant::new(0), Height::new(1)));
            let s0 = SignedBlock::sign(block.clone(), &signers[0]).encode();
            store.put(vec![(k0, s0)]).await.expect("put signer 0");

            // A single validator (f = 1, threshold = 2) is not enough.
            let not_yet = select! {
                _ = context.sleep(Duration::from_millis(100)) => true,
                _ = stream.next() => false,
            };
            assert!(not_yet, "must wait for f + 1 signers");

            // Second distinct valid signer reaches f + 1 over the real wire.
            let k1 = Bytes::copy_from_slice(&encode_key(Participant::new(1), Height::new(1)));
            let s1 = SignedBlock::sign(block.clone(), &signers[1]).encode();
            store.put(vec![(k1, s1)]).await.expect("put signer 1");

            let accepted = select! {
                _ = context.sleep(Duration::from_secs(5)) => panic!("timed out waiting for block"),
                res = stream.next() => res.expect("accepted block"),
            };
            assert_eq!(accepted, block);

            sim_handle.abort();
        });
    }

    #[test]
    fn map_error_decodes_batch_evicted_and_falls_back_to_unavailable() {
        use exoware_sdk::{ConnectError, google::rpc::ErrorInfo, with_error_info_detail};

        let make_rpc = |code: ErrorCode, domain: &str, reason: &str, oldest: Option<&str>| {
            let mut metadata = std::collections::HashMap::new();
            if let Some(val) = oldest {
                metadata.insert("oldest_retained".to_string(), val.to_string());
            }
            let err = with_error_info_detail(
                ConnectError::new(code, "rpc failure"),
                ErrorInfo {
                    reason: reason.to_string(),
                    domain: domain.to_string(),
                    metadata: metadata.into_iter().collect(),
                    ..Default::default()
                },
            );
            ClientError::Rpc(Box::new(err))
        };

        // Valid OutOfRange + log.stream + BATCH_EVICTED with numeric, missing, and unparsable
        // oldest_retained metadata.
        assert_eq!(
            map_error(make_rpc(
                ErrorCode::OutOfRange,
                "log.stream",
                "BATCH_EVICTED",
                Some("42"),
            )),
            Error::Evicted {
                oldest_retained: Some(42),
            }
        );
        assert_eq!(
            map_error(make_rpc(
                ErrorCode::OutOfRange,
                "log.stream",
                "BATCH_EVICTED",
                None,
            )),
            Error::Evicted {
                oldest_retained: None,
            }
        );
        assert_eq!(
            map_error(make_rpc(
                ErrorCode::OutOfRange,
                "log.stream",
                "BATCH_EVICTED",
                Some("not-a-u64"),
            )),
            Error::Evicted {
                oldest_retained: None,
            }
        );

        // Wrong code, wrong domain, or wrong reason all map to Unavailable.
        assert!(matches!(
            map_error(make_rpc(
                ErrorCode::InvalidArgument,
                "log.stream",
                "BATCH_EVICTED",
                Some("42"),
            )),
            Error::Unavailable(_)
        ));
        assert!(matches!(
            map_error(make_rpc(
                ErrorCode::OutOfRange,
                "log.other",
                "BATCH_EVICTED",
                Some("42"),
            )),
            Error::Unavailable(_)
        ));
        assert!(matches!(
            map_error(make_rpc(
                ErrorCode::OutOfRange,
                "log.stream",
                "OTHER_REASON",
                Some("42"),
            )),
            Error::Unavailable(_)
        ));
    }
}
