//! Shared public-API test helpers for commonware-storage integration tests.

#![allow(dead_code)]

use commonware_codec::{Encode, FixedSize};
use commonware_cryptography::crc32;
use commonware_runtime::{
    Blob as _, ReadOptions, Storage, WriteOptions, telemetry::metrics::metric_samples,
};
use commonware_storage::{
    journal::authenticated::ResidentHeight,
    merkle::{self, Family, Location},
    qmdb::{
        self,
        sync::{Request, Source},
    },
};
use commonware_utils::NZU64;

/// Size of the CRC32 checksum appended to each glob frame.
pub const CHECKSUM_SIZE: usize = crc32::Digest::SIZE;

/// A low resident height, so small test databases rebuild digests from their operations.
pub const fn low_resident_height() -> ResidentHeight {
    ResidentHeight::new(2).unwrap()
}

/// Flips the first byte of `frame` (sized `frame_size`) in the blob `(partition, name)`.
pub async fn corrupt_frame(
    storage: &impl Storage,
    partition: &str,
    name: &[u8],
    frame: u64,
    frame_size: u64,
) {
    let offset = frame * frame_size;
    let (blob, size) = storage.open(partition, name).await.unwrap();
    assert!(offset < size, "corruption target must be inside the blob");
    let byte = blob
        .read_at(offset, 1, ReadOptions::default())
        .await
        .unwrap()
        .coalesce();
    blob.write_at(offset, vec![byte.as_ref()[0] ^ 0xFF], WriteOptions::SYNC)
        .await
        .unwrap();
}

/// Build the standard set of snapshot sync requests covering `earlier` and `latest`.
pub fn snapshot_requests<F: Family>(earlier: Location<F>, latest: Location<F>) -> Vec<Request<F>> {
    let start = Location::new(1);
    [earlier, latest]
        .into_iter()
        .flat_map(|size| {
            [
                Request::Operations {
                    size,
                    start,
                    max_ops: NZU64!(4),
                },
                Request::Boundary { size, start },
            ]
        })
        .collect()
}

/// Serve each of `requests` from `source`, returning the encoded responses.
pub async fn serve_encoded<S: Source<Op: Encode>>(
    source: &S,
    requests: &[Request<S::Family>],
) -> Vec<bytes::Bytes> {
    let mut responses = Vec::new();
    for request in requests {
        let (response, _) = source.serve(*request).await.unwrap();
        responses.push(response.encode());
    }
    responses
}

/// Check that `snapshot`, captured at the commit of size `latest`, serves `expected` for
/// `requests`, refuses a larger size, and refuses `latest - 1`, which must not be a commit
/// boundary.
pub async fn assert_snapshot_serves<F: Family, S>(
    snapshot: &S,
    requests: &[Request<F>],
    expected: &[bytes::Bytes],
    latest: Location<F>,
) where
    S: Source<Family = F, Op: Encode, Error = qmdb::Error<F>>,
{
    assert_eq!(serve_encoded(snapshot, requests).await, expected);
    let start = Location::new(1);
    assert!(matches!(
        snapshot
            .serve(Request::Boundary {
                size: latest + 1,
                start
            })
            .await,
        Err(qmdb::Error::Merkle(merkle::Error::RangeOutOfBounds(_)))
    ));
    assert!(matches!(
        snapshot
            .serve(Request::Boundary {
                size: latest - 1,
                start
            })
            .await,
        Err(qmdb::Error::NotCommitBoundary(_))
    ));
}

/// The runtime's counter of spawned tasks.
pub const SPAWNED: &str = "runtime_tasks_spawned_total";

/// The sum of the runtime's metric samples for tasks whose labels contain `label`.
pub fn tasks(metrics: &str, metric: &str, label: &str) -> u64 {
    metric_samples(metrics, metric)
        .filter(|(labels, _)| labels.contains(label))
        .filter_map(|(_, value)| value.parse::<u64>().ok())
        .sum()
}
