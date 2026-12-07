//! Executed block publishing to an Exoware store and verified `f + 1` stream reading.

pub mod exoware;
#[cfg(test)]
pub mod memory;
pub mod publisher;
pub mod record;
pub mod store;
pub mod stream;

pub use exoware::ExowareStore;
pub use publisher::{BlockSource, Publisher, WakeReceiver, WakeSender, wake_channel};
pub use record::{KEY_LEN, KEY_PREFIX, PublishedBlock, SignedBlock, decode_key, encode_key};
pub use store::{Batch, Error as StoreError, Store, Subscription};
pub use stream::{BlockStream, DEFAULT_IDLE_TIMEOUT, DEFAULT_MAX_PENDING, StreamConfig};
