//! The native implementation of the observation supplied to Aeneas.
use crate::metadata::{Config, Metadata};
use commonware_runtime::{Runner as _, deterministic};
use commonware_utils::sequence::VecU64;

pub(crate) fn create(key: u64) -> Option<(usize, bool, bool, bool)> {
    deterministic::Runner::default().start(|context| async move {
        let config = Config {
            partition: "metadata".into(),
            codec_config: (),
        };
        let mut store = Metadata::<_, u64, VecU64>::init(context, config)
            .await
            .ok()?;
        let count = store.keys().count();
        Some((
            count,
            store.get(&key).is_some(),
            store.get_mut(&key).is_some(),
            store.remove(&key).is_some(),
        ))
    })
}
