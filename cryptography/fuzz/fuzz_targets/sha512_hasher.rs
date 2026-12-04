#![no_main]

use commonware_codec::{Copying, DecodeExt, Encode, FixedSize};
use commonware_cryptography::{
    Hasher as _, Sha512,
    fuzz::{BatchPlan, Plan},
    sha512::Digest,
};
use commonware_parallel::{Rayon, mocks::Explorer, rayon::ThreadPoolBuilder};
use commonware_utils::NZUsize;
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

/// A four-worker explorer that takes every split a hasher offers it. It is built once and reused
/// across invocations because starting a thread pool is expensive.
static STRATEGY: LazyLock<Explorer> =
    LazyLock::new(|| Explorer::parallel(&Rayon::new(ThreadPoolBuilder::new(NZUsize!(4))).unwrap()));

/// A digest decodes from its encoding, and raw bytes decode exactly when they are one digest long.
fn check_codec(data: &[u8]) {
    let digest = Sha512::hash(&[data]);
    let decoded = Digest::decode(digest.encode()).expect("an encoded digest decodes");
    assert_eq!(decoded, digest);

    match Digest::decode(Copying(data)) {
        Ok(decoded) => {
            assert_eq!(data.len(), Digest::SIZE);
            assert_eq!(decoded.encode().as_ref(), data);
        }
        Err(_) => assert_ne!(data.len(), Digest::SIZE),
    }
}

// The trailing bytes follow both plans, so they do not change how the plans decode.
fuzz_target!(|input: (Plan<Sha512>, BatchPlan<Sha512>, Vec<u8>)| {
    let (plan, batch_plan, data) = input;
    plan.run();
    batch_plan.run(&*STRATEGY);
    check_codec(&data);
});
