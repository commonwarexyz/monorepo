#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use commonware_codec::{DecodeExt, Encode};
use commonware_cryptography::bls12381::primitives::{
    group::{G1, G2},
    ops::aggregate,
    variant::{MinPk, MinSig},
};
use commonware_parallel::{
    Rayon, Sequential, ThreadPool, mocks::Explorer, rayon::ThreadPoolBuilder,
};
use commonware_utils::{NZUsize, iter::NonEmpty, non_empty};
use libfuzzer_sys::fuzz_target;
use std::{
    fmt::Debug,
    hash::{DefaultHasher, Hash, Hasher},
    sync::{Arc, OnceLock},
};

mod common;
use common::{
    arbitrary_bytes, arbitrary_g1, arbitrary_g2, arbitrary_messages, arbitrary_vec_g1,
    arbitrary_vec_g2,
};

const MAX_CONCURRENCY: usize = 8;

/// One pool per concurrency value, built on first use and shared by all invocations: building
/// a pool per operation grows memory under ASan. Each operation runs on an explorer over its
/// pool, which takes the serial or a parallel shape of each call as its seed picks, not by
/// wall-clock measurements, so a crash input replays the same shapes.
static POOLS: [OnceLock<ThreadPool>; MAX_CONCURRENCY + 1] =
    [const { OnceLock::new() }; MAX_CONCURRENCY + 1];

fn parallel_strategy(concurrency: usize, seed: u64) -> Explorer {
    let pool = POOLS[concurrency].get_or_init(|| {
        Arc::new(
            ThreadPoolBuilder::new(NZUsize!(concurrency))
                .build()
                .unwrap(),
        )
    });
    Explorer::seeded(&Rayon::with_pool(Arc::clone(pool)), seed)
}

/// A seed for the explorer, hashed from the operation's own content with a hasher that has no
/// per-process key, so a crash input replays the same shapes.
fn shape_seed(content: &impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    content.hash(&mut hasher);
    hasher.finish()
}

/// An aggregate decodes from its encoding unless it is the identity, which a point decoder
/// rejects.
fn check_round_trip<T: Encode + DecodeExt<()> + PartialEq + Debug>(aggregate: &T, identity: &T) {
    match T::decode(aggregate.encode()) {
        Ok(decoded) => {
            assert_ne!(aggregate, identity, "the identity decoded");
            assert_eq!(&decoded, aggregate);
        }
        Err(_) => assert_eq!(
            aggregate, identity,
            "a non-identity aggregate failed to decode"
        ),
    }
}

#[derive(Debug)]
enum FuzzOperation {
    CombinePublicKeysMinPk {
        public_keys: Vec<G1>,
    },
    CombinePublicKeysMinSig {
        public_keys: Vec<G2>,
    },
    CombineSignaturesMinPk {
        signatures: Vec<G2>,
    },
    CombineSignaturesMinSig {
        signatures: Vec<G1>,
    },
    VerifySameMessageMinPk {
        public_keys: Vec<G1>,
        namespace: Vec<u8>,
        message: Vec<u8>,
        signature: G2,
    },
    VerifySameMessageMinSig {
        public_keys: Vec<G2>,
        namespace: Vec<u8>,
        message: Vec<u8>,
        signature: G1,
    },
    VerifySameSignerMinPk {
        public_key: G1,
        messages: Vec<(Vec<u8>, Vec<u8>)>,
        signature: G2,
        concurrency: usize,
    },
    VerifySameSignerMinSig {
        public_key: G2,
        messages: Vec<(Vec<u8>, Vec<u8>)>,
        signature: G1,
        concurrency: usize,
    },
}

impl<'a> Arbitrary<'a> for FuzzOperation {
    fn arbitrary(u: &mut Unstructured<'a>) -> Result<Self, arbitrary::Error> {
        let choice = u.int_in_range(0..=7)?;

        match choice {
            0 => Ok(FuzzOperation::CombinePublicKeysMinPk {
                public_keys: arbitrary_vec_g1(u, 0, 20)?,
            }),
            1 => Ok(FuzzOperation::CombinePublicKeysMinSig {
                public_keys: arbitrary_vec_g2(u, 0, 20)?,
            }),
            2 => Ok(FuzzOperation::CombineSignaturesMinPk {
                signatures: arbitrary_vec_g2(u, 0, 20)?,
            }),
            3 => Ok(FuzzOperation::CombineSignaturesMinSig {
                signatures: arbitrary_vec_g1(u, 0, 20)?,
            }),
            4 => Ok(FuzzOperation::VerifySameMessageMinPk {
                public_keys: arbitrary_vec_g1(u, 0, 20)?,
                namespace: arbitrary_bytes(u, 0, 50)?,
                message: arbitrary_bytes(u, 0, 100)?,
                signature: arbitrary_g2(u)?,
            }),
            5 => Ok(FuzzOperation::VerifySameMessageMinSig {
                public_keys: arbitrary_vec_g2(u, 0, 20)?,
                namespace: arbitrary_bytes(u, 0, 50)?,
                message: arbitrary_bytes(u, 0, 100)?,
                signature: arbitrary_g1(u)?,
            }),
            6 => Ok(FuzzOperation::VerifySameSignerMinPk {
                public_key: arbitrary_g1(u)?,
                messages: arbitrary_messages(u, 1, 20)?,
                signature: arbitrary_g2(u)?,
                concurrency: u.int_in_range(1..=MAX_CONCURRENCY)?,
            }),
            7 => Ok(FuzzOperation::VerifySameSignerMinSig {
                public_key: arbitrary_g2(u)?,
                messages: arbitrary_messages(u, 1, 20)?,
                signature: arbitrary_g1(u)?,
                concurrency: u.int_in_range(1..=MAX_CONCURRENCY)?,
            }),
            _ => Ok(FuzzOperation::CombinePublicKeysMinPk {
                public_keys: Vec::new(),
            }),
        }
    }
}

fn fuzz(op: FuzzOperation) {
    match op {
        FuzzOperation::CombinePublicKeysMinPk { public_keys } => {
            if let Some(public_keys) = NonEmpty::try_new(public_keys.iter()) {
                let combined = aggregate::combine_public_keys::<MinPk, _>(public_keys);
                check_round_trip(&combined, &aggregate::PublicKey::zero());
            }
        }

        FuzzOperation::CombinePublicKeysMinSig { public_keys } => {
            if let Some(public_keys) = NonEmpty::try_new(public_keys.iter()) {
                let combined = aggregate::combine_public_keys::<MinSig, _>(public_keys);
                check_round_trip(&combined, &aggregate::PublicKey::zero());
            }
        }

        FuzzOperation::CombineSignaturesMinPk { signatures } => {
            if let Some(signatures) = NonEmpty::try_new(signatures.iter()) {
                let _result = aggregate::combine_signatures::<MinPk, _>(signatures);
            }
        }

        FuzzOperation::CombineSignaturesMinSig { signatures } => {
            if let Some(signatures) = NonEmpty::try_new(signatures.iter()) {
                let _result = aggregate::combine_signatures::<MinSig, _>(signatures);
            }
        }

        FuzzOperation::VerifySameMessageMinPk {
            public_keys,
            namespace,
            message,
            signature,
        } => {
            if let Some(public_keys) = NonEmpty::try_new(public_keys.iter()) {
                let agg_pk = aggregate::combine_public_keys::<MinPk, _>(public_keys);
                let agg_sig = aggregate::combine_signatures::<MinPk, _>(non_empty![&signature]);
                let _ = aggregate::verify_same_message::<MinPk>(
                    &agg_pk, &namespace, &message, &agg_sig,
                );
            }
        }

        FuzzOperation::VerifySameMessageMinSig {
            public_keys,
            namespace,
            message,
            signature,
        } => {
            if let Some(public_keys) = NonEmpty::try_new(public_keys.iter()) {
                let agg_pk = aggregate::combine_public_keys::<MinSig, _>(public_keys);
                let agg_sig = aggregate::combine_signatures::<MinSig, _>(non_empty![&signature]);
                let _ = aggregate::verify_same_message::<MinSig>(
                    &agg_pk, &namespace, &message, &agg_sig,
                );
            }
        }

        FuzzOperation::VerifySameSignerMinPk {
            public_key,
            messages,
            signature,
            concurrency,
        } => {
            let messages_refs: Vec<(&[u8], &[u8])> = messages
                .iter()
                .map(|(ns, msg)| (ns.as_slice(), msg.as_slice()))
                .collect();

            let combined_msg = if concurrency > 1 {
                aggregate::combine_messages::<MinPk, _>(
                    non_empty![@messages_refs.iter()],
                    &parallel_strategy(concurrency, shape_seed(&(&messages, concurrency))),
                )
            } else {
                aggregate::combine_messages::<MinPk, _>(
                    non_empty![@messages_refs.iter()],
                    &Sequential,
                )
            };
            check_round_trip(&combined_msg, &aggregate::Message::zero());
            let agg_sig = aggregate::combine_signatures::<MinPk, _>(non_empty![&signature]);
            let _ = aggregate::verify_same_signer::<MinPk>(&public_key, &combined_msg, &agg_sig);
        }

        FuzzOperation::VerifySameSignerMinSig {
            public_key,
            messages,
            signature,
            concurrency,
        } => {
            let messages_refs: Vec<(&[u8], &[u8])> = messages
                .iter()
                .map(|(ns, msg)| (ns.as_slice(), msg.as_slice()))
                .collect();

            let combined_msg = if concurrency > 1 {
                aggregate::combine_messages::<MinSig, _>(
                    non_empty![@messages_refs.iter()],
                    &parallel_strategy(concurrency, shape_seed(&(&messages, concurrency))),
                )
            } else {
                aggregate::combine_messages::<MinSig, _>(
                    non_empty![@messages_refs.iter()],
                    &Sequential,
                )
            };
            check_round_trip(&combined_msg, &aggregate::Message::zero());
            let agg_sig = aggregate::combine_signatures::<MinSig, _>(non_empty![&signature]);
            let _ = aggregate::verify_same_signer::<MinSig>(&public_key, &combined_msg, &agg_sig);
        }
    }
}

fuzz_target!(|ops: Vec<FuzzOperation>| {
    for op in ops {
        fuzz(op);
    }
});
