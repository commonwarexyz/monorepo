use super::{Driver, EPOCH, EXACT, archive, digest, network};
use commonware_consensus::{
    aggregation::{History, scheme::bls12381_threshold},
    types::Height,
};
use commonware_cryptography::bls12381::primitives::variant::MinSig;
use commonware_macros::select;
use commonware_p2p::simulated::Link;
use commonware_parallel::Sequential;
use commonware_runtime::{Runner as _, deterministic::Runner};
use commonware_utils::{NZUsize, channel::oneshot, probability, sequence::U64};
use futures::future::join_all;
use std::{cell::Cell, pin::pin, time::Duration};

#[test]
fn exact_history_advances_under_loss_with_one_silent_signer() {
    const LAST: u64 = 32;
    const HONEST: usize = 3;

    let (verifier, state) =
        Runner::timed(Duration::from_secs(30)).start_and_recover(|mut context| async move {
            let committee = bls12381_threshold::fixture::<MinSig, _>(&mut context, EXACT, 4);
            let peers = &committee.participants[..HONEST];
            let oracle = network(&context, peers).await;
            for source in peers {
                for target in peers {
                    if source != target {
                        oracle
                            .add_link(
                                source.clone(),
                                target.clone(),
                                Link {
                                    latency: Duration::from_millis(5),
                                    jitter: Duration::from_millis(2),
                                    success_rate: probability!(0.8),
                                },
                            )
                            .await
                            .unwrap();
                    }
                }
            }

            let mut drives = Vec::new();
            let mut completed = Vec::new();
            for (index, scheme) in committee.schemes[..HONEST].iter().enumerate() {
                let driver = Driver::open(&context, &oracle, peers, index).await;
                let mut history = History::new(
                    EPOCH,
                    Height::new(1)..=Height::new(LAST),
                    NZUsize!(4),
                    scheme,
                );
                let (send, receive) = oneshot::channel();
                completed.push(receive);
                drives.push(async move {
                    let done = Cell::new(Some(send));
                    let watermark = Cell::new(0);
                    driver
                        .drive(
                            &mut history,
                            |h| Some(digest(h.get())),
                            move |window| {
                                let durable = window.first().map_or(LAST, |h| h.get() - 1);
                                let previous = watermark.replace(durable);
                                assert!(durable >= previous);
                                if window.complete()
                                    && let Some(send) = done.take()
                                {
                                    assert!((1..LAST).contains(&previous));
                                    send.send(()).unwrap();
                                }
                                false
                            },
                        )
                        .await;
                    panic!("driver stopped serving");
                });
            }

            // A signer that finishes first must still answer requests for retired heights.
            let mut drives = pin!(join_all(drives));
            select! {
                _ = drives.as_mut() => panic!("drivers stopped"),
                results = join_all(completed) => {
                    for result in results {
                        result.unwrap();
                    }
                },
            }
            committee.verifier
        });

    Runner::from(state).start(|mut context| async move {
        for node in 0..HONEST {
            let store = archive(&context, node).await;
            for height in 1..=LAST {
                let proof = store.get(&U64::new(height)).unwrap();
                assert_eq!(proof.item.epoch, EPOCH);
                assert_eq!(proof.item.height, Height::new(height));
                assert_eq!(proof.item.digest, digest(height));
                assert!(proof.verify(&mut context, &verifier, &Sequential));
            }
        }
    });
}
