//! Marshal's public queue and its owner under load.

use super::harness::*;
use crate::{
    Reporter as _,
    multimmit::{
        actors::util::Completion,
        marshal::{
            Error, Mailbox,
            input::{Feed, Message},
        },
    },
};
use commonware_actor::Feedback;
use commonware_codec::EncodeSize as _;
use commonware_runtime::{Clock as _, Runner as _, Spawner as _, Supervisor as _};
use commonware_utils::{NZUsize, channel::mpsc};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

/// Sums every series of the counter `name` that `context`'s metrics report.
fn counter(context: &impl commonware_runtime::Metrics, name: &str) -> u64 {
    context
        .encode()
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| {
            let (series, value) = line.rsplit_once(' ')?;
            let family = series.split('{').next()?;
            family.ends_with(name).then(|| value.parse::<f64>().ok())?
        })
        .sum::<f64>() as u64
}

#[test]
fn staging_waits_behind_subscriptions_for_room_in_a_full_queue() {
    runner(40).start(|context| async move {
        let mut script = Script::new(40);
        script.certify([2, 0]);
        let blocks = &script.views[0].blocks[0];
        let (sender, mut queue) = mpsc::channel(1);
        let feed = Feed::new(CHAINS, 1024);
        let lane = Arc::clone(&feed.lane);
        let mailbox: TestMailbox = Mailbox::new(sender, lane, None, NZUsize!(1));

        // One subscription fills the queue and another waits for room.
        for block in blocks {
            let mailbox = mailbox.clone();
            let reference = block.reference();
            context
                .child("subscriber")
                .spawn(move |_| async move { mailbox.subscribe_block(reference).await });
        }
        context.sleep(Duration::from_millis(1)).await;

        // Staging waits behind them instead of failing while the queue is full.
        let staged = Arc::new(AtomicBool::new(false));
        let stage = {
            let mailbox = mailbox.clone();
            let block = Arc::clone(&blocks[0]);
            let staged = Arc::clone(&staged);
            context.child("stage").spawn(move |_| async move {
                let result = mailbox.stage_block(block).await;
                staged.store(true, Ordering::SeqCst);
                result
            })
        };
        context.sleep(Duration::from_millis(1)).await;
        assert!(!staged.load(Ordering::SeqCst), "staging waits for room");

        // Room goes to the waiting requests in order: both subscriptions, then the stage.
        let mut subscribed = Vec::new();
        for _ in blocks {
            let Some(Message::Subscribe { block, .. }) = queue.recv().await else {
                panic!("the subscriptions come first");
            };
            subscribed.push(block);
        }
        subscribed.sort();
        let mut wanted = blocks
            .iter()
            .map(|block| block.reference())
            .collect::<Vec<_>>();
        wanted.sort();
        assert_eq!(subscribed, wanted);
        let Some(Message::Stage { block, reply }) = queue.recv().await else {
            panic!("the stage follows the subscriptions");
        };
        assert_eq!(block.reference(), blocks[0].reference());
        let (token, custody) = Completion::channel(|| Error::Closed);
        let _ = reply.send(Ok(custody));
        let _ = token.send(Ok(()));
        stage.await.unwrap().unwrap().wait().await.unwrap();
    });
}

#[test]
fn the_owner_takes_every_ready_request_in_one_turn() {
    runner(41).start(|context| async move {
        let mut harness = Harness::new(context.child("harness"), 41, 1).await;
        harness.start(0).await;
        harness.settle(Duration::from_millis(50)).await;
        let turns = counter(&context, "ledger_turns_total");
        let inputs = counter(&context, "ledger_inputs_total");

        // Requests that arrive together are taken together, and the owner drives its machines
        // once for all of them rather than once for each.
        const REQUESTS: u64 = 200;
        let mailbox = harness.mailbox(0);
        let requests = (0..REQUESTS)
            .map(|_| {
                let mailbox = mailbox.clone();
                context
                    .child("request")
                    .spawn(move |_| async move { mailbox.progress().await })
            })
            .collect::<Vec<_>>();
        for request in requests {
            request.await.unwrap().unwrap();
        }
        let turns = counter(&context, "ledger_turns_total") - turns;
        let inputs = counter(&context, "ledger_inputs_total") - inputs;
        assert!(inputs >= REQUESTS, "every request is an input: {inputs}");
        assert!(
            turns * 20 < inputs,
            "{inputs} inputs took {turns} turns, so they were not taken together"
        );
    });
}

#[test]
fn record_feed_accepts_exact_fit_and_discards_everything_on_overflow() {
    let mut script = Script::new(42);
    let codec = script.codec();
    let view = script.certify([1, 0]);
    let record = &view.history;
    let single = view.proven(codec, vec![Arc::clone(record)]);
    let pair = view.proven(codec, vec![Arc::clone(record), Arc::clone(record)]);
    let bytes = record.encode_size();

    let feed = Feed::new(CHAINS, 2 * bytes);
    assert_eq!(feed.lane.report(pair.clone()), Feedback::Ok);
    assert_eq!(feed.lane.take().unwrap().records.len(), 2);

    let feed = Feed::new(CHAINS, 3 * bytes - 1);
    let reporters = Arc::clone(&feed.lane);
    let before = Arc::strong_count(record);
    assert_eq!(feed.lane.report(single.clone()), Feedback::Ok);
    assert_eq!(reporters.report(pair.clone()), Feedback::Closed);
    assert_eq!(Arc::strong_count(record), before);
    assert!(feed.lane.take().is_none());
    assert_eq!(reporters.report(single), Feedback::Closed);
    assert_eq!(reporters.report(pair), Feedback::Closed);
    assert!(feed.lane.take().is_none());
}

#[test]
fn closing_the_feed_releases_queued_records_while_reporters_survive() {
    let mut script = Script::new(42);
    let codec = script.codec();
    let view = script.certify([1, 0]);
    let report = view.proven(codec, vec![Arc::clone(&view.history)]);
    let feed = Feed::new(CHAINS, view.history.encode_size());
    let lane = Arc::clone(&feed.lane);
    let before = Arc::strong_count(&view.history);
    assert_eq!(lane.report(report.clone()), Feedback::Ok);
    drop(lane.take().unwrap());
    assert_eq!(lane.report(report.clone()), Feedback::Ok);
    assert!(Arc::strong_count(&view.history) > before);
    drop(feed);
    assert_eq!(Arc::strong_count(&view.history), before);
    assert_eq!(lane.report(report), Feedback::Closed);
    assert!(lane.take().is_none());
}

#[test]
fn oversized_record_stops_the_owner_and_closes_the_reporter() {
    runner(46).start(|context| async move {
        let mut harness = Harness::new(context, 46, 1).await;
        harness.limits.max_record_backlog_bytes = NZUsize!(1);
        harness.start(0).await;
        let mut mailbox = harness.mailbox(0);
        let codec = harness.script.codec();
        let view = harness.script.certify([1, 0]);
        let report = view.proven(codec, vec![Arc::clone(&view.history)]);
        assert_eq!(mailbox.report(report.clone()), Feedback::Closed);
        let node = harness.nodes[0].as_mut().unwrap();
        let error = node.marshal.wait().await.unwrap_err();
        assert!(matches!(error, Error::Failed(_)));
        assert!(error.to_string().contains("backlog"));
        assert_eq!(mailbox.report(report), Feedback::Closed);
    });
}
