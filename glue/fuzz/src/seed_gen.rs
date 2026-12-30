//! The seed registry of the Glue fuzz targets (`examples/glue_seed_gen.rs`,
//! [`commonware_consensus_fuzz_core::seed_gen`]).
//!
//! A framed target's seeds are typed inputs encoded with the input's own
//! encoder, then a keyed runtime tape: each field steps through its own list
//! of values in turn, so a batch reaches every value of every field. A
//! clogged target's plan slot and a rollback target's tape are the first
//! keyed candidates whose decoded plans reach the seed's plan case. The
//! transfers seeds are keyed candidates its own decoder reads, chosen to reach
//! every required axis ([`select`]). The axes of a seed are labels for its
//! decoded values.

use crate::{
    reach_audit,
    stateful::{
        Committee, DatabaseKind, DisrupterStrategy, MAX_MINIMUM_EPOCH, MAX_SOURCE_HEIGHT,
        NUM_SOURCES, NetFaults, PROBE_EPOCH_LENGTH, PROBE_KNOWN_EPOCHS, PeerControls, ProbeEvent,
        PruneControls, RollbackPlan, SetShape, StatefulClusterN7FuzzInput,
        StatefulDbRestartsClogFuzzInput, StatefulDbRestartsFuzzInput, StatefulDbSyncFuzzInput,
        StatefulMultiEpochClogFuzzInput, StatefulMultiEpochFuzzInput, StatefulProbeFuzzInput,
        StatefulRestartsFuzzInput, StatefulRollbackDbFuzzInput, StatefulStateSyncFuzzInput,
        StatefulTwinsDbFuzzInput, StatefulTwinsFuzzInput, SyncControls,
        framing::{ConfigExtension, FramedInput, MIN_TAPE_LEN, PLAN_SLOT_BYTES},
        fuzz_stateful_cert_mock_cluster_n7, fuzz_stateful_cert_mock_multi_epoch,
        fuzz_stateful_cert_mock_restarts, fuzz_stateful_cert_mock_restarts_db,
        fuzz_stateful_cert_mock_restarts_db_clog, fuzz_stateful_cert_mock_rollback_db,
        fuzz_stateful_cert_mock_state_sync, fuzz_stateful_cert_mock_torn_crash_db,
        fuzz_stateful_cert_mock_twins, fuzz_stateful_cert_mock_twins_coding,
        fuzz_stateful_cert_mock_twins_coding_db, fuzz_stateful_cert_mock_twins_db,
        fuzz_stateful_db_sync, fuzz_stateful_probe,
        input::{
            DbRestartsLayout, DbSyncLayout, ProbeHeaderExt, RestartsLayout, RollbackDbLayout,
            StateSyncLayout, TwinsDbLayout, TwinsLayout,
        },
        reach::labels::glue,
    },
    transfers::{self, Block},
};
use commonware_consensus::types::TermLength;
use commonware_consensus_fuzz_core::{
    clog::ClogPlan,
    reach::{AxisValue, audit, decode_input},
    run_digest,
    seed_gen::{
        CONSTRUCTED_MAX_BYTES, MAX_SEED_BYTES, MIN_SEED_BYTES, SeedRng, SeedSummary, SeedTarget,
        axes::joined, framed_tape, pick, select, spread,
    },
    slow::SlowPlan,
};
use commonware_utils::{NZU32, NZU64};
use std::{collections::BTreeMap, fmt::Debug, ops::RangeInclusive};

/// The byte lengths of the transfers candidates.
const TRANSFERS_LENGTHS: RangeInclusive<usize> = 96..=MAX_SEED_BYTES;

/// The most keyed candidates a plan search tries for one seed.
const PLAN_CANDIDATES: usize = 512;

/// A seed index as a byte.
fn byte(value: usize) -> u8 {
    u8::try_from(value % 256).expect("below 256")
}

/// The leader term of seed `i`: 1 to 4 views.
fn term(i: usize) -> TermLength {
    TermLength::new(NZU32!(u32::try_from(1 + i % 4).expect("at most 4")))
}

/// The database of seed `i`: each block of four seeds takes four kinds in
/// turn, one kind further on than the block before, so the first nine seeds
/// reach every kind and 24 seeds pair every kind with every [`term`].
fn database(i: usize) -> DatabaseKind {
    DatabaseKind::ALL[(i + i / 4) % DatabaseKind::ALL.len()]
}

/// The pruning of seed `i`: none unless `some`, else controls varied by `i`.
fn prune(some: bool, i: usize) -> Option<PruneControls> {
    some.then(|| {
        let retained_marshal_blocks = byte(i / 2) % 7;
        PruneControls {
            maintenance_interval: 1 + byte(i / 3) % 8,
            retained_marshal_blocks,
            retained_qmdb_blocks: byte(i / 5) % (retained_marshal_blocks + 1),
        }
    })
}

/// The Twins input of seed `i` with the tape `raw_bytes`: distinct case
/// selectors, sustained and sampled cases, scripted prefixes of 1 to 16
/// rounds and whole-run scripts, every fault lane armed and disarmed. The
/// sustained case, the prefix and the abstain lane step with periods 3, 7
/// and 5, coprime with each other and with the term's 4, and the other lanes
/// with blocks of 3, 4 and 5 seeds, so no two of them move in phase.
fn twins(i: usize, raw_bytes: Vec<u8>) -> StatefulTwinsFuzzInput {
    let mut input = StatefulTwinsFuzzInput::decode(&[]);
    input.case_selector = u16::from(byte(i * 11) % 64);
    input.sustained = i % 3 == 1;
    input.prefix = (i % 7 != 6).then(|| 1 + byte(i * 7) % 16);
    input.faults.reject_verification = (i / 4).is_multiple_of(2);
    input.faults.abstain_verification = pick(&[true, false, false, true, false], i);
    input.faults.divergent_proposal = (i / 3).is_multiple_of(2);
    input.faults.decline_proposal = (i / 5).is_multiple_of(2);
    input.required_heights = 2 + byte(i) % 9;
    input.term_length = term(i);
    input.raw_bytes = raw_bytes;
    input
}

/// `count` seeds of `name` whose prefix is `prefix_len` bytes: `encode(i,
/// tape)` with the keyed tape of seed `i`.
fn framed(
    name: &str,
    count: usize,
    prefix_len: usize,
    encode: impl Fn(usize, Vec<u8>) -> Vec<u8>,
) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| encode(i, framed_tape(name, prefix_len, i, count)))
        .collect()
}

/// The net-fault case of seed `i` of a clogged target: clogs unless `i` is a
/// multiple of 5, and a heal at GST on three seeds of every seven. The periods
/// 5 and 7 are coprime with the term's 4 and the pruning's 3 and 6, so the
/// batch has unpruned seeds with clogs that heal at GST.
fn net_case_of(i: usize) -> (bool, bool) {
    (
        !i.is_multiple_of(5),
        pick(&[false, true, true, false, true, false, false], i),
    )
}

/// The plan slot of seed `i` of a clogged target: all zero for every twelfth
/// seed, else the first keyed slot whose plans reach the seed's case
/// ([`net_case_of`]), as `decode` reads them.
fn slot(
    name: &str,
    i: usize,
    decode: impl Fn([u8; PLAN_SLOT_BYTES]) -> (bool, bool),
) -> [u8; PLAN_SLOT_BYTES] {
    if i.is_multiple_of(12) {
        return [0; PLAN_SLOT_BYTES];
    }
    let wanted = net_case_of(i);
    let mut slot = [0; PLAN_SLOT_BYTES];
    for candidate in 0..PLAN_CANDIDATES {
        let bytes = SeedRng::new(&format!("{name}/slot/{candidate}"), i).bytes(PLAN_SLOT_BYTES);
        slot.copy_from_slice(&bytes);
        if decode(slot) == wanted {
            break;
        }
    }
    slot
}

/// Whether `input` has clogs and heals at GST.
fn net_case<I>(input: &NetFaults<I>) -> (bool, bool) {
    (!input.clogs.clogs().is_empty(), input.heal_at_gst)
}

/// A net-fault input with `inner` and the plans `encode_with_slot` replaces.
fn net_faults<I>(inner: I) -> NetFaults<I> {
    NetFaults {
        inner,
        clogs: ClogPlan::default(),
        slow: SlowPlan::default(),
        heal_at_gst: true,
    }
}

/// The restart input of seed `i` on a database: pruned on one seed of every
/// three.
fn db_restarts(i: usize, raw_bytes: Vec<u8>) -> StatefulDbRestartsFuzzInput {
    StatefulDbRestartsFuzzInput {
        database: database(i),
        required_heights: 2 + byte(i * 5 % 9),
        term_length: term(i),
        restarts: 1 + byte(i / 2) % 3,
        prune: prune(i % 3 == 1, i),
        raw_bytes,
    }
}

fn db_restarts_clog_seeds(name: &str, count: usize) -> Vec<Vec<u8>> {
    framed(name, count, DB_RESTARTS_CLOG_PREFIX, |i, tape| {
        let input = net_faults(db_restarts(i, tape));
        let slot = slot(name, i, |slot| {
            net_case(&StatefulDbRestartsClogFuzzInput::decode(
                &input.encode_with_slot(slot),
            ))
        });
        input.encode_with_slot(slot)
    })
}

/// The multi-epoch input of seed `i`: every epoch length, boundary count,
/// term, restart count and post-boundary block count, with and without
/// network faults (on six seeds of every ten), and pruned on blocks of three
/// seeds, out of phase with [`net_case_of`].
fn multi_epoch(i: usize, raw_bytes: Vec<u8>) -> StatefulMultiEpochFuzzInput {
    let epoch_length = 2 + byte(i) % 3;
    StatefulMultiEpochFuzzInput {
        epoch_length,
        boundaries: 1 + byte(i / 3) % 3,
        post_boundary_blocks: 1 + byte(i / 2) % epoch_length,
        term_length: term(i / 2),
        restarts: byte(i / 4) % 4,
        prune: prune((i / 3) % 2 == 1, i / 3),
        network_faults: pick(&[true, false, true, false, true], i / 2),
        raw_bytes,
    }
}

fn multi_epoch_seeds(name: &str, count: usize) -> Vec<Vec<u8>> {
    framed(name, count, MULTI_EPOCH_PREFIX, |i, tape| {
        let input = net_faults(multi_epoch(i, tape));
        let slot = slot(name, i, |slot| {
            net_case(&StatefulMultiEpochClogFuzzInput::decode(
                &input.encode_with_slot(slot),
            ))
        });
        input.encode_with_slot(slot)
    })
}

/// Rollback seeds: every database, and a crash on two seeds of every three
/// and confinement on two of every five, each drawn from the first keyed tape
/// whose plan reaches it; pruned on two seeds of every seven.
fn rollback_seeds(name: &str, count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| {
            let min = MIN_SEED_BYTES.max(ROLLBACK_PREFIX + MIN_TAPE_LEN);
            let len = spread(i, count, min..=CONSTRUCTED_MAX_BYTES) - ROLLBACK_PREFIX;
            let wanted = (i % 3 != 0, pick(&[false, false, true, true, false], i));
            let mut tape = Vec::new();
            for candidate in 0..PLAN_CANDIDATES {
                tape = SeedRng::new(&format!("{name}/tape/{candidate}"), i).bytes(len);
                let plan = RollbackPlan::draw(&tape);
                if (plan.crash, plan.confine_peer) == wanted {
                    break;
                }
            }
            StatefulRollbackDbFuzzInput {
                database: database(i),
                required_heights: 2 + byte(i * 5 % 9),
                term_length: term(i),
                prune: prune(pick(&[false, true, false, false, true, false, false], i), i),
                raw_bytes: tape,
            }
            .encode()
        })
        .collect()
}

/// The Disrupter strategy of seed `i`: three seeds of every seven a small
/// scope, one an any scope, one a future scope and two a header scope, with
/// selectors stepping by blocks of seven seeds.
fn strategy(i: usize) -> DisrupterStrategy {
    let (field, rounds) = (byte(i / 7) % 4, byte(i / 7 + i / 2) % 4);
    match i % 7 {
        0..=2 => DisrupterStrategy::SmallScope {
            bound: field,
            rounds,
        },
        3 => DisrupterStrategy::AnyScope,
        4 => DisrupterStrategy::FutureScope {
            bound: field,
            rounds,
        },
        _ => DisrupterStrategy::HeaderScope {
            mutation: byte(i / 7 + i) % 3,
        },
    }
}

/// The committee input of seed `i`: every committee in turn, every database,
/// term and restart count from zero to three, and pruned on three seeds of
/// every five. The committee's period 3 is coprime with the term's 4, the
/// restarts' 8 and the pruning's 5, so the batch crosses each committee with
/// pruned and unpruned seeds, with and without restarts.
fn cluster_n7(i: usize, raw_bytes: Vec<u8>) -> StatefulClusterN7FuzzInput {
    StatefulClusterN7FuzzInput {
        committee: Committee::ALL[i % Committee::ALL.len()],
        database: database(i),
        required_heights: 2 + byte(i * 5 % 9),
        term_length: term(i),
        restarts: byte(i / 2) % 4,
        prune: prune(pick(&[false, true, true, false, true], i), i),
        strategy: strategy(i),
        raw_bytes,
    }
}

/// Probe events of every kind in turn, starting at kind `start`, with values
/// in range.
fn probe_events(start: usize, count: usize) -> Vec<ProbeEvent> {
    (0..count)
        .map(|step| {
            let k = start + step;
            let value = byte(k * 7);
            match k % 10 {
                0 => ProbeEvent::Subscribe,
                1 => ProbeEvent::Unsubscribe,
                2 => ProbeEvent::Attach { node: value % 4 },
                3 => ProbeEvent::Release { source: value % 3 },
                4 => ProbeEvent::Duplicate { source: value % 3 },
                5 => ProbeEvent::Replay { source: value % 3 },
                6 => ProbeEvent::Truncate {
                    source: value % 3,
                    keep: value,
                },
                7 => ProbeEvent::Fragment {
                    origin: value % 4,
                    source: (value / 3) % 3,
                    keep: value / 2,
                },
                8 => ProbeEvent::Junk {
                    origin: value % 4,
                    payload: vec![value; 1 + usize::from(value % 8)],
                },
                _ => ProbeEvent::Advance {
                    steps: 1 + value % 15,
                },
            }
        })
        .collect()
}

/// Whether probe seed `i` is a resolving input ([`resolving_probe`]): every
/// fourth seed from the first.
const fn resolves_floor(i: usize) -> bool {
    i.is_multiple_of(4)
}

/// The orders in which a resolving probe seed releases two of its sources.
const RELEASE_ORDERS: [[u8; 2]; 6] = [[0, 1], [1, 2], [2, 0], [1, 0], [2, 1], [0, 2]];

/// The source heights whose finalizations the discovering probe verifies
/// and does not treat as stale under `minimum_epoch`: heights from 1 in the
/// epochs its provider knows ([`PROBE_KNOWN_EPOCHS`]) from `minimum_epoch`
/// on.
fn fresh_heights(minimum_epoch: u8) -> RangeInclusive<u8> {
    let epoch_length = PROBE_EPOCH_LENGTH.get();
    let lowest = (u64::from(minimum_epoch) * epoch_length).max(1);
    let highest = PROBE_KNOWN_EPOCHS * epoch_length - 1;
    u8::try_from(lowest).expect("a probe height fits a byte")
        ..=u8::try_from(highest).expect("a probe height fits a byte")
}

/// The resolving probe input of resolving seed `r`: every source attached,
/// a subscription, then the responses of two verifiable sources at fresh
/// heights ([`fresh_heights`]), released in one of the [`RELEASE_ORDERS`],
/// which is the `f + 1` sample a floor needs. The order, the minimum epoch
/// and the released heights step with `r`, so no two resolving seeds share
/// their parameters; the third source holds any height and is unverifiable
/// on one seed in three.
fn resolving_probe(r: usize) -> StatefulProbeFuzzInput {
    let released = RELEASE_ORDERS[r % RELEASE_ORDERS.len()];
    let minimum_epoch = byte(r / RELEASE_ORDERS.len()) % (MAX_MINIMUM_EPOCH + 1);
    let fresh = fresh_heights(minimum_epoch);
    let third = (0..NUM_SOURCES)
        .find(|source| !released.contains(source))
        .expect("a source is not released");
    let mut sources = [0; NUM_SOURCES as usize];
    sources[usize::from(released[0])] = if (r / 12).is_multiple_of(2) {
        *fresh.end()
    } else {
        *fresh.start()
    };
    sources[usize::from(released[1])] = fresh.start() + byte(r) % (fresh.end() - fresh.start() + 1);
    sources[usize::from(third)] = byte(r) % (MAX_SOURCE_HEIGHT + 1);
    let mut unverifiable = [false; NUM_SOURCES as usize];
    unverifiable[usize::from(third)] = r % 3 == 2;
    let mut events: Vec<ProbeEvent> = (1..=NUM_SOURCES)
        .map(|node| ProbeEvent::Attach { node })
        .collect();
    events.push(ProbeEvent::Subscribe);
    events.extend(released.map(|source| ProbeEvent::Release { source }));
    StatefulProbeFuzzInput {
        sources,
        unverifiable,
        minimum_epoch,
        events,
        raw_bytes: Vec::new(),
    }
}

/// Probe seeds: varied source heights, unverifiable sources and minimum
/// epochs, 1 to 12 events of every kind, and a keyed tape of at least
/// [`MIN_TAPE_LEN`] bytes. Every fourth seed from the first
/// ([`resolves_floor`]) is a resolving input ([`resolving_probe`]) in place
/// of those events, so a batch holds inputs that deliver the sample a floor
/// needs.
fn probe_seeds(name: &str, count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| {
            let mut input = if resolves_floor(i) {
                resolving_probe(i / 4)
            } else {
                StatefulProbeFuzzInput {
                    sources: [byte(i) % 6, byte(i / 2) % 6, byte(i / 3 + 1) % 6],
                    unverifiable: [i % 3 == 1, i % 4 == 2, i % 5 == 3],
                    minimum_epoch: byte(i / 2) % 2,
                    events: probe_events(i * 3, 1 + i % 12),
                    raw_bytes: Vec::new(),
                }
            };
            let header = input.encode().len();
            let total =
                spread(i, count, MIN_SEED_BYTES..=CONSTRUCTED_MAX_BYTES).max(header + MIN_TAPE_LEN);
            input.raw_bytes = SeedRng::new(name, i).bytes(total - header);
            input.encode()
        })
        .collect()
}

/// The decoded input `T` of `data`, as the target decodes it.
fn decoded<'a, T: arbitrary::Arbitrary<'a>>(data: &'a [u8]) -> Result<T, String> {
    decode_input::<T>(data).ok_or_else(|| "the decoder refuses the input".to_string())
}

/// The name of `value`'s debug text without the characters that are not
/// letters or digits.
fn label(value: &impl Debug) -> String {
    format!("{value:?}")
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect()
}

/// A summary of `input` without its tape (`params`), with the tape
/// `raw_bytes`.
fn summary(params: &impl Debug, raw_bytes: Vec<u8>) -> SeedSummary {
    SeedSummary::new(format!("{params:?}"), raw_bytes, [])
}

fn term_axis(term: TermLength) -> String {
    format!("glue_term_{}", term.get())
}

fn prune_axis(prune: Option<PruneControls>) -> &'static str {
    if prune.is_some() {
        "glue_prune_some"
    } else {
        "glue_prune_none"
    }
}

fn database_axis(database: DatabaseKind) -> String {
    format!("glue_database_{database:?}")
}

/// The axes of a Twins input.
fn twins_axes(summary: SeedSummary, input: &StatefulTwinsFuzzInput) -> SeedSummary {
    let lane = |name: &str, armed: bool| {
        format!(
            "glue_fault_{name}_{}",
            if armed { "armed" } else { "disarmed" }
        )
    };
    summary
        .with([
            if input.sustained {
                "glue_twins_sustained"
            } else {
                "glue_twins_sampled"
            },
            if input.prefix.is_some() {
                "glue_twins_prefix_some"
            } else {
                "glue_twins_prefix_none"
            },
        ])
        .with_axis(term_axis(input.term_length))
        .with_axis(lane("reject", input.faults.reject_verification))
        .with_axis(lane("abstain", input.faults.abstain_verification))
        .with_axis(lane("divergent", input.faults.divergent_proposal))
        .with_axis(lane("decline", input.faults.decline_proposal))
}

fn inspect_twins(data: &[u8]) -> Result<SeedSummary, String> {
    let input: StatefulTwinsFuzzInput = decoded(data)?;
    let params = StatefulTwinsFuzzInput {
        raw_bytes: Vec::new(),
        ..input.clone()
    };
    Ok(twins_axes(
        summary(&params, input.raw_bytes.clone()),
        &input,
    ))
}

fn inspect_twins_db(data: &[u8]) -> Result<SeedSummary, String> {
    let input: StatefulTwinsDbFuzzInput = decoded(data)?;
    let params = StatefulTwinsDbFuzzInput {
        twins: StatefulTwinsFuzzInput {
            raw_bytes: Vec::new(),
            ..input.twins.clone()
        },
        ..input.clone()
    };
    let summary = summary(&params, input.twins.raw_bytes.clone());
    Ok(twins_axes(summary, &input.twins).with_axis(database_axis(input.database)))
}

fn restarts_axis(restarts: u8) -> String {
    format!("glue_restarts_{restarts}")
}

fn inspect_restarts(data: &[u8]) -> Result<SeedSummary, String> {
    let input: StatefulRestartsFuzzInput = decoded(data)?;
    let params = StatefulRestartsFuzzInput {
        raw_bytes: Vec::new(),
        ..input.clone()
    };
    Ok(summary(&params, input.raw_bytes.clone())
        .with([prune_axis(input.prune)])
        .with_axis(term_axis(input.term_length))
        .with_axis(restarts_axis(input.restarts)))
}

fn db_restarts_summary(input: &StatefulDbRestartsFuzzInput) -> SeedSummary {
    let params = StatefulDbRestartsFuzzInput {
        raw_bytes: Vec::new(),
        ..input.clone()
    };
    summary(&params, input.raw_bytes.clone())
        .with([prune_axis(input.prune)])
        .with_axis(database_axis(input.database))
        .with_axis(term_axis(input.term_length))
        .with_axis(restarts_axis(input.restarts))
}

fn inspect_db_restarts(data: &[u8]) -> Result<SeedSummary, String> {
    let input: StatefulDbRestartsFuzzInput = decoded(data)?;
    Ok(db_restarts_summary(&input))
}

/// The axes of the plans of a net-fault input whose slot is `slot`, `None`
/// for an input too short to hold one.
fn net_axes<I>(summary: SeedSummary, input: &NetFaults<I>, slot: Option<&[u8]>) -> SeedSummary {
    let mut summary = summary.with([
        if input.clogs.clogs().is_empty() {
            "glue_clogs_none"
        } else {
            "glue_clogs_some"
        },
        if input.slow.is_empty() {
            "glue_slow_none"
        } else {
            "glue_slow_some"
        },
        if input.heal_at_gst {
            "glue_heal_temporary"
        } else {
            "glue_heal_persistent"
        },
    ]);
    if slot.is_some_and(|slot| slot.iter().all(|byte| *byte == 0)) {
        summary = summary.with(["glue_slot_zero"]);
    }
    summary
}

/// `summary` with the plans of `input` in its parameters.
fn with_plans<I>(mut summary: SeedSummary, input: &NetFaults<I>) -> SeedSummary {
    summary.params = format!(
        "{} {:?} {:?} {}",
        summary.params, input.clogs, input.slow, input.heal_at_gst
    );
    summary
}

fn inspect_db_restarts_clog(data: &[u8]) -> Result<SeedSummary, String> {
    let input: StatefulDbRestartsClogFuzzInput = decoded(data)?;
    let summary = with_plans(db_restarts_summary(&input.inner), &input);
    Ok(net_axes(
        summary,
        &input,
        data.get(StatefulDbRestartsClogFuzzInput::SLOT),
    ))
}

fn inspect_rollback(data: &[u8]) -> Result<SeedSummary, String> {
    let input: StatefulRollbackDbFuzzInput = decoded(data)?;
    let plan = RollbackPlan::draw(&input.raw_bytes);
    let params = StatefulRollbackDbFuzzInput {
        raw_bytes: Vec::new(),
        ..input.clone()
    };
    Ok(summary(&params, input.raw_bytes.clone())
        .with([
            prune_axis(input.prune),
            if plan.crash {
                "glue_rollback_crash"
            } else {
                "glue_rollback_no_crash"
            },
            if plan.confine_peer {
                "glue_rollback_confined"
            } else {
                "glue_rollback_unconfined"
            },
        ])
        .with_axis(database_axis(input.database))
        .with_axis(term_axis(input.term_length)))
}

fn inspect_state_sync(data: &[u8]) -> Result<SeedSummary, String> {
    let input: StatefulStateSyncFuzzInput = decoded(data)?;
    let params = StatefulStateSyncFuzzInput {
        raw_bytes: Vec::new(),
        ..input.clone()
    };
    Ok(summary(&params, input.raw_bytes.clone())
        .with([
            prune_axis(input.prune),
            if input.joiner_crash.is_some() {
                "glue_joiner_crash_some"
            } else {
                "glue_joiner_crash_none"
            },
        ])
        .with_axis(term_axis(input.term_length))
        .with_axis(restarts_axis(input.restarts)))
}

fn inspect_multi_epoch(data: &[u8]) -> Result<SeedSummary, String> {
    let input: StatefulMultiEpochClogFuzzInput = decoded(data)?;
    let inner = &input.inner;
    let params = StatefulMultiEpochFuzzInput {
        raw_bytes: Vec::new(),
        ..inner.clone()
    };
    let summary = summary(&params, inner.raw_bytes.clone())
        .with([
            prune_axis(inner.prune),
            if inner.network_faults {
                "glue_network_faults_on"
            } else {
                "glue_network_faults_off"
            },
        ])
        .with_axis(term_axis(inner.term_length))
        .with_axis(restarts_axis(inner.restarts))
        .with_axis(format!("glue_epoch_length_{}", inner.epoch_length))
        .with_axis(format!("glue_boundaries_{}", inner.boundaries));
    // The runner drops the plans of a run without network faults.
    if !inner.network_faults {
        return Ok(summary);
    }
    Ok(net_axes(
        with_plans(summary, &input),
        &input,
        data.get(StatefulMultiEpochClogFuzzInput::SLOT),
    ))
}

fn strategy_axis(strategy: DisrupterStrategy) -> &'static str {
    match strategy {
        DisrupterStrategy::SmallScope { .. } => "glue_strategy_small_scope",
        DisrupterStrategy::AnyScope => "glue_strategy_any_scope",
        DisrupterStrategy::FutureScope { .. } => "glue_strategy_future_scope",
        DisrupterStrategy::HeaderScope { .. } => "glue_strategy_header_scope",
    }
}

fn inspect_cluster_n7(data: &[u8]) -> Result<SeedSummary, String> {
    let input: StatefulClusterN7FuzzInput = decoded(data)?;
    let params = StatefulClusterN7FuzzInput {
        raw_bytes: Vec::new(),
        ..input.clone()
    };
    Ok(summary(&params, input.raw_bytes.clone())
        .with([prune_axis(input.prune), strategy_axis(input.strategy)])
        .with_axis(format!("glue_committee_{}", input.committee))
        .with_axis(database_axis(input.database))
        .with_axis(term_axis(input.term_length))
        .with_axis(restarts_axis(input.restarts)))
}

/// Database-set seeds: each block of eight seeds takes every shape, one
/// further on than the block before, with every served height count and
/// varied sync and peer controls.
fn db_sync(i: usize, raw_bytes: Vec<u8>) -> StatefulDbSyncFuzzInput {
    StatefulDbSyncFuzzInput {
        shape: SetShape::ALL[(i + i / 8) % SetShape::ALL.len()],
        served_heights: 1 + byte(i) % 8,
        extra_heights: byte(i * 5) % 7,
        post_heights: byte(i / 2) % 5,
        sync: SyncControls {
            fetch_batch_size: NZU64!(1 + u64::from(byte(i * 3) % 16)),
            apply_batch_size: NZU64!(1 + u64::from(byte(i * 7) % 16)),
            max_outstanding_requests: 1 + byte(i / 4) % 4,
            update_channel_size: 1 + byte(i / 5) % 4,
        },
        peer: PeerControls {
            divergent: byte(i) % 5,
            delayed: byte(i / 2 + 1) % 5,
        },
        raw_bytes,
    }
}

fn inspect_db_sync(data: &[u8]) -> Result<SeedSummary, String> {
    let input: StatefulDbSyncFuzzInput = decoded(data)?;
    let params = StatefulDbSyncFuzzInput {
        raw_bytes: Vec::new(),
        ..input.clone()
    };
    let zero = |value: u8, name: &str| {
        format!(
            "glue_peer_{name}_{}",
            if value == 0 { "zero" } else { "nonzero" }
        )
    };
    Ok(summary(&params, input.raw_bytes.clone())
        .with_axis(format!("glue_shape_{}", label(&input.shape)))
        .with_axis(zero(input.peer.divergent, "divergent"))
        .with_axis(zero(input.peer.delayed, "delayed")))
}

fn inspect_probe(data: &[u8]) -> Result<SeedSummary, String> {
    let input: StatefulProbeFuzzInput = decoded(data)?;
    let params = StatefulProbeFuzzInput {
        raw_bytes: Vec::new(),
        ..input.clone()
    };
    let mut summary = summary(&params, input.raw_bytes.clone())
        .with([if input.unverifiable.iter().any(|source| *source) {
            "glue_probe_unverifiable_some"
        } else {
            "glue_probe_unverifiable_none"
        }])
        .with_axis(format!("glue_probe_minimum_epoch_{}", input.minimum_epoch));
    for event in &input.events {
        let kind: String = format!("{event:?}")
            .chars()
            .take_while(char::is_ascii_alphanumeric)
            .collect();
        summary = summary.with_axis(format!("glue_probe_event_{kind}"));
    }
    Ok(summary)
}

fn transfers_summary(data: &[u8]) -> Option<SeedSummary> {
    let input: transfers::FuzzInput = decoded(data).ok()?;
    let mut summary = SeedSummary::new(
        format!("{:?} {:?}", input.accounts, input.blocks),
        data.to_vec(),
        [if input.accounts.is_empty() {
            "transfers_accounts_empty"
        } else {
            "transfers_accounts_populated"
        }],
    );
    for block in &input.blocks {
        summary = summary.with([match block {
            Block::Verify(_) => "transfers_block_verify",
            Block::Build(_) => "transfers_block_build",
            Block::Bulk(_) => "transfers_block_bulk",
        }]);
    }
    Some(summary)
}

const TERM_AXES: [&str; 4] = ["glue_term_1", "glue_term_2", "glue_term_3", "glue_term_4"];

const DATABASE_AXES: [&str; 6] = [
    "glue_database_Any",
    "glue_database_Current",
    "glue_database_ImmutableStandard",
    "glue_database_ImmutableCompact",
    "glue_database_KeylessStandard",
    "glue_database_KeylessCompact",
];

const TWINS_LIST: [&str; 16] = [
    "glue_term_1",
    "glue_term_2",
    "glue_term_3",
    "glue_term_4",
    "glue_twins_sustained",
    "glue_twins_sampled",
    "glue_twins_prefix_some",
    "glue_twins_prefix_none",
    "glue_fault_reject_armed",
    "glue_fault_reject_disarmed",
    "glue_fault_abstain_armed",
    "glue_fault_abstain_disarmed",
    "glue_fault_divergent_armed",
    "glue_fault_divergent_disarmed",
    "glue_fault_decline_armed",
    "glue_fault_decline_disarmed",
];

const TWINS_AXES: &[&str] = &TWINS_LIST;

const TWINS_DB_AXES: &[&str] = &joined::<16, 6, 22>(TWINS_LIST, DATABASE_AXES);

const RESTART_AXES: [&str; 5] = [
    "glue_restarts_1",
    "glue_restarts_2",
    "glue_restarts_3",
    "glue_prune_none",
    "glue_prune_some",
];

const RESTARTS_AXES: &[&str] = &joined::<4, 5, 9>(TERM_AXES, RESTART_AXES);

const DB_RESTART_LIST: [&str; 15] =
    joined::<9, 6, 15>(joined::<4, 5, 9>(TERM_AXES, RESTART_AXES), DATABASE_AXES);

const DB_RESTARTS_AXES: &[&str] = &DB_RESTART_LIST;

const NET_FAULT_AXES: [&str; 6] = [
    "glue_slot_zero",
    "glue_clogs_none",
    "glue_clogs_some",
    "glue_slow_some",
    "glue_heal_temporary",
    "glue_heal_persistent",
];

const DB_RESTARTS_CLOG_AXES: &[&str] = &joined::<15, 6, 21>(DB_RESTART_LIST, NET_FAULT_AXES);

const ROLLBACK_AXES: &[&str] = &joined::<10, 6, 16>(
    joined::<4, 6, 10>(
        TERM_AXES,
        [
            "glue_prune_none",
            "glue_prune_some",
            "glue_rollback_crash",
            "glue_rollback_no_crash",
            "glue_rollback_confined",
            "glue_rollback_unconfined",
        ],
    ),
    DATABASE_AXES,
);

const STATE_SYNC_AXES: &[&str] = &joined::<4, 8, 12>(
    TERM_AXES,
    [
        "glue_restarts_0",
        "glue_restarts_1",
        "glue_restarts_2",
        "glue_restarts_3",
        "glue_prune_none",
        "glue_prune_some",
        "glue_joiner_crash_none",
        "glue_joiner_crash_some",
    ],
);

const CLUSTER_N7_LIST: [&str; 13] = [
    "glue_committee_N5F1C4",
    "glue_committee_N6F1C5",
    "glue_committee_N7F2C5",
    "glue_restarts_0",
    "glue_restarts_1",
    "glue_restarts_2",
    "glue_restarts_3",
    "glue_prune_none",
    "glue_prune_some",
    "glue_strategy_small_scope",
    "glue_strategy_any_scope",
    "glue_strategy_future_scope",
    "glue_strategy_header_scope",
];

const CLUSTER_N7_AXES: &[&str] = &joined::<17, 6, 23>(
    joined::<4, 13, 17>(TERM_AXES, CLUSTER_N7_LIST),
    DATABASE_AXES,
);

const MULTI_EPOCH_AXES: &[&str] = &joined::<4, 20, 24>(
    TERM_AXES,
    [
        "glue_restarts_0",
        "glue_restarts_1",
        "glue_restarts_2",
        "glue_restarts_3",
        "glue_prune_none",
        "glue_prune_some",
        "glue_network_faults_on",
        "glue_network_faults_off",
        "glue_epoch_length_2",
        "glue_epoch_length_3",
        "glue_epoch_length_4",
        "glue_boundaries_1",
        "glue_boundaries_2",
        "glue_boundaries_3",
        "glue_slot_zero",
        "glue_clogs_none",
        "glue_clogs_some",
        "glue_slow_some",
        "glue_heal_temporary",
        "glue_heal_persistent",
    ],
);

const DB_SYNC_AXES: &[&str] = &[
    "glue_shape_SingleAny",
    "glue_shape_SingleCurrent",
    "glue_shape_SingleImmutableStandard",
    "glue_shape_SingleImmutableCompact",
    "glue_shape_SingleKeylessStandard",
    "glue_shape_SingleKeylessCompact",
    "glue_shape_Pair",
    "glue_shape_Triple",
    "glue_peer_divergent_zero",
    "glue_peer_divergent_nonzero",
    "glue_peer_delayed_zero",
    "glue_peer_delayed_nonzero",
];

const PROBE_AXES: &[&str] = &[
    "glue_probe_event_Subscribe",
    "glue_probe_event_Unsubscribe",
    "glue_probe_event_Attach",
    "glue_probe_event_Release",
    "glue_probe_event_Duplicate",
    "glue_probe_event_Replay",
    "glue_probe_event_Truncate",
    "glue_probe_event_Fragment",
    "glue_probe_event_Junk",
    "glue_probe_event_Advance",
    "glue_probe_minimum_epoch_0",
    "glue_probe_minimum_epoch_1",
    "glue_probe_unverifiable_none",
    "glue_probe_unverifiable_some",
];

const TRANSFERS_AXES: &[&str] = &[
    "transfers_accounts_empty",
    "transfers_accounts_populated",
    "transfers_block_verify",
    "transfers_block_build",
    "transfers_block_bulk",
];

/// A constructed target of `prefix_len` prefix bytes and seeds of at most
/// `max_bytes` bytes.
#[allow(clippy::too_many_arguments)]
const fn constructed(
    name: &'static str,
    family: &'static str,
    prefix_len: usize,
    max_bytes: usize,
    required_axes: &'static [&'static str],
    generate: fn(usize) -> Vec<Vec<u8>>,
    inspect: fn(&[u8]) -> Result<SeedSummary, String>,
    execute: fn(&[u8]),
) -> SeedTarget {
    SeedTarget {
        name,
        family,
        prefix_len: Some(prefix_len),
        min_bytes: MIN_SEED_BYTES,
        max_bytes,
        required_axes,
        generate,
        inspect,
        execute,
    }
}

/// Runs `data` as a target of input `T` does: nothing when it does not
/// decode. The run's Glue reach counts are added to the shared ones
/// ([`reach_audit::bridged`]), which `--verify execute` reads. While a capture
/// of `commonware_consensus_fuzz_core::run_digest` is open, which the
/// determinism check of `glue_minifuzz` reads, the run digests of the run
/// (`crate::stateful::run_digest`) go to it.
fn run<'a, T: arbitrary::Arbitrary<'a>>(data: &'a [u8], entry: impl FnOnce(T)) {
    let Ok(input) = decoded::<T>(data) else {
        return;
    };
    if !run_digest::capturing() {
        reach_audit::bridged(|| entry(input));
        return;
    }
    let ((), digests) =
        crate::stateful::run_digest::capture(|| reach_audit::bridged(|| entry(input)));
    for digest in digests {
        run_digest::record(|| digest);
    }
}

fn twins_seeds(name: &str, count: usize) -> Vec<Vec<u8>> {
    framed(name, count, TWINS_PREFIX, |i, tape| twins(i, tape).encode())
}

fn twins_db_seeds(name: &str, count: usize) -> Vec<Vec<u8>> {
    framed(name, count, TWINS_DB_PREFIX, |i, tape| {
        StatefulTwinsDbFuzzInput {
            database: database(i),
            twins: twins(i, tape),
        }
        .encode()
    })
}

// The prefix of each framed input, from the layout its decoder reads: the
// tape starts here.
pub(crate) const TWINS_PREFIX: usize = FramedInput::<TwinsLayout>::PREFIX_LEN;
pub(crate) const TWINS_DB_PREFIX: usize = FramedInput::<TwinsDbLayout>::PREFIX_LEN;
pub(crate) const RESTARTS_PREFIX: usize = FramedInput::<RestartsLayout>::PREFIX_LEN;
pub(crate) const DB_RESTARTS_PREFIX: usize = FramedInput::<DbRestartsLayout>::PREFIX_LEN;
pub(crate) const ROLLBACK_PREFIX: usize = FramedInput::<RollbackDbLayout>::PREFIX_LEN;
pub(crate) const STATE_SYNC_PREFIX: usize = FramedInput::<StateSyncLayout>::PREFIX_LEN;
pub(crate) const DB_SYNC_PREFIX: usize = FramedInput::<DbSyncLayout>::PREFIX_LEN;
pub(crate) const DB_RESTARTS_CLOG_PREFIX: usize = StatefulDbRestartsClogFuzzInput::PREFIX_LEN;
pub(crate) const MULTI_EPOCH_PREFIX: usize = StatefulMultiEpochClogFuzzInput::PREFIX_LEN;
const CLUSTER_N7_PREFIX: usize = StatefulClusterN7FuzzInput::PREFIX_LEN;
// The probe header; the event count follows.
pub(crate) const PROBE_PREFIX: usize = ProbeHeaderExt::LEN;

/// Every Glue fuzz target.
pub const TARGETS: [SeedTarget; 15] = [
    constructed(
        "stateful_cert_mock_cluster_n7",
        "GlueClusterN7",
        CLUSTER_N7_PREFIX,
        CONSTRUCTED_MAX_BYTES,
        CLUSTER_N7_AXES,
        |count| {
            framed(
                "stateful_cert_mock_cluster_n7",
                count,
                CLUSTER_N7_PREFIX,
                |i, tape| cluster_n7(i, tape).encode(),
            )
        },
        inspect_cluster_n7,
        |data| run(data, fuzz_stateful_cert_mock_cluster_n7),
    ),
    constructed(
        "stateful_cert_mock_multi_epoch",
        "GlueMultiEpochClog",
        MULTI_EPOCH_PREFIX,
        CONSTRUCTED_MAX_BYTES,
        MULTI_EPOCH_AXES,
        |count| multi_epoch_seeds("stateful_cert_mock_multi_epoch", count),
        inspect_multi_epoch,
        |data| run(data, fuzz_stateful_cert_mock_multi_epoch),
    ),
    constructed(
        "stateful_cert_mock_restarts_db_clog",
        "GlueDbRestartsClog",
        DB_RESTARTS_CLOG_PREFIX,
        CONSTRUCTED_MAX_BYTES,
        DB_RESTARTS_CLOG_AXES,
        |count| db_restarts_clog_seeds("stateful_cert_mock_restarts_db_clog", count),
        inspect_db_restarts_clog,
        |data| run(data, fuzz_stateful_cert_mock_restarts_db_clog),
    ),
    constructed(
        "stateful_cert_mock_restarts_db",
        "GlueDbRestarts",
        DB_RESTARTS_PREFIX,
        CONSTRUCTED_MAX_BYTES,
        DB_RESTARTS_AXES,
        |count| {
            framed(
                "stateful_cert_mock_restarts_db",
                count,
                DB_RESTARTS_PREFIX,
                |i, tape| db_restarts(i, tape).encode(),
            )
        },
        inspect_db_restarts,
        |data| run(data, fuzz_stateful_cert_mock_restarts_db),
    ),
    // The restart count is the number of whole-cluster crashes.
    constructed(
        "stateful_cert_mock_torn_crash_db",
        "GlueDbRestarts",
        DB_RESTARTS_PREFIX,
        CONSTRUCTED_MAX_BYTES,
        DB_RESTARTS_AXES,
        |count| {
            framed(
                "stateful_cert_mock_torn_crash_db",
                count,
                DB_RESTARTS_PREFIX,
                |i, tape| db_restarts(i, tape).encode(),
            )
        },
        inspect_db_restarts,
        |data| run(data, fuzz_stateful_cert_mock_torn_crash_db),
    ),
    constructed(
        "stateful_cert_mock_restarts",
        "GlueRestarts",
        RESTARTS_PREFIX,
        CONSTRUCTED_MAX_BYTES,
        RESTARTS_AXES,
        |count| {
            framed(
                "stateful_cert_mock_restarts",
                count,
                RESTARTS_PREFIX,
                |i, tape| {
                    StatefulRestartsFuzzInput {
                        required_heights: 2 + byte(i * 5 % 9),
                        term_length: term(i),
                        restarts: pick(&[1, 2, 3, 2, 3], i),
                        prune: prune((i / 3) % 2 == 1, i / 3),
                        raw_bytes: tape,
                    }
                    .encode()
                },
            )
        },
        inspect_restarts,
        |data| run(data, fuzz_stateful_cert_mock_restarts),
    ),
    constructed(
        "stateful_cert_mock_rollback_db",
        "GlueRollbackDb",
        ROLLBACK_PREFIX,
        CONSTRUCTED_MAX_BYTES,
        ROLLBACK_AXES,
        |count| rollback_seeds("stateful_cert_mock_rollback_db", count),
        inspect_rollback,
        |data| run(data, fuzz_stateful_cert_mock_rollback_db),
    ),
    constructed(
        "stateful_cert_mock_state_sync",
        "GlueStateSync",
        STATE_SYNC_PREFIX,
        CONSTRUCTED_MAX_BYTES,
        STATE_SYNC_AXES,
        |count| {
            framed(
                "stateful_cert_mock_state_sync",
                count,
                STATE_SYNC_PREFIX,
                |i, tape| {
                    StatefulStateSyncFuzzInput {
                        required_heights: 2 + byte(i * 5 % 9),
                        term_length: term(i),
                        join_after: 1 + byte(i / 2) % 6,
                        sync_batch: NZU64!(1 + u64::from(byte(i * 3) % 16)),
                        joiner_crash: (i % 3 != 0).then(|| byte(i * 7) % 41),
                        restarts: byte(i / 4) % 4,
                        prune: prune(i % 5 == 3, i),
                        raw_bytes: tape,
                    }
                    .encode()
                },
            )
        },
        inspect_state_sync,
        |data| run(data, fuzz_stateful_cert_mock_state_sync),
    ),
    constructed(
        "stateful_cert_mock_twins_coding_db",
        "GlueTwinsDb",
        TWINS_DB_PREFIX,
        CONSTRUCTED_MAX_BYTES,
        TWINS_DB_AXES,
        |count| twins_db_seeds("stateful_cert_mock_twins_coding_db", count),
        inspect_twins_db,
        |data| run(data, fuzz_stateful_cert_mock_twins_coding_db),
    ),
    constructed(
        "stateful_cert_mock_twins_coding",
        "GlueTwins",
        TWINS_PREFIX,
        CONSTRUCTED_MAX_BYTES,
        TWINS_AXES,
        |count| twins_seeds("stateful_cert_mock_twins_coding", count),
        inspect_twins,
        |data| run(data, fuzz_stateful_cert_mock_twins_coding),
    ),
    constructed(
        "stateful_cert_mock_twins_db",
        "GlueTwinsDb",
        TWINS_DB_PREFIX,
        CONSTRUCTED_MAX_BYTES,
        TWINS_DB_AXES,
        |count| twins_db_seeds("stateful_cert_mock_twins_db", count),
        inspect_twins_db,
        |data| run(data, fuzz_stateful_cert_mock_twins_db),
    ),
    constructed(
        "stateful_cert_mock_twins",
        "GlueTwins",
        TWINS_PREFIX,
        CONSTRUCTED_MAX_BYTES,
        TWINS_AXES,
        |count| twins_seeds("stateful_cert_mock_twins", count),
        inspect_twins,
        |data| run(data, fuzz_stateful_cert_mock_twins),
    ),
    constructed(
        "stateful_db_sync",
        "GlueDbSync",
        DB_SYNC_PREFIX,
        CONSTRUCTED_MAX_BYTES,
        DB_SYNC_AXES,
        |count| {
            framed("stateful_db_sync", count, DB_SYNC_PREFIX, |i, tape| {
                db_sync(i, tape).encode()
            })
        },
        inspect_db_sync,
        |data| run(data, fuzz_stateful_db_sync),
    ),
    constructed(
        "stateful_probe",
        "GlueProbe",
        PROBE_PREFIX,
        MAX_SEED_BYTES,
        PROBE_AXES,
        |count| probe_seeds("stateful_probe", count),
        inspect_probe,
        |data| run(data, fuzz_stateful_probe),
    ),
    SeedTarget {
        name: "transfers_invariants",
        family: "Transfers",
        prefix_len: None,
        min_bytes: MIN_SEED_BYTES,
        max_bytes: MAX_SEED_BYTES,
        required_axes: TRANSFERS_AXES,
        generate: |count| {
            select(
                "transfers_invariants",
                count,
                TRANSFERS_LENGTHS,
                TRANSFERS_AXES,
                transfers_summary,
            )
        },
        inspect: |data| {
            transfers_summary(data).ok_or_else(|| "the decoder refuses the input".to_string())
        },
        execute: |data| run(data, transfers::fuzz),
    },
];

/// The most keyed candidates [`covering_seed`] tries for one row.
const COVERING_CANDIDATES: usize = 4096;

/// The tape length of a covering seed.
const COVERING_TAPE: usize = 96;

/// One row of a covering array of a target's joint profile
/// ([`reach_audit::JOINTS`]): the target, the row's values and a seed that
/// takes them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoveringSeed {
    /// The name of the fuzz target.
    pub target: &'static str,
    /// One value of each axis of the target's profile.
    pub values: Vec<&'static AxisValue>,
    /// The encoded input.
    pub data: Vec<u8>,
}

/// The database each backend value selects.
const BACKEND_DATABASES: [(&AxisValue, DatabaseKind); 6] = [
    (&reach_audit::BACKEND_ANY, DatabaseKind::Any),
    (&reach_audit::BACKEND_CURRENT, DatabaseKind::Current),
    (
        &reach_audit::BACKEND_IMMUTABLE_STANDARD,
        DatabaseKind::ImmutableStandard,
    ),
    (
        &reach_audit::BACKEND_IMMUTABLE_COMPACT,
        DatabaseKind::ImmutableCompact,
    ),
    (
        &reach_audit::BACKEND_KEYLESS_STANDARD,
        DatabaseKind::KeylessStandard,
    ),
    (
        &reach_audit::BACKEND_KEYLESS_COMPACT,
        DatabaseKind::KeylessCompact,
    ),
];

/// Whether `row` takes `value`.
fn takes(row: &[&AxisValue], value: &AxisValue) -> bool {
    row.iter().any(|taken| taken.name == value.name)
}

/// The database of `row`: the one its backend value selects, else `any`.
fn covering_database(row: &[&AxisValue]) -> DatabaseKind {
    BACKEND_DATABASES
        .iter()
        .find(|(value, _)| takes(row, value))
        .map_or(DatabaseKind::Any, |(_, kind)| *kind)
}

/// The pruning of `row`'s candidate `candidate`: none for pruning off,
/// controls varied by the candidate otherwise.
fn covering_prune(row: &[&AxisValue], candidate: usize) -> Option<PruneControls> {
    prune(!takes(row, &reach_audit::PRUNE_OFF), candidate)
}

/// The restart count of `row`'s candidate `candidate`: one under pruning
/// with a progress check, which holds at most one vulnerable identity, two
/// or three under safety-only pruning, which needs two, and one to three
/// otherwise.
fn covering_restarts(row: &[&AxisValue], candidate: usize) -> u8 {
    if takes(row, &reach_audit::PRUNE_ON) {
        1
    } else if takes(row, &reach_audit::PRUNE_SAFETY_ONLY) {
        2 + byte(candidate % 2)
    } else {
        1 + byte(candidate % 3)
    }
}

/// The restart input of `row`'s candidate `candidate` with the tape
/// `raw_bytes`: two required heights, the term of the row index `index`.
fn covering_db_restarts(
    row: &[&AxisValue],
    index: usize,
    candidate: usize,
    raw_bytes: Vec<u8>,
) -> StatefulDbRestartsFuzzInput {
    StatefulDbRestartsFuzzInput {
        database: covering_database(row),
        required_heights: 2,
        term_length: term(index),
        restarts: covering_restarts(row, candidate),
        prune: covering_prune(row, candidate),
        raw_bytes,
    }
}

/// The encoded candidate `candidate` of row `index` of the target `name`,
/// `row`, with the keyed tape `tape` and, for a clogged target, a keyed plan
/// slot.
fn covering_candidate(
    name: &str,
    row: &[&AxisValue],
    index: usize,
    candidate: usize,
    tape: Vec<u8>,
) -> Vec<u8> {
    match name {
        "stateful_cert_mock_restarts_db" | "stateful_cert_mock_torn_crash_db" => {
            covering_db_restarts(row, index, candidate, tape).encode()
        }
        "stateful_cert_mock_restarts_db_clog" => {
            let mut slot = [0; PLAN_SLOT_BYTES];
            slot.copy_from_slice(
                &SeedRng::new(&format!("{name}/covering-slot/{candidate}"), index)
                    .bytes(PLAN_SLOT_BYTES),
            );
            net_faults(covering_db_restarts(row, index, candidate, tape)).encode_with_slot(slot)
        }
        "stateful_cert_mock_restarts" => StatefulRestartsFuzzInput {
            required_heights: 2,
            term_length: term(index),
            restarts: covering_restarts(row, candidate),
            prune: covering_prune(row, candidate),
            raw_bytes: tape,
        }
        .encode(),
        "stateful_cert_mock_rollback_db" => StatefulRollbackDbFuzzInput {
            database: covering_database(row),
            required_heights: 2,
            term_length: term(index),
            prune: covering_prune(row, candidate),
            raw_bytes: tape,
        }
        .encode(),
        _ => unreachable!("{name} has no joint profile"),
    }
}

/// Whether the decode-mode labels `labels` take every value of `row` and the
/// heal mode of its class: safety-only exactly when the row has a
/// safety-only value.
fn decodes_to(labels: &BTreeMap<&'static str, u64>, row: &[&AxisValue]) -> bool {
    let reached = |label: &str| labels.contains_key(label);
    let heal = if row.iter().any(|value| value.safety_only) {
        glue::HEAL_SAFETY_ONLY
    } else {
        glue::HEAL_PROGRESS
    };
    reached(heal) && row.iter().all(|value| value.holds(reached))
}

/// The seed of row `index` of the target `name`, `row`: its first keyed
/// candidate whose decode-mode labels take the row ([`decodes_to`]).
fn covering_seed(name: &'static str, index: usize, row: Vec<&'static AxisValue>) -> CoveringSeed {
    let target = reach_audit::TARGETS
        .iter()
        .find(|target| target.profile.target == name)
        .expect("a profiled target");
    for candidate in 0..COVERING_CANDIDATES {
        let tape =
            SeedRng::new(&format!("{name}/covering/{candidate}"), index).bytes(COVERING_TAPE);
        let data = covering_candidate(name, &row, index, candidate, tape);
        let (labels, _) = audit::run_one(target, audit::Mode::Decode, &data);
        if decodes_to(&labels, &row) {
            return CoveringSeed {
                target: name,
                values: row,
                data,
            };
        }
    }
    panic!("no candidate of {name} takes {row:?}");
}

/// The covering seeds of every target with a joint profile
/// ([`reach_audit::JOINTS`]): one seed per row of the profile's 2-wise
/// covering array ([`JointProfile::covering_rows`]), each the first keyed
/// candidate that decodes to its row and to the heal mode of its class, so a
/// batch of the rows' executed runs can witness every valid cell.
///
/// [`JointProfile::covering_rows`]: commonware_consensus_fuzz_core::reach::JointProfile::covering_rows
pub fn covering_seeds() -> Vec<CoveringSeed> {
    reach_audit::JOINTS
        .iter()
        .flat_map(|joint| {
            joint
                .profile
                .covering_rows()
                .into_iter()
                .enumerate()
                .map(|(index, row)| covering_seed(joint.target, index, row))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stateful::reach::labels::oracle;
    use commonware_consensus_fuzz_core::{
        reach::{CampaignReport, Gap, JointProfile, JointWitnesses},
        seed_gen::{
            BATCH_COUNTS, DEFAULT_COUNT, MAX_COUNT, Verify, check_batch, fuzz_target_names,
        },
    };
    use std::{collections::BTreeSet, path::PathBuf};

    fn target(name: &str) -> &'static SeedTarget {
        TARGETS
            .iter()
            .find(|target| target.name == name)
            .expect("a registered target")
    }

    #[test]
    fn seed_gen_registers_every_fuzz_target_once() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fuzz_targets");
        let names: BTreeSet<String> = TARGETS.iter().map(|t| t.name.to_string()).collect();
        assert_eq!(names.len(), TARGETS.len(), "a target is registered twice");
        assert_eq!(names, fuzz_target_names(&dir).unwrap());
    }

    #[test]
    fn seed_gen_is_repeatable() {
        for target in &TARGETS {
            assert_eq!(
                (target.generate)(DEFAULT_COUNT),
                (target.generate)(DEFAULT_COUNT),
                "{}",
                target.name
            );
        }
    }

    /// The prefix lengths match the inputs' own encoders, and a clogged
    /// input's encoder writes its slot where the inspectors read it.
    #[test]
    fn seed_gen_prefixes_match_the_encoders() {
        let empty = |encoded: Vec<u8>| encoded.len();
        assert_eq!(
            empty(StatefulTwinsFuzzInput::decode(&[]).encode()),
            TWINS_PREFIX
        );
        assert_eq!(
            empty(StatefulTwinsDbFuzzInput::decode(&[]).encode()),
            TWINS_DB_PREFIX
        );
        assert_eq!(
            empty(StatefulRestartsFuzzInput::decode(&[]).encode()),
            RESTARTS_PREFIX
        );
        assert_eq!(
            empty(StatefulDbRestartsFuzzInput::decode(&[]).encode()),
            DB_RESTARTS_PREFIX
        );
        assert_eq!(
            empty(StatefulRollbackDbFuzzInput::decode(&[]).encode()),
            ROLLBACK_PREFIX
        );
        assert_eq!(
            empty(StatefulStateSyncFuzzInput::decode(&[]).encode()),
            STATE_SYNC_PREFIX
        );
        assert_eq!(
            empty(StatefulDbSyncFuzzInput::decode(&[]).encode()),
            DB_SYNC_PREFIX
        );
        assert_eq!(
            empty(StatefulClusterN7FuzzInput::decode(&[]).encode()),
            CLUSTER_N7_PREFIX
        );
        // The probe header, then an event count of zero.
        assert_eq!(
            empty(StatefulProbeFuzzInput::decode(&[]).encode()),
            PROBE_PREFIX + 1
        );
        let slot = [0xa5; PLAN_SLOT_BYTES];
        let encoded = StatefulDbRestartsClogFuzzInput::decode(&[]).encode_with_slot(slot);
        assert_eq!(encoded.len(), DB_RESTARTS_CLOG_PREFIX);
        assert_eq!(encoded[StatefulDbRestartsClogFuzzInput::SLOT], slot);
        let encoded = StatefulMultiEpochClogFuzzInput::decode(&[]).encode_with_slot(slot);
        assert_eq!(encoded.len(), MULTI_EPOCH_PREFIX);
        assert_eq!(encoded[StatefulMultiEpochClogFuzzInput::SLOT], slot);
    }

    /// Every batch of every upload size, and the largest batch, decodes to
    /// distinct parameters and raw bytes, lies in the size bounds and reaches
    /// every required axis: every database on the database targets, every set
    /// shape, temporary and persistent net faults and every transfers block
    /// kind among them.
    #[test]
    fn seed_gen_batches_pass_the_decode_checks() {
        for count in BATCH_COUNTS.chain([MAX_COUNT]) {
            for target in &TARGETS {
                let name = format!("{} at {count}", target.name);
                let seeds = (target.generate)(count);
                assert_eq!(seeds.len(), count, "{name}");
                let report = check_batch(target, &seeds, Verify::Decode);
                assert!(report.passed(), "{name}: {:?}", report.failures);
                assert_eq!(report.unique_params, count, "{name}");
                assert_eq!(report.unique_raw_bytes, count, "{name}");
                assert!(report.missing_axes.is_empty(), "{name}");
                for seed in &seeds {
                    assert!(
                        (MIN_SEED_BYTES..=MAX_SEED_BYTES).contains(&seed.len()),
                        "{name}"
                    );
                    assert!(seed.len() >= target.shortest(), "{name}");
                }
            }
        }
        for (name, required) in [
            ("stateful_cert_mock_twins_db", &DATABASE_AXES[..]),
            ("stateful_cert_mock_twins_coding_db", &DATABASE_AXES[..]),
            ("stateful_cert_mock_restarts_db", &DATABASE_AXES[..]),
            ("stateful_cert_mock_restarts_db_clog", &DATABASE_AXES[..]),
            ("stateful_cert_mock_rollback_db", &DATABASE_AXES[..]),
            ("stateful_cert_mock_cluster_n7", &DATABASE_AXES[..]),
            ("stateful_db_sync", &DB_SYNC_AXES[..8]),
            (
                "stateful_cert_mock_restarts_db_clog",
                &["glue_heal_temporary", "glue_heal_persistent"][..],
            ),
            (
                "stateful_cert_mock_multi_epoch",
                &["glue_heal_temporary", "glue_heal_persistent"][..],
            ),
            (
                "transfers_invariants",
                &[
                    "transfers_block_verify",
                    "transfers_block_build",
                    "transfers_block_bulk",
                ][..],
            ),
        ] {
            let target = target(name);
            let reached: BTreeSet<String> = (target.generate)(DEFAULT_COUNT)
                .iter()
                .flat_map(|seed| (target.inspect)(seed).unwrap().axes)
                .collect();
            for axis in required {
                assert!(reached.contains(*axis), "{name} misses {axis}");
            }
        }
    }

    /// The fresh heights follow the probe target's epoch layout: heights 1 to
    /// 3 lie in the two epochs the discovering probe verifies, and height 1,
    /// in epoch 0, is stale under minimum epoch 1. Every fourth probe seed
    /// from the first of every batch decodes, as the target decodes it, to
    /// every source attached and a subscription, then the release of two
    /// distinct verifiable sources at fresh heights, the `f + 1` sample a
    /// floor needs. Decode only: no run executes.
    #[test]
    fn every_fourth_probe_seed_releases_a_floor_sample() {
        assert_eq!(fresh_heights(0), 1..=3);
        assert_eq!(fresh_heights(1), 2..=3);
        let setup = [
            ProbeEvent::Attach { node: 1 },
            ProbeEvent::Attach { node: 2 },
            ProbeEvent::Attach { node: 3 },
            ProbeEvent::Subscribe,
        ];
        for count in BATCH_COUNTS.chain([MAX_COUNT]) {
            let seeds = (target("stateful_probe").generate)(count);
            for (i, seed) in seeds.iter().enumerate() {
                let input: StatefulProbeFuzzInput = decoded(seed).unwrap();
                if !resolves_floor(i) {
                    continue;
                }
                let (attached, releases) = input.events.split_at(setup.len());
                assert_eq!(attached, setup, "seed {i} of {count}");
                let released: BTreeSet<u8> = releases
                    .iter()
                    .map(|event| match event {
                        ProbeEvent::Release { source } => *source,
                        other => panic!("seed {i} of {count}: {other:?}"),
                    })
                    .collect();
                assert_eq!(released.len(), 2, "seed {i} of {count}");
                for source in released {
                    let source = usize::from(source);
                    assert!(!input.unverifiable[source], "seed {i} of {count}");
                    assert!(
                        fresh_heights(input.minimum_epoch).contains(&input.sources[source]),
                        "seed {i} of {count}"
                    );
                }
            }
        }
    }

    /// The smallest upload batch crosses the fields that move independently:
    /// an unpruned seed whose clogs heal at GST on both clogged targets (with
    /// network faults on the multi-epoch one), every sustained and abstain
    /// pair of the Twins lanes, and on the committee target every committee
    /// with an unpruned seed that restarts, a pruned one that restarts and a
    /// pruned one that does not.
    #[test]
    fn seed_gen_batches_cross_their_fields() {
        let count = *BATCH_COUNTS.start();
        let seeds = |name: &str| (target(name).generate)(count);
        let crossed: BTreeSet<(String, bool, bool)> = seeds("stateful_cert_mock_cluster_n7")
            .iter()
            .map(|seed| StatefulClusterN7FuzzInput::decode(seed))
            .map(|input| {
                (
                    input.committee.to_string(),
                    input.prune.is_some(),
                    input.restarts > 0,
                )
            })
            .collect();
        for committee in Committee::ALL {
            for case in [(false, true), (true, true), (true, false)] {
                assert!(
                    crossed.contains(&(committee.to_string(), case.0, case.1)),
                    "{committee} {case:?}"
                );
            }
        }
        assert!(
            seeds("stateful_cert_mock_restarts_db_clog")
                .iter()
                .map(|seed| StatefulDbRestartsClogFuzzInput::decode(seed))
                .any(|input| input.inner.prune.is_none()
                    && !input.clogs.clogs().is_empty()
                    && input.heal_at_gst)
        );
        assert!(
            seeds("stateful_cert_mock_multi_epoch")
                .iter()
                .map(|seed| StatefulMultiEpochClogFuzzInput::decode(seed))
                .any(|input| input.inner.network_faults
                    && input.inner.prune.is_none()
                    && !input.clogs.clogs().is_empty()
                    && input.heal_at_gst)
        );
        let pairs: BTreeSet<(bool, bool)> = seeds("stateful_cert_mock_twins")
            .iter()
            .map(|seed| StatefulTwinsFuzzInput::decode(seed))
            .map(|input| (input.sustained, input.faults.abstain_verification))
            .collect();
        assert_eq!(pairs.len(), 4, "{pairs:?}");
    }

    /// An inspector returns for an input of any length, even one too short to
    /// hold its prefix or plan slot.
    #[test]
    fn seed_gen_inspectors_take_short_inputs() {
        for target in &TARGETS {
            for len in [0, 1, 4, 5, 16, 20, 21] {
                let _ = (target.inspect)(&vec![0; len]);
                let _ = (target.inspect)(&vec![0xff; len]);
            }
        }
    }

    /// The first transfers seed runs through the harness moved out of its
    /// fuzz target.
    #[test]
    fn seed_gen_first_seeds_execute() {
        let target = target("transfers_invariants");
        let seeds = (target.generate)(DEFAULT_COUNT);
        (target.execute)(&seeds[0]);
    }

    /// The first transfers seed passes the determinism check of
    /// `glue_minifuzz`: its run records a digest, which reaches the capture
    /// of `commonware_consensus_fuzz_core::run_digest`, and two runs record
    /// the same digests.
    #[test]
    fn transfers_runs_twice_with_equal_run_digests() {
        let target = target("transfers_invariants");
        let seed = (target.generate)(1).swap_remove(0);
        let digests = run_digest::run_twice(|| (target.execute)(&seed));
        assert!(!digests.is_empty(), "no run digest");
        assert!(
            digests.iter().all(|digest| !digest.is_empty()),
            "{digests:?}"
        );
    }

    /// Every registered target records a run digest on its first seed, so a
    /// determinism check of `glue_minifuzz` compares more than whether each
    /// run panicked.
    #[commonware_macros::test_group("slow")]
    #[test]
    fn every_minifuzz_target_records_a_run_digest() {
        for target in &TARGETS {
            let seed = (target.generate)(1).swap_remove(0);
            let ((), digests) = run_digest::capture(|| (target.execute)(&seed));
            assert!(!digests.is_empty(), "{}: no run digest", target.name);
            assert!(
                digests.iter().all(|digest| !digest.is_empty()),
                "{}: an empty run digest",
                target.name
            );
        }
    }

    /// The valid cells of `profile`: the names of each cell's values, and
    /// whether the cell has a safety-only value.
    fn valid_cells(profile: &'static JointProfile) -> BTreeSet<(Vec<&'static str>, bool)> {
        JointWitnesses::new(profile)
            .cells()
            .into_iter()
            .filter(|cell| cell.excluded.is_none())
            .map(|cell| (cell.values, cell.safety_only))
            .collect()
    }

    /// Whether `row` takes every value of the cell `names`, and has a
    /// safety-only value exactly when the cell has one (`safety_only`).
    fn row_witnesses(row: &[&AxisValue], (names, safety_only): &(Vec<&str>, bool)) -> bool {
        names
            .iter()
            .all(|name| row.iter().any(|value| value.name == *name))
            && row.iter().any(|value| value.safety_only) == *safety_only
    }

    /// Every target profile is valid and takes its values from the Glue mode
    /// space, whose valid cells are those of the target profiles together.
    /// Every covering row of a target profile is valid in the Glue mode
    /// space, and every valid cell of the profile lies in one of its rows.
    #[test]
    fn the_glue_covering_rows_cover_every_valid_cell() {
        let space = &reach_audit::GLUE_MODES;
        assert_eq!(space.validate(), Ok(()));
        let values: Vec<_> = space.axes.iter().flat_map(|axis| axis.values).collect();
        let mut union = BTreeSet::new();
        for joint in &reach_audit::JOINTS {
            let profile = joint.profile;
            assert_eq!(profile.validate(), Ok(()), "{}", profile.name);
            for value in profile.axes.iter().flat_map(|axis| axis.values) {
                assert!(values.contains(&value), "{}: {}", profile.name, value.name);
            }
            for exclusion in profile.excluded {
                assert!(space.excluded.contains(exclusion), "{}", profile.name);
            }
            let cells = valid_cells(profile);
            let rows = profile.covering_rows();
            for row in &rows {
                for (index, first) in row.iter().enumerate() {
                    for second in &row[index + 1..] {
                        assert!(
                            space.exclusion(first.name, second.name).is_none(),
                            "{}: {row:?}",
                            profile.name
                        );
                    }
                }
            }
            for cell in &cells {
                assert!(
                    rows.iter().any(|row| row_witnesses(row, cell)),
                    "no row of {} witnesses {cell:?}",
                    profile.name
                );
            }
            union.extend(cells);
        }
        assert_eq!(union, valid_cells(space));
    }

    /// The reach counts of a run that takes every value of `row` and passed
    /// its checks: each value's `all` labels and first `any` label, the
    /// end-of-run safety label and the verdict of the row's class.
    fn passed_row(row: &[&AxisValue]) -> BTreeMap<&'static str, u64> {
        let mut labels: BTreeMap<&'static str, u64> = row
            .iter()
            .flat_map(|value| value.all.iter().chain(value.any.first()))
            .map(|label| (*label, 1))
            .collect();
        for value in row {
            assert!(
                value.holds(|label| labels.contains_key(label)),
                "{} of {row:?}",
                value.name
            );
        }
        let verdict = if row.iter().any(|value| value.safety_only) {
            oracle::LIVENESS_SAFETY_ONLY
        } else {
            oracle::LIVENESS_CHECKED
        };
        labels.insert(oracle::SAFETY_MEASURED, 1);
        labels.insert(verdict, 1);
        labels
    }

    /// The cells of `profile` that `runs`, each a run's reach counts, leave
    /// without a witness, with their gaps.
    fn missing(
        profile: &'static JointProfile,
        runs: impl IntoIterator<Item = BTreeMap<&'static str, u64>>,
    ) -> BTreeMap<Vec<&'static str>, Gap> {
        let mut report = CampaignReport::with_joint(profile.name, profile);
        for run in runs {
            report.record_run(0, None, &run, &BTreeMap::new());
        }
        report
            .missing_pairs()
            .expect("a joint report")
            .into_iter()
            .map(|cell| (cell.values, cell.gap))
            .collect()
    }

    /// Audit-gate unit test on constructed reach counts: one run per covering
    /// row of the torn-crash profile, each taken as passing its checks
    /// ([`passed_row`]), witnesses every valid cell. With the runs that both
    /// crash the whole runtime and run the `current` backend taken as failed,
    /// so with no oracle label, the gate names the cells only they witness as decoded only, the
    /// `current` torn-crash cell among them, and without those runs as not
    /// reached. No run executes.
    #[test]
    fn the_joint_gate_names_the_cells_a_corpus_leaves_unwitnessed() {
        let profile = &reach_audit::TORN_CRASH_MODES;
        let runs: Vec<_> = profile
            .covering_rows()
            .iter()
            .map(|row| passed_row(row))
            .collect();
        assert_eq!(missing(profile, runs.clone()), BTreeMap::new());

        let planted = |labels: &BTreeMap<&str, u64>| {
            [&reach_audit::BACKEND_CURRENT, &reach_audit::TORN_CRASH]
                .iter()
                .all(|value| value.holds(|label| labels.contains_key(label)))
        };
        let failed: Vec<_> = runs
            .iter()
            .map(|labels| {
                let mut labels = labels.clone();
                if planted(&labels) {
                    labels.retain(|label, _| !label.starts_with("oracle_"));
                }
                labels
            })
            .collect();
        let caught = missing(profile, failed);
        let cell = vec![
            reach_audit::BACKEND_CURRENT.name,
            reach_audit::TORN_CRASH.name,
        ];
        assert_eq!(caught.get(&cell), Some(&Gap::DecodedOnly), "{caught:?}");
        assert!(
            caught.values().all(|gap| *gap == Gap::DecodedOnly),
            "{caught:?}"
        );
        let kept = missing(
            profile,
            runs.iter().filter(|labels| !planted(labels)).cloned(),
        );
        assert_eq!(
            kept.keys().collect::<Vec<_>>(),
            caught.keys().collect::<Vec<_>>()
        );
        assert!(kept.values().all(|gap| *gap == Gap::NotReached), "{kept:?}");
    }
}
