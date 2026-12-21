//! Differential ordering: slot streams and symbolic expansion, resumed from random cuts, against
//! an explicitly sorted order.

use super::{Cut, Expansion, FinalSweep, Lanes, Slot, SlotStream, SweepFact};
use crate::{
    multimmit::{
        epoch::cut::{PaymentCut, payment_cut},
        fuzz::ByteSchedule,
        types::{BlockRef, ChainId, TipRecord},
    },
    types::Height,
};
use commonware_cryptography::{Hasher, Sha256, sha256::Digest};
use std::{collections::BTreeMap, sync::Arc};

/// A slot coordinate: chain index and height.
pub(super) type Coordinate = (usize, u64);

/// Returns the deterministic test block at `height` on `chain`.
pub(super) fn reference(chain: usize, height: u64) -> BlockRef<Digest> {
    BlockRef::new(
        ChainId::new(chain as u32),
        Height::new(height),
        Sha256::hash(&[
            b"marshal history",
            &(chain as u32).to_be_bytes(),
            &height.to_be_bytes(),
        ]),
    )
}

/// Returns the frontier of test blocks at `heights`, one per chain.
pub(super) fn frontier(heights: &[u64]) -> Vec<BlockRef<Digest>> {
    heights
        .iter()
        .enumerate()
        .map(|(chain, height)| reference(chain, *height))
        .collect()
}

/// Returns the coordinate of `slot`.
pub(super) const fn coordinate(slot: Slot<Digest>) -> Coordinate {
    (slot.tip().chain().get() as usize, slot.height().get())
}

/// Returns each chain's maximum height among the `remaining` slot coordinates.
pub(super) fn remaining_maxima(remaining: &[Coordinate], chains: usize) -> Vec<Option<Height>> {
    let mut maxima = vec![None; chains];
    for &(chain, height) in remaining {
        let maximum = &mut maxima[chain];
        *maximum = Some(maximum.unwrap_or(Height::zero()).max(Height::new(height)));
    }
    maxima
}

/// Returns the expected order by sorting real slots and stopping holes on one (pass, offset,
/// chain) key and ending at the first hole. The payment pass sorts first, then pass A and pass B
/// of the ordinary chains. Payment chains have no holes, and without `settled` no chain has one.
fn explicit_order(
    base: &[u64],
    target: &[u64],
    proposed: &[u64],
    settled: Option<&[bool]>,
    payment: &[bool],
) -> Vec<Coordinate> {
    let mut events = Vec::new();
    for chain in 0..base.len() {
        if payment[chain] {
            for height in base[chain] + 1..=target[chain] {
                events.push(((0, height - base[chain], chain), Some((chain, height))));
            }
            continue;
        }
        let boundary = target[chain].min(proposed[chain]);
        for height in base[chain] + 1..=target[chain] {
            let pass = if height <= boundary { 1 } else { 2 };
            let offset = height - base[chain];
            events.push(((pass, offset, chain), Some((chain, height))));
        }
        if let Some(settled) = settled {
            if target[chain] < proposed[chain] {
                events.push(((1, boundary - base[chain] + 1, chain), None));
            }
            if !settled[chain] {
                events.push(((2, target[chain] - base[chain] + 1, chain), None));
            }
        }
    }
    events.sort_unstable_by_key(|(key, _)| *key);
    events
        .into_iter()
        .map(|(_, value)| value)
        .take_while(Option::is_some)
        .flatten()
        .collect()
}

/// Checks that `stream` yields exactly `expected`, with exact remaining maxima at every step.
fn check_stream(mut stream: SlotStream<Digest>, expected: &[Coordinate], chains: usize) {
    for position in 0..=expected.len() {
        assert_eq!(
            stream.maxima(),
            remaining_maxima(&expected[position..], chains)
        );
        if position == expected.len() {
            break;
        }
        assert_eq!(coordinate(stream.next().unwrap()), expected[position]);
    }
    assert!(stream.next().is_none());
    assert!(stream.next().is_none());
    assert_eq!(stream.maxima(), vec![None; chains]);
}

/// Checks slot streams and the symbolic expansion, resumed from a random cut in every round,
/// against the explicit order.
pub(crate) fn exercise(input: &[u8]) {
    closing_suffix(input);
    let mut schedule = ByteSchedule::cycling(input);
    let mut next = || schedule.index();
    let chains = 2 + next() % 7;
    let mut base = (0..chains).map(|_| next() as u64).collect::<Vec<_>>();

    // Half the epochs run without payment chains.
    let payment = if next() % 2 == 0 {
        vec![false; chains]
    } else {
        (0..chains).map(|_| next() % 3 == 0).collect::<Vec<_>>()
    };
    let lanes = Lanes::new(payment.iter().copied());
    let mut emitted = base.clone();
    let mut history = Sha256::hash(&[b"initial history"]);
    let mut expected_delivery = Vec::new();
    let mut order_cut = Cut::new(
        history,
        frontier(&base).into(),
        base.iter().map(|height| Height::new(*height)).collect(),
    )
    .unwrap();
    let mut expanded = Vec::new();
    for _ in 0..2 + next() % 10 {
        let round_start = expected_delivery.len();
        let target = base
            .iter()
            .map(|height| height + (next() % 10) as u64)
            .collect::<Vec<_>>();
        let proposed = base
            .iter()
            .map(|height| height + (next() % 12) as u64)
            .collect::<Vec<_>>();
        let settled = (0..chains).map(|_| next() % 2 == 0).collect::<Vec<_>>();
        let proposed_heights = proposed
            .iter()
            .map(|height| Height::new(*height))
            .collect::<Vec<_>>();

        // The sweep and the full stream match the explicit order.
        let sweep_order = explicit_order(&base, &target, &proposed, Some(&settled), &payment);
        let horizontal_order = explicit_order(&base, &target, &proposed, None, &payment);
        let sweep = FinalSweep::new(
            &frontier(&base),
            frontier(&target),
            &proposed_heights,
            settled.clone(),
            &lanes,
        )
        .unwrap();
        assert_eq!(sweep.planned(), sweep_order.len() as u64);

        // The halt flag reports deferred target blocks. A hole after every real slot defers none.
        assert_eq!(sweep.halted(), sweep_order.len() < horizontal_order.len());
        check_stream(sweep.into_stream(), &sweep_order, chains);
        check_stream(
            SlotStream::new(
                &frontier(&base),
                &frontier(&target),
                &proposed_heights,
                &lanes,
            )
            .unwrap(),
            &horizontal_order,
            chains,
        );

        // The round's order is the sweep, then the opening of the next record. Each slot is
        // emitted once, at the next height of its chain.
        for &(chain, height) in sweep_order.iter().chain(&horizontal_order) {
            if height > emitted[chain] {
                assert_eq!(height, emitted[chain] + 1);
                emitted[chain] = height;
                expected_delivery.push((chain, height));
            }
        }
        assert_eq!(emitted, target);

        // The symbolic expansion yields the same dense sequence, also when resumed from the cut
        // it reached part way through.
        let record = TipRecord::new(history, frontier(&target), proposed_heights.clone()).unwrap();
        let commitment = record.commitment::<Sha256>();
        let fact = Arc::new(SweepFact::new(frontier(&target), proposed_heights, settled).unwrap());
        let record = Arc::new(record);
        let end = order_cut
            .sweep(&fact, &lanes)
            .unwrap()
            .open(commitment, &record)
            .unwrap();
        let round = expected_delivery.len() - round_start;
        let stop = next() % (round + 1);
        let mut expansion = Expansion::new(order_cut.clone(), lanes.clone());
        expansion.sweep(Arc::clone(&fact));
        expansion.open(commitment, Arc::clone(&record));
        for _ in 0..stop {
            let position = expansion.next_position().unwrap().unwrap();
            assert_eq!(position.index, expansion.cut().index());
            expanded.push((position.chain().get() as usize, position.height.get()));
        }
        let mut resumed = Expansion::new(expansion.cut().clone(), lanes.clone());

        // A cut part way through a round still names the previous record. Re-queueing the
        // sweep is harmless because the cut already covers whatever of it was emitted.
        if expansion.cut().history() != commitment {
            resumed.sweep(fact);
            resumed.open(commitment, record);
        }
        while let Some(position) = resumed.next_position().unwrap() {
            assert_eq!(position.index, resumed.cut().index());
            expanded.push((position.chain().get() as usize, position.height.get()));
        }
        assert!(resumed.is_idle());
        order_cut = resumed.cut().clone();
        assert_eq!(order_cut, end);
        assert_eq!(order_cut.history(), commitment);
        assert_eq!(order_cut.index(), target.iter().sum::<u64>());
        assert_eq!(expanded, expected_delivery);
        history = commitment;
        base = target;
    }
}

/// Checks the payment tail reducer against an explicit oracle.
///
/// The oracle enumerates each signer's path across honest and rival forks. The bounded reducer
/// sees only the path tops and the parent links supplied to it, and both its incremental and its
/// one-call form must match the oracle.
fn closing_suffix(input: &[u8]) {
    let mut bytes = ByteSchedule::cycling(input);
    let faults = bytes.index() % 4;
    let participants = 5 * faults + 1 + bytes.index() % 5;
    let voters = participants - faults;
    let threshold = participants - 3 * faults;
    let chains = 1 + bytes.index() % 4;
    let mut expected_tips = Vec::with_capacity(chains);
    let mut expected_blocks = Vec::with_capacity(chains);
    let mut expected_tail_len = 0u64;
    let mut tops = BTreeMap::new();
    let mut parents = BTreeMap::new();
    let mut frozen = Vec::new();

    // Each voter extends every chain from its floor along a shared prefix, one of two branches
    // past `split`, or a rival fork. Blocks with at least `threshold` honest votes form the
    // expected tail.
    for chain in 0..chains {
        let floor = bytes.index() % 8;
        let split = bytes.index() % 8;
        let rival_heavy = floor != 0 && bytes.byte() & 3 == 0;
        let tip = reference(chain, floor as u64);
        frozen.push(tip);
        let mut support = BTreeMap::new();
        for _ in 0..voters {
            let branch = bytes.byte() % 2;
            let off_branch = floor != 0
                && if rival_heavy {
                    bytes.byte() & 3 != 0
                } else {
                    bytes.byte() & 3 == 0
                };
            let mut top = if off_branch {
                BlockRef::new(tip.chain(), tip.height(), Sha256::hash(&[b"rival"]))
            } else {
                tip
            };
            let count = bytes.index() % 12;
            for step in 1..=count {
                let height = floor + step;
                let fork = if off_branch {
                    2
                } else if step > split {
                    branch
                } else {
                    0
                };
                let block = BlockRef::new(
                    tip.chain(),
                    Height::new(height as u64),
                    Sha256::hash(&[&[chain as u8, height as u8, fork]]),
                );
                parents.insert(block, top);
                if !off_branch {
                    *support.entry(block).or_insert(0usize) += 1;
                }
                top = block;
            }
            *tops.entry(top).or_insert(0usize) += 1;
        }
        let chain_blocks: Vec<_> = support
            .into_iter()
            .filter_map(|(block, count)| (count >= threshold).then_some(block))
            .collect();
        expected_tips.push(chain_blocks.last().copied().unwrap_or(tip));
        expected_tail_len += chain_blocks.len() as u64;
        expected_blocks.push(chain_blocks);
    }

    // Some parent links are provided up front and the rest are fetched on demand.
    let all_parents = parents.clone();
    let (provided, fetched): (BTreeMap<_, _>, BTreeMap<_, _>) =
        parents.into_iter().partition(|_| bytes.byte() & 1 != 0);

    // The incremental and one-call reducers agree with each other and with the oracle.
    let max_tops = tops.len();
    let mut incremental = PaymentCut::new(frozen.clone(), threshold, tops.clone()).unwrap();
    incremental.advance(&provided).unwrap();
    while let Some(block) = incremental.wants() {
        assert!(incremental.frontier_len() <= max_tops);
        incremental
            .supply_parent(fetched[&block], &provided)
            .unwrap();
    }
    let inc_result = incremental.finish().unwrap();
    let actual = payment_cut(&frozen, threshold, &provided, tops, |key| Ok(fetched[&key])).unwrap();
    assert_eq!(actual, inc_result);
    assert_eq!(actual.tips, expected_tips);
    assert_eq!(actual.tail_len, expected_tail_len);
    for (chain, &floor) in frozen.iter().enumerate() {
        let mut walk = Vec::new();
        let mut cursor = actual.tips[chain];
        while cursor != floor {
            walk.push(cursor);
            cursor = all_parents[&cursor];
        }
        walk.reverse();
        assert_eq!(walk, expected_blocks[chain]);
    }
}

#[cfg(test)]
mod tests {
    use super::exercise;
    use commonware_invariants::minifuzz;

    #[test]
    fn expansion_matches_explicit_order_across_resumed_cuts() {
        minifuzz::Builder::default()
            .with_search_limit(64)
            .test(|u| {
                let len = u.int_in_range(0usize..=1023)?;
                exercise(u.bytes(len)?);
                Ok(())
            });
    }
}
