//! Max-min fair bandwidth planner.
//!
//! The planner progressively fills a set of active flows to compute per-flow
//! transmission rates that respect both sender egress limits and receiver ingress limits
//! (to provide max-min fairness). The caller is responsible for advancing flow progress
//! according to the returned rates and invoking the planner whenever the active set
//! changes (for example when a message finishes or a new message arrives).

use commonware_utils::{BigRationalExt, time::NANOS_PER_SEC};
use num_rational::BigRational;
use num_traits::Zero;
use std::{cmp::Ordering, collections::BTreeMap, mem, time::Duration};

/// Minimal description of a simulated transmission path.
///
/// `delivered == false` means the flow only exercises the sender egress path (for example,
/// packets that will be dropped before they reach the recipient) so we avoid charging ingress
/// capacity for it.
pub struct Flow<P> {
    pub origin: P,
    pub recipient: P,
    pub delivered: bool,
}

/// Resulting per-flow throughput expressed as bytes/second.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Rate {
    Unlimited,
    Finite(BigRational),
}

/// Shared capacity constraint (either egress or ingress) tracked by the planner.
///
/// `remaining` tracks the unassigned bytes/second, `members` contains the flows that consume the
/// resource, and `active` counts how many of those flows are still eligible for additional
/// bandwidth in the current filling round.
#[derive(Debug)]
struct Resource {
    remaining: BigRational,
    members: Vec<usize>,
    active: usize,
}

impl Resource {
    fn new(limit: usize) -> Self {
        Self {
            remaining: BigRational::from_usize(limit),
            members: Vec::new(),
            active: 0,
        }
    }
}

/// Identifier used to deduplicate resource entries across flows.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Constraint<P> {
    Egress(P),
    Ingress(P),
}

/// Allocate bandwidth for a set of flows given some set of capacity constraints.
struct Planner<P> {
    /// All constrained resources participating in this planning step.
    resources: Vec<Resource>,
    /// Reverse index from `(peer, direction)` to the corresponding resource slot.
    indices: BTreeMap<Constraint<P>, usize>,
    /// Each flow can charge one egress cap and, on delivery, one ingress cap.
    flow_resources: Vec<[Option<usize>; 2]>,
    /// A rate is assigned once, when a constrained flow freezes. Others stay unlimited.
    rates: Vec<Rate>,
    /// Number of flows still taking part in the current filling round.
    active: usize,
    /// Shared fill level applied to every active flow.
    fill: BigRational,
}

impl<P: Ord> Planner<P> {
    /// Register the resources used by each flow in input order.
    fn new(
        flows: impl ExactSizeIterator<Item = Flow<P>>,
        mut egress_cap: impl FnMut(&P) -> Option<usize>,
        mut ingress_cap: impl FnMut(&P) -> Option<usize>,
    ) -> Self {
        let mut planner = Self {
            resources: Vec::new(),
            indices: BTreeMap::new(),
            flow_resources: Vec::with_capacity(flows.len()),
            rates: vec![Rate::Unlimited; flows.len()],
            active: 0,
            fill: BigRational::zero(),
        };

        for (flow_idx, flow) in flows.enumerate() {
            // Loss consumes the sender's bandwidth only.
            let limit = egress_cap(&flow.origin);
            let egress = planner.constrain(Constraint::Egress(flow.origin), limit);
            let ingress = if flow.delivered {
                let limit = ingress_cap(&flow.recipient);
                planner.constrain(Constraint::Ingress(flow.recipient), limit)
            } else {
                None
            };

            // Freezing walks from a saturated resource to its flows and back to both caps.
            let resources = [egress, ingress];
            for index in resources.into_iter().flatten() {
                let resource = &mut planner.resources[index];
                resource.members.push(flow_idx);
                resource.active += 1;
            }
            if egress.is_some() || ingress.is_some() {
                planner.active += 1;
            }
            planner.flow_resources.push(resources);
        }
        planner
    }

    /// Ensure a resource entry exists, returning its index if the resource is rate-limited.
    ///
    /// Unbounded resources return `None`, allowing callers to skip any additional bookkeeping for
    /// flows that touch them.
    fn constrain(&mut self, constraint: Constraint<P>, limit: Option<usize>) -> Option<usize> {
        if let Some(index) = self.indices.get(&constraint) {
            return Some(*index);
        }
        let limit = limit?;
        let idx = self.resources.len();
        self.resources.push(Resource::new(limit));
        self.indices.insert(constraint, idx);
        Some(idx)
    }

    /// Freeze all flows that rely on a saturated resource.
    ///
    /// Takes the resource's member vector directly because a saturated resource never serves
    /// active flows again.
    fn freeze(&mut self, res_idx: usize) {
        let members = mem::take(&mut self.resources[res_idx].members);
        for flow_idx in members {
            // Two resources can saturate in the same round. Freeze each flow once.
            if matches!(self.rates[flow_idx], Rate::Finite(_)) {
                continue;
            }

            // The flow's max-min allocation equals the current fill level.
            self.rates[flow_idx] = Rate::Finite(self.fill.clone());
            self.active -= 1;

            // The fill step charged this round. Count only unfrozen flows in the next one.
            for index in self.flow_resources[flow_idx].into_iter().flatten() {
                self.resources[index].active -= 1;
            }
        }
    }

    /// Run the progressive filling algorithm until every constrained flow is frozen.
    fn fill(&mut self) {
        while self.active > 0 {
            let mut limiting = Vec::new();
            let mut min_delta: Option<BigRational> = None;

            // Step 1: among all resources still serving active flows, locate the smallest per-flow
            // headroom (i.e. the next constraint that will be hit if we increase every active flow
            // uniformly).
            for (res_idx, resource) in self.resources.iter().enumerate() {
                if resource.active == 0 {
                    continue;
                }

                // No flow using a saturated resource can gain bandwidth this round.
                if resource.remaining.is_zero() {
                    limiting.clear();
                    limiting.push(res_idx);
                    min_delta = Some(BigRational::zero());
                    break;
                }

                let share = &resource.remaining / BigRational::from_usize(resource.active);
                match &min_delta {
                    None => {
                        // First candidate: provisionally treat it as the tightest constraint.
                        min_delta = Some(share);
                        limiting.clear();
                        limiting.push(res_idx);
                    }
                    Some(current) => match share.cmp(current) {
                        Ordering::Less => {
                            // Found a tougher constraint (lower headroom), so reset the limiting set.
                            min_delta = Some(share);
                            limiting.clear();
                            limiting.push(res_idx);
                        }
                        Ordering::Equal => limiting.push(res_idx),
                        Ordering::Greater => {
                            // This resource still has extra headroom relative to the current
                            // bottleneck, so we leave it out of the limiting set and let it
                            // keep contributing capacity in this round.
                        }
                    },
                }
            }

            // Step 2: if the limiting resources still have headroom, advance every active flow by
            // `delta`. If `delta` is zero we already exhausted a resource, so we skip the advance
            // and immediately freeze the affected flows instead.
            let delta = match min_delta {
                Some(delta) => delta,
                None => {
                    // Every active flow should have been tied to at least one limited resource.
                    assert_eq!(self.active, 0, "active flows without constraints");
                    break;
                }
            };
            if delta.is_zero() {
                for &res_idx in &limiting {
                    self.freeze(res_idx);
                }
                continue;
            }

            // Raise the shared fill level and charge every active resource for `delta`.
            // Because arithmetic is exact, the minimum-share resources in `limiting` are
            // precisely the active resources whose `remaining` reaches zero here.
            self.fill += &delta;
            for resource in &mut self.resources {
                if resource.active == 0 {
                    continue;
                }
                let usage = &delta * BigRational::from_usize(resource.active);
                resource.remaining -= usage;
            }

            // Step 3: freeze every flow touching the resources that just saturated so they are not
            // considered in the next iteration.
            for res_idx in limiting {
                debug_assert!(self.resources[res_idx].remaining.is_zero());
                self.freeze(res_idx);
            }
        }
    }
}

/// Computes a fair allocation for the provided `flows` in input order.
///
/// Each sender/receiver cap is modeled as a shared resource. Every flow registers
/// with the resources it touches, after which we perform progressive filling: raise
/// the rate of all unfrozen flows uniformly until a resource is depleted, freeze flows
/// using that resource, and repeat. This yields a deterministic, starvation-free assignment
/// that honors both ingress and egress limits.
pub fn allocate<P: Ord>(
    flows: impl ExactSizeIterator<Item = Flow<P>>,
    egress_cap: impl FnMut(&P) -> Option<usize>,
    ingress_cap: impl FnMut(&P) -> Option<usize>,
) -> Vec<Rate> {
    let mut planner = Planner::new(flows, egress_cap, ingress_cap);
    planner.fill();
    planner.rates
}

/// Time to finish the remaining bytes at a finite rate, rounded up to a nanosecond.
/// Returns `None` for zero throughput or a result above [Duration::MAX].
pub fn duration(rate: &BigRational, remaining: &BigRational) -> Option<Duration> {
    if rate.is_zero() {
        return None;
    }

    // Round up once so the event always settles at least one transfer.
    let seconds = remaining / rate;
    let nanos = seconds * BigRational::from_u128(NANOS_PER_SEC);
    let ns = nanos.ceil_to_u128()?;
    let secs = u64::try_from(ns / NANOS_PER_SEC).ok()?;
    let subsec_nanos = (ns % NANOS_PER_SEC) as u32;
    Some(Duration::new(secs, subsec_nanos))
}

/// Carry fractional progress across rate changes until all bytes have been sent.
pub fn transfer(rate: &BigRational, elapsed: Duration, remaining: &mut BigRational) {
    if elapsed.is_zero() || rate.is_zero() || remaining.is_zero() {
        return;
    }

    let elapsed = BigRational::from_frac_u128(elapsed.as_nanos(), NANOS_PER_SEC);
    let usage = rate * &elapsed;
    if usage >= *remaining {
        *remaining = BigRational::zero();
    } else {
        *remaining -= usage;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use num_rational::BigRational;

    fn constant(limit: usize) -> impl FnMut(&u8) -> Option<usize> {
        move |_| Some(limit)
    }

    fn unlimited() -> impl FnMut(&u8) -> Option<usize> {
        move |_| None
    }

    fn assert_rational_eq(r: &BigRational, num: u64, den: u64) {
        assert_eq!(r, &BigRational::from_frac_u64(num, den));
    }

    #[test]
    fn equal_share_on_single_egress() {
        let flows = [
            Flow {
                origin: 1,
                recipient: 10,
                delivered: true,
            },
            Flow {
                origin: 1,
                recipient: 11,
                delivered: true,
            },
        ];

        let allocations = allocate(flows.into_iter(), constant(1_000), unlimited());
        assert_eq!(allocations.len(), 2);

        for rate in &allocations {
            let Rate::Finite(ratio) = rate else {
                panic!("expected finite rate");
            };
            assert_rational_eq(ratio, 500, 1);
        }
    }

    #[test]
    fn ingress_cap_enforced() {
        let flows = [Flow {
            origin: 1,
            recipient: 5,
            delivered: true,
        }];

        let allocations = allocate(flows.into_iter(), unlimited(), constant(2_000));
        let rate = &allocations[0];
        let Rate::Finite(ratio) = rate else {
            panic!("expected finite rate");
        };
        assert_rational_eq(ratio, 2_000, 1);
    }

    #[test]
    fn unlimited_flow_finishes_immediately() {
        let flows = [Flow {
            origin: 1,
            recipient: 2,
            delivered: false,
        }];

        let allocations = allocate(flows.into_iter(), unlimited(), unlimited());
        assert_eq!(allocations[0], Rate::Unlimited);
    }

    #[test]
    fn transfer_accumulates_carry() {
        // Half a byte per second.
        let rate = BigRational::from_frac_u64(1, 2);
        let mut remaining = BigRational::from_u128(10);

        transfer(&rate, Duration::from_millis(500), &mut remaining);
        assert_eq!(remaining, BigRational::from_frac_u64(39, 4));

        transfer(&rate, Duration::from_millis(1500), &mut remaining);
        assert_eq!(remaining, BigRational::from_u128(9));
    }

    #[test]
    fn finish_duration_accounts_for_fractional_progress() {
        let rate = BigRational::from_frac_u64(1, 2);
        let initial = BigRational::from_u128(1);
        let mut partial = initial.clone();
        transfer(&rate, Duration::from_millis(500), &mut partial);
        assert_eq!(partial, BigRational::from_frac_u64(3, 4));

        let duration_full = duration(&rate, &initial).expect("finite duration");
        assert_eq!(duration_full, Duration::from_secs(2));

        let finish = duration(&rate, &partial).expect("finish duration");
        assert_eq!(finish, Duration::from_millis(1500));
        assert!(finish < duration_full);
    }

    #[test]
    fn duration_overflow() {
        // 9_223_372_036_854_775_808 bytes at 0.5 B/s = 18_446_744_073_709_551_616 s (> Duration::MAX).
        let huge = BigRational::from_u128(1u128 << 63);
        let half = BigRational::new(1u128.into(), 2u128.into());
        assert_eq!(duration(&half, &huge), None);
    }

    #[test]
    fn bandwidth_duration() {
        let rate = BigRational::from_u128(500);
        let time = duration(&rate, &BigRational::from_u128(1_000)).expect("finite time");
        assert_eq!(time.as_secs(), 2);
    }

    fn rate_of(rates: &[Rate], index: usize) -> BigRational {
        match &rates[index] {
            Rate::Finite(ratio) => ratio.clone(),
            Rate::Unlimited => panic!("unexpected unlimited rate"),
        }
    }

    #[test]
    fn three_peer_fair_sharing() {
        let flows = [
            Flow {
                origin: 'A',
                recipient: 'B',
                delivered: true,
            },
            Flow {
                origin: 'A',
                recipient: 'B',
                delivered: true,
            },
            Flow {
                origin: 'B',
                recipient: 'C',
                delivered: true,
            },
            Flow {
                origin: 'A',
                recipient: 'C',
                delivered: true,
            },
            Flow {
                origin: 'C',
                recipient: 'B',
                delivered: true,
            },
        ];

        let allocations = allocate(
            flows.into_iter(),
            |origin: &char| match origin {
                'A' => Some(1_000_000),
                'B' => Some(750_000),
                'C' => Some(100_000),
                _ => None,
            },
            |recipient: &char| match recipient {
                'A' => Some(500_000),
                'B' => Some(250_000),
                'C' => Some(1_000_000),
                _ => None,
            },
        );

        let rate_ab1 = rate_of(&allocations, 0);
        assert_rational_eq(&rate_ab1, 250_000, 3);

        let rate_ab2 = rate_of(&allocations, 1);
        assert_rational_eq(&rate_ab2, 250_000, 3);

        let rate_ac = rate_of(&allocations, 3);
        assert_rational_eq(&rate_ac, 500_000, 1);

        let rate_bc = rate_of(&allocations, 2);
        assert_rational_eq(&rate_bc, 500_000, 1);

        let rate_cb = rate_of(&allocations, 4);
        assert_rational_eq(&rate_cb, 250_000, 3);
    }

    #[test]
    fn upstream_bottleneck_propagates() {
        let flows = [
            Flow {
                origin: 'A',
                recipient: 'B',
                delivered: true,
            },
            Flow {
                origin: 'A',
                recipient: 'C',
                delivered: true,
            },
        ];

        let allocations = allocate(
            flows.into_iter(),
            |origin: &char| match origin {
                'A' => Some(1_000_000),
                'B' => Some(1_000_000),
                'C' => Some(1_000_000),
                _ => None,
            },
            |recipient: &char| match recipient {
                'A' => Some(500_000),
                'B' => Some(1_000),
                'C' => Some(500_000),
                _ => None,
            },
        );

        let rate_ab = rate_of(&allocations, 0);
        assert_rational_eq(&rate_ab, 1_000, 1);

        let rate_bc = rate_of(&allocations, 1);
        assert_rational_eq(&rate_bc, 500_000, 1);
    }

    #[test]
    fn limited_capacity_still_guarantees_fair_share() {
        let flows = [
            Flow {
                origin: 'A',
                recipient: 'B',
                delivered: true,
            },
            Flow {
                origin: 'A',
                recipient: 'C',
                delivered: true,
            },
        ];

        let allocations = allocate(
            flows.into_iter(),
            |origin: &char| match origin {
                'A' => Some(50_000),
                'B' => Some(1_000_000),
                'C' => Some(1_000_000),
                _ => None,
            },
            |recipient: &char| match recipient {
                'A' => Some(500_000),
                'B' => Some(1_000),
                'C' => Some(500_000),
                _ => None,
            },
        );

        let rate_ab = rate_of(&allocations, 0);
        assert_rational_eq(&rate_ab, 1_000, 1);

        let rate_bc = rate_of(&allocations, 1);
        assert_rational_eq(&rate_bc, 49_000, 1);
    }

    #[test]
    fn planner_skips_unlimited_resources() {
        let flows = [Flow {
            origin: 1u8,
            recipient: 2u8,
            delivered: true,
        }];

        let planner = Planner::new(flows.into_iter(), unlimited(), unlimited());

        assert!(planner.resources.is_empty());
        assert_eq!(planner.flow_resources, [[None, None]]);
        assert_eq!(planner.active, 0);
    }

    #[test]
    fn planner_tracks_shared_resource_membership() {
        let flows = [
            Flow {
                origin: 1u8,
                recipient: 10u8,
                delivered: true,
            },
            Flow {
                origin: 1u8,
                recipient: 11u8,
                delivered: true,
            },
        ];

        let planner = Planner::new(flows.into_iter(), constant(1_000), unlimited());

        let resources = &planner.resources;
        assert_eq!(resources.len(), 1);
        let resource = &resources[0];
        assert_eq!(resource.members, vec![0, 1]);
        assert_eq!(resource.active, 2);
        assert_eq!(planner.flow_resources, [[Some(0), None]; 2]);
    }

    #[test]
    fn planner_freeze_clears_active_counts() {
        let flows = [
            Flow {
                origin: 1u8,
                recipient: 2u8,
                delivered: true,
            },
            Flow {
                origin: 1u8,
                recipient: 3u8,
                delivered: true,
            },
        ];

        let mut planner = Planner::new(flows.into_iter(), constant(1_000), unlimited());
        assert_eq!(planner.active, 2);

        // Freezing the shared egress resource should freeze both flows and zero the counters.
        planner.freeze(0);

        let resources = &planner.resources;
        assert_eq!(resources[0].active, 0);
        assert_eq!(planner.active, 0);
        assert!(
            planner
                .rates
                .iter()
                .all(|rate| matches!(rate, Rate::Finite(value) if value.is_zero()))
        );
    }

    #[test]
    fn loopback_flow_respects_both_egress_and_ingress() {
        let flows = [Flow {
            origin: 'A',
            recipient: 'A',
            delivered: true,
        }];
        let allocations = allocate(flows.into_iter(), |_| Some(1_000), |_| Some(400));
        assert_rational_eq(&rate_of(&allocations, 0), 400, 1);
    }
}
