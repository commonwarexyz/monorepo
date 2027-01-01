//! Admission, scheduling and completion of manifest requests in arrival order.

use super::{Catalog, Config, Error, ForestId, Manifest, actor::Reply};
use commonware_cryptography::PublicKey;
use commonware_cryptography_wots_c::{Variant, consensus::EpochConfig};
use commonware_utils::{Participant, channel::fallible::OneshotExt as _, ordered::Set};
use std::{collections::BTreeMap, time::SystemTime};

/// Bound accepted GETs separately from consecutive local send failures.
/// Local backpressure must neither imply a solicited reply nor park a waiter forever.
const MAX_ATTEMPTS: u8 = 3;
const MAX_REJECTIONS: u8 = 3;

/// Fixed window limiting new manifest discoveries per source.
///
/// Charge the peer supplying the artifact before sending a `GET`. A faulty issuer
/// cannot exhaust the budget an honest relay needs to serve its manifests.
#[derive(Clone)]
struct Budget {
    start: SystemTime,
    used: usize,
}

impl Budget {
    fn reserve(&mut self, now: SystemTime, config: &Config) -> Result<(), SystemTime> {
        if now.duration_since(self.start).unwrap_or_default() >= config.interval {
            self.start = now;
            self.used = 0;
        }
        if self.used == config.burst.get() {
            return Err(self.start.checked_add(config.interval).unwrap_or(now));
        }
        self.used += 1;
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Phase {
    AwaitingBudget,
    // Keep accepting replies to earlier GETs while a retransmission is blocked.
    Backpressured { sent: u8, rejected: u8 },
    AwaitingResponse { sent: u8 },
}

struct Pending<P> {
    peer: P,
    id: ForestId,
    issuer: Participant,
    replies: Vec<Reply>,
    phase: Phase,
    deadline: SystemTime,
}

impl<P> Pending<P> {
    const fn solicited(&self) -> bool {
        match self.phase {
            Phase::AwaitingBudget => false,
            Phase::Backpressured { sent, .. } | Phase::AwaitingResponse { sent } => sent > 0,
        }
    }

    fn advance(
        &mut self,
        now: SystemTime,
        config: &Config,
        budget: &mut Budget,
        send: &mut impl FnMut(&P, ForestId) -> bool,
    ) {
        let (sent, rejected) = match self.phase {
            Phase::AwaitingBudget => {
                if let Err(next) = budget.reserve(now, config) {
                    self.deadline = next;
                    return;
                }
                (0, 0)
            }
            Phase::Backpressured { sent, rejected } => (sent, rejected),
            Phase::AwaitingResponse { sent: MAX_ATTEMPTS } => {
                let id = self.id;
                return self.finish(|| Err(Error::Missing(id)));
            }
            Phase::AwaitingResponse { sent } => (sent, 0),
        };
        self.phase = if send(&self.peer, self.id) {
            Phase::AwaitingResponse { sent: sent + 1 }
        } else if rejected + 1 >= MAX_REJECTIONS {
            return self.finish(|| Err(Error::Busy));
        } else {
            Phase::Backpressured {
                sent,
                rejected: rejected + 1,
            }
        };
        self.deadline = now.checked_add(config.retry).unwrap_or(now);
    }

    fn finish(&mut self, result: impl Fn() -> Result<(), Error>) {
        for reply in self.replies.drain(..) {
            reply.send_lossy(result());
        }
    }
}

/// One request per (supplier, forest). Count callers, including coalesced
/// callers, against the shared limit and each member's reserved capacity.
pub(super) struct Requests<P, E: EpochConfig, V: Variant> {
    pending: Vec<Pending<P>>,
    waiting: usize,
    budgets: Vec<Budget>,
    previews: BTreeMap<Participant, (ForestId, Manifest<E, V>)>,
}

impl<P: PublicKey, E: EpochConfig, V: Variant> Requests<P, E, V> {
    pub(super) fn new(members: usize, now: SystemTime) -> Self {
        Self {
            pending: Vec::new(),
            waiting: 0,
            // The final budget is shared by all archive suppliers outside the roster.
            budgets: vec![
                Budget {
                    start: now,
                    used: 0
                };
                members + 1
            ],
            previews: BTreeMap::new(),
        }
    }

    pub(super) fn deadline(&self) -> Option<SystemTime> {
        self.pending.iter().map(|p| p.deadline).min()
    }

    pub(super) fn has_capacity(
        &self,
        peer: &P,
        members: &Set<P>,
        capacity: usize,
        parallelism: usize,
    ) -> bool {
        self.waiting < capacity
            || (members.position(peer).is_some()
                && self
                    .pending
                    .iter()
                    .filter(|p| &p.peer == peer)
                    .map(|p| p.replies.len())
                    .sum::<usize>()
                    < parallelism)
    }

    pub(super) fn announce(&mut self, id: ForestId, manifest: Manifest<E, V>) {
        self.previews.insert(manifest.issuer, (id, manifest));
    }

    /// Charge a preview to its issuer. A relay has its own discovery budget.
    pub(super) fn take_preview(
        &mut self,
        issuer: Participant,
        id: ForestId,
        now: SystemTime,
        config: &Config,
    ) -> Option<Manifest<E, V>> {
        if self.previews.get(&issuer)?.0 != id {
            return None;
        }
        self.budgets[usize::from(issuer)]
            .reserve(now, config)
            .ok()?;
        self.previews.remove(&issuer).map(|(_, manifest)| manifest)
    }

    pub(super) fn queue(
        &mut self,
        peer: P,
        issuer: Participant,
        id: ForestId,
        reply: Reply,
        now: SystemTime,
    ) {
        if let Some(pending) = self
            .pending
            .iter_mut()
            .find(|p| p.peer == peer && p.id == id)
        {
            // Until we authenticate the manifest we cannot tell which claim is wrong.
            if pending.issuer != issuer {
                reply.send_lossy(Err(Error::Busy));
                return;
            }
            pending.replies.push(reply);
        } else {
            self.pending.push(Pending {
                peer,
                id,
                issuer,
                replies: vec![reply],
                phase: Phase::AwaitingBudget,
                deadline: now,
            });
        }
        self.waiting += 1;
    }

    pub(super) fn expects(&self, peer: &P, id: ForestId) -> bool {
        self.pending.iter().any(|p| {
            &p.peer == peer
                && p.id == id
                && p.solicited()
                && p.replies.iter().any(|tx| !tx.is_closed())
        })
    }

    /// All paths that release callers update the same count. Retain the
    /// order of budget waiters ahead of new arrivals across retry windows.
    fn update(&mut self, mut visit: impl FnMut(&mut Pending<P>, &mut [Budget])) {
        self.pending.retain_mut(|p| {
            let before = p.replies.len();
            visit(p, &mut self.budgets);
            self.waiting -= before - p.replies.len();
            !p.replies.is_empty()
        });
    }

    pub(super) fn reject(&mut self, peer: &P, id: ForestId) {
        self.update(|p, _| {
            if &p.peer == peer && p.id == id {
                p.finish(|| Err(Error::Missing(id)));
            }
        });
    }

    pub(super) fn installed(&mut self, id: ForestId, catalog: &Catalog<P, E, V>) {
        self.update(|p, _| {
            if p.id == id {
                let issuer = p.issuer;
                p.finish(|| catalog.check_reference(issuer, id));
            }
        });
    }

    pub(super) fn retry(
        &mut self,
        now: SystemTime,
        config: &Config,
        members: &Set<P>,
        mut send: impl FnMut(&P, ForestId) -> bool,
    ) {
        self.update(|p, budgets| {
            if p.deadline > now {
                return;
            }
            p.replies.retain(|tx| !tx.is_closed());
            if p.replies.is_empty() {
                return;
            }
            let index = members.position(&p.peer).unwrap_or(members.len());
            p.advance(now, config, &mut budgets[index], &mut send);
        });
    }
}
