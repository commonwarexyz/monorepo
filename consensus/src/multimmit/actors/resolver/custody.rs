//! Retention rules for the view proofs the resolver serves.

use crate::{
    multimmit::{machine::ViewRequirement, scheme::Scheme, types::ViewProof},
    types::View,
};
use commonware_cryptography::Digest;
use std::{borrow::Borrow, collections::BTreeMap, marker::PhantomData};

/// Retained view proofs: an L-QC floor covering every view at or below it, and the exit proofs of
/// individual views above it.
///
/// Three rules keep the set minimal:
/// 1. A higher L-QC floor evicts every exit at or below it.
/// 2. Keep both kinds of exit. A gap needs the nullification even when a V-QC is available.
/// 3. Pruning through a view removes the exits at or below it and refuses later ones.
///
/// `T` is the stored value and borrows as its [`ViewProof`].
pub(super) struct Custody<S: Scheme, D: Digest, T> {
    /// The highest retained L-QC.
    floor: Option<T>,
    /// Retained V-QCs and nullifications by view, all above `floor` and `pruned`.
    exits: BTreeMap<(View, ViewRequirement), T>,
    /// The highest view pruned through.
    pruned: Option<View>,
    _proof: PhantomData<fn() -> ViewProof<S, D>>,
}

/// One retention change a [`Custody::drain`] forwards.
pub(super) enum Change<T> {
    /// Prune through this view.
    Prune(View),
    /// Retain this value.
    Retain(T),
}

impl<S: Scheme, D: Digest, T: Borrow<ViewProof<S, D>>> Custody<S, D, T> {
    /// Returns a custody with nothing retained or pruned.
    pub(super) const fn empty() -> Self {
        Self {
            floor: None,
            exits: BTreeMap::new(),
            pruned: None,
            _proof: PhantomData,
        }
    }

    /// Returns whether nothing is retained or pruned.
    pub(super) fn is_empty(&self) -> bool {
        self.floor.is_none() && self.exits.is_empty() && self.pruned.is_none()
    }

    /// Retains `proof`, converted to `T`, if the rules keep it.
    pub(super) fn retain<P>(&mut self, proof: P)
    where
        P: Borrow<ViewProof<S, D>> + Into<T>,
    {
        let retained: &ViewProof<S, D> = proof.borrow();
        let view = retained.view();
        match retained {
            ViewProof::Lqc(_) => {
                if self
                    .floor
                    .as_ref()
                    .is_none_or(|floor| view > Self::proof_of(floor).view())
                {
                    self.exits.retain(|(exit, _), _| *exit > view);
                    self.floor = Some(proof.into());
                }
            }
            ViewProof::Vqc(_) | ViewProof::Nullification(_) => {
                if self.accepts_exit(view) {
                    let kind = if matches!(retained, ViewProof::Nullification(_)) {
                        ViewRequirement::Nullification
                    } else {
                        ViewRequirement::Exit
                    };
                    self.exits.insert((view, kind), proof.into());
                }
            }
        }
    }

    /// Forwards the prune point, then the floor, then the exits in view order, removing each
    /// change `push` accepts.
    ///
    /// Returns `false`, keeping the change `push` hands back and every later one, when `push`
    /// hands a change back.
    pub(super) fn drain(&mut self, mut push: impl FnMut(Change<T>) -> Option<Change<T>>) -> bool {
        if let Some(through) = self.pruned.take()
            && let Some(Change::Prune(through)) = push(Change::Prune(through))
        {
            self.pruned = Some(through);
            return false;
        }
        if let Some(floor) = self.floor.take()
            && let Some(Change::Retain(floor)) = push(Change::Retain(floor))
        {
            self.floor = Some(floor);
            return false;
        }
        while let Some((view, exit)) = self.exits.pop_first() {
            if let Some(Change::Retain(exit)) = push(Change::Retain(exit)) {
                self.exits.insert(view, exit);
                return false;
            }
        }
        true
    }

    /// Removes the exits at or below `through` and refuses later ones.
    pub(super) fn prune(&mut self, through: View) {
        if self.pruned.is_some_and(|pruned| through <= pruned) {
            return;
        }
        self.pruned = Some(through);
        self.exits.retain(|(view, _), _| *view > through);
    }

    /// Returns whether an exit proof for `view` is above both the prune point and the floor.
    fn accepts_exit(&self, view: View) -> bool {
        self.pruned.is_none_or(|pruned| view > pruned)
            && self
                .floor
                .as_ref()
                .is_none_or(|floor| view > Self::proof_of(floor).view())
    }

    /// Returns the view proof a stored value holds.
    fn proof_of(value: &T) -> &ViewProof<S, D> {
        value.borrow()
    }

    /// Returns the retained proof that answers a `requirement` request for `view`.
    ///
    /// A covering L-QC answers every request. Otherwise an exit request prefers the V-QC, a gap
    /// request takes only the nullification, and a floor probe finds nothing.
    pub(super) fn lookup(&self, view: View, requirement: ViewRequirement) -> Option<&T> {
        if let Some(floor) = &self.floor
            && Self::proof_of(floor).view() >= view
        {
            return Some(floor);
        }

        // A floor probe asks whether a peer has finalized, and no local exact exit can answer that.
        match requirement {
            ViewRequirement::FloorProbe => None,
            ViewRequirement::Nullification => self.exits.get(&(view, requirement)),
            ViewRequirement::Exit => self
                .exits
                .get(&(view, requirement))
                .or_else(|| self.exits.get(&(view, ViewRequirement::Nullification))),
        }
    }

    /// Returns the stored value in the slot `proof` would occupy.
    pub(super) fn get_mut(&mut self, proof: &ViewProof<S, D>) -> Option<&mut T> {
        match proof {
            ViewProof::Lqc(_) => self.floor.as_mut(),
            ViewProof::Vqc(_) => self.exits.get_mut(&(proof.view(), ViewRequirement::Exit)),
            ViewProof::Nullification(_) => self
                .exits
                .get_mut(&(proof.view(), ViewRequirement::Nullification)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::multimmit::mocks::{Committee, FnDsa};
    use commonware_cryptography::sha256::Digest as Sha256;

    type TestCustody = Custody<FnDsa, Sha256, ViewProof<FnDsa, Sha256>>;

    fn committee() -> Committee<FnDsa> {
        Committee::builder(7, 6).build()
    }

    #[test]
    fn higher_floor_evicts_exits_at_or_below_it() {
        let committee = committee();
        let mut custody = TestCustody::empty();
        for view in 2..=5 {
            custody.retain(ViewProof::Vqc(Box::new(committee.vqc(View::new(view)))));
        }
        let floor = ViewProof::Lqc(Box::new(committee.lqc(View::new(4))));
        custody.retain(floor.clone());

        assert_eq!(
            custody
                .exits
                .keys()
                .map(|&(view, _)| view)
                .collect::<Vec<_>>(),
            [View::new(5)]
        );
        assert_eq!(
            custody.lookup(View::new(1), ViewRequirement::Exit),
            Some(&floor)
        );
        assert_eq!(
            custody.lookup(View::new(4), ViewRequirement::Exit),
            Some(&floor)
        );
        assert!(matches!(
            custody.lookup(View::new(5), ViewRequirement::Exit),
            Some(ViewProof::Vqc(_))
        ));

        // A lower floor and exits it would cover are refused.
        custody.retain(ViewProof::Lqc(Box::new(committee.lqc(View::new(3)))));
        custody.retain(ViewProof::Vqc(Box::new(committee.vqc(View::new(4)))));
        assert_eq!(custody.floor.as_ref(), Some(&floor));
        assert_eq!(custody.exits.len(), 1);
    }

    #[test]
    fn the_same_view_serves_both_exit_and_gap_requests() {
        let committee = committee();
        let mut custody = TestCustody::empty();

        // With both proofs of view 2 retained in either order, an exit request takes the V-QC and
        // a gap request the nullification.
        let vqc = ViewProof::Vqc(Box::new(committee.vqc(View::new(2))));
        custody.retain(ViewProof::Nullification(Box::new(
            committee.nullification(View::new(2)),
        )));
        custody.retain(vqc.clone());
        assert_eq!(
            custody.lookup(View::new(2), ViewRequirement::Exit),
            Some(&vqc)
        );

        custody.retain(ViewProof::Nullification(Box::new(
            committee.nullification(View::new(2)),
        )));
        assert_eq!(
            custody.lookup(View::new(2), ViewRequirement::Exit),
            Some(&vqc)
        );

        assert!(matches!(
            custody.lookup(View::new(2), ViewRequirement::Nullification),
            Some(ViewProof::Nullification(_))
        ));

        // A nullification alone also answers an exit request.
        custody.retain(ViewProof::Nullification(Box::new(
            committee.nullification(View::new(3)),
        )));
        assert!(matches!(
            custody.lookup(View::new(3), ViewRequirement::Exit),
            Some(ViewProof::Nullification(_))
        ));
    }

    #[test]
    fn prune_removes_exits_through_its_view_and_keeps_the_floor() {
        let committee = committee();
        let mut custody = TestCustody::empty();
        let floor = ViewProof::Lqc(Box::new(committee.lqc(View::new(2))));
        custody.retain(floor.clone());
        for view in 3..=5 {
            custody.retain(ViewProof::Vqc(Box::new(committee.vqc(View::new(view)))));
        }

        custody.prune(View::new(4));
        assert_eq!(
            custody
                .exits
                .keys()
                .map(|&(view, _)| view)
                .collect::<Vec<_>>(),
            [View::new(5)]
        );
        assert_eq!(
            custody.lookup(View::new(2), ViewRequirement::Exit),
            Some(&floor)
        );

        // Later exits at or below the prune point are refused, and a lower prune changes nothing.
        custody.retain(ViewProof::Nullification(Box::new(
            committee.nullification(View::new(4)),
        )));
        custody.prune(View::new(3));
        assert_eq!(custody.pruned, Some(View::new(4)));
        assert_eq!(custody.exits.len(), 1);
    }
}
