//! Shared validation for QMDB batch chains.
//!
//! A batch chain is a linked sequence of in-memory batches built on top of a database state. Each
//! batch records its states via [`Bounds`] and the inactivity floor declared by its commit. Some
//! ancestors may already be applied to the database.
//!
//! A state is a database commitment (size and root). A batch's recorded database boundary is the
//! database's state when the batch was merkleized, and the batch retains the ancestors that state
//! had not applied. The states of the batch's chain are that boundary, each retained ancestor's
//! tip, and the batch's own tip. While the database is at one of them, the database is compatible
//! with the batch. At any other state the batch is stale, for example after a sibling or a
//! descendant of the batch is applied, or at a state before the boundary, and reads through it
//! return [`Error::StaleRead`].
//!
//! Value reads through a batch that the database is compatible with are exact. An exact read
//! returns the batch's writes, then its ancestors' writes newest first, then the database,
//! regardless of which ancestors the database has applied or which handles were dropped. Proof
//! and pinned-node reads likewise use the Merkle records retained from the ancestors and read
//! older nodes from the database's Merkle store.
//!
//! Merkleization returns [`Error::StaleBatch`] for a stale batch, and also once an unapplied
//! ancestor is dropped, because merkleize reads ancestor operations through weak parent links. It
//! also checks that the batch's floor is at least the floor it builds on and at most its own
//! commit location. Applying a batch requires the database to be at its recorded boundary or an
//! ancestor's tip, and the root commits to the floor at each of those states, so the floor checks
//! made at merkleize still hold at apply.

use crate::{
    merkle::{Family, Location},
    qmdb::Error,
};
use commonware_codec::{Buf, EncodeSize, Error as CodecError, Read, ReadExt as _, Write};
use commonware_cryptography::Digest;
use commonware_runtime::BufMut;
use core::iter;
use std::{
    ops::Deref,
    sync::{Arc, Weak},
};

/// A database reference proven compatible with a batch chain.
///
/// Only [`Bounds::compatible`], [`Commitment::compatible`], and [`merkleizable`] create one from a
/// database, and callers must pass them the wrapped database's own commitment. [`Self::map`]
/// narrows one to a part of that database. Both helpers are associated functions, so they never
/// shadow a database method reached through [`Deref`]. Every state mutation takes the
/// database by value, so the database stays in the checked state while this borrow lives. Public
/// database methods reached through [`Deref`] do not require the witness.
pub(crate) struct Compatible<'a, T>(&'a T);

impl<'a, T> Compatible<'a, T> {
    /// Narrow the witness to a part of the checked database, such as its bitmap.
    pub(crate) fn map<U>(this: Self, part: impl FnOnce(&'a T) -> &'a U) -> Compatible<'a, U> {
        Compatible(part(this.0))
    }

    /// Return the checked reference for the witness's whole lifetime.
    pub(crate) const fn into_ref(this: Self) -> &'a T {
        this.0
    }
}

impl<T> Clone for Compatible<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Compatible<'_, T> {}

impl<T> Deref for Compatible<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.0
    }
}

/// Identifies a QMDB state by its operation `size` and authenticated `root`.
#[derive(Clone, Copy, Debug)]
pub struct Commitment<F: Family, D: Digest> {
    /// Number of operations in the state.
    pub size: Location<F>,
    /// Root committing to those operations.
    pub root: D,
}

impl<F: Family, D: Digest> Commitment<F, D> {
    /// Check that `current` still equals this commitment, for reads through a batch built
    /// directly on the database at this commitment. Returns [`Error::StaleRead`] otherwise.
    pub(crate) fn compatible<'a, T>(
        &self,
        db: &'a T,
        current: Self,
    ) -> Result<Compatible<'a, T>, Error<F>> {
        if *self == current {
            Ok(Compatible(db))
        } else {
            Err(Error::StaleRead)
        }
    }
}

// `Family` is not `PartialEq`, so deriving would demand `F: PartialEq` at every call site.
// Compare the fields directly, which needs only `Location<F>: PartialEq` and `D: Eq`.
impl<F: Family, D: Digest> PartialEq for Commitment<F, D> {
    fn eq(&self, other: &Self) -> bool {
        self.size == other.size && self.root == other.root
    }
}

impl<F: Family, D: Digest> Eq for Commitment<F, D> {}

impl<F: Family, D: Digest> Write for Commitment<F, D> {
    fn write(&self, buf: &mut impl BufMut) {
        self.size.write(buf);
        self.root.write(buf);
    }
}

impl<F: Family, D: Digest> EncodeSize for Commitment<F, D> {
    fn encode_size(&self) -> usize {
        self.size.encode_size() + self.root.encode_size()
    }
}

impl<F: Family, D: Digest> Read for Commitment<F, D> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            size: Location::read(buf)?,
            root: D::read(buf)?,
        })
    }
}

#[cfg(feature = "arbitrary")]
impl<F: Family, D: Digest> arbitrary::Arbitrary<'_> for Commitment<F, D>
where
    D: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self {
            size: u.arbitrary()?,
            root: u.arbitrary()?,
        })
    }
}

/// Position and inactivity-floor state for a merkleized QMDB batch.
#[derive(Clone)]
pub struct Bounds<F: Family, D: Digest> {
    /// [`Commitment`] immediately before this batch's own operations.
    pub base: Commitment<F, D>,
    /// [`Commitment`] at the recorded database boundary: the database's state when this batch was
    /// merkleized.
    pub db: Commitment<F, D>,
    /// This batch's tip [`Commitment`]: the state after all its operations.
    pub tip: Commitment<F, D>,
    /// Tip commitments of the ancestors the database had not applied when this batch was
    /// merkleized, newest first.
    pub ancestors: Vec<Commitment<F, D>>,
    /// Inactivity floor declared by this batch's commit.
    pub inactivity_floor: Location<F>,
}

impl<F: Family, D: Digest> Bounds<F, D> {
    /// Create initial bounds for a batch built directly from the current database state.
    ///
    /// The base, recorded database boundary, and tip all coincide at `state`, with no ancestors.
    pub(crate) const fn from_db(state: Commitment<F, D>, inactivity_floor: Location<F>) -> Self {
        Self {
            base: state,
            db: state,
            tip: state,
            ancestors: Vec::new(),
            inactivity_floor,
        }
    }

    /// Check that `current` is a state of this batch's chain: the batch's tip, the recorded
    /// database boundary, or an ancestor's tip. Returns [`Error::StaleRead`] otherwise.
    ///
    /// The tip keeps an applied batch readable. A read that passes is exact, because the batch
    /// retains the writes of every ancestor the database has not applied. States are compared by
    /// size and root, since a sibling can reach the same size with different operations.
    pub(crate) fn compatible<'a, T>(
        &self,
        db: &'a T,
        current: Commitment<F, D>,
    ) -> Result<Compatible<'a, T>, Error<F>> {
        if current == self.tip || current == self.db || self.ancestors.contains(&current) {
            Ok(Compatible(db))
        } else {
            Err(Error::StaleRead)
        }
    }

    /// Validate that this batch can be applied to the current database state.
    pub(crate) fn validate_apply_to(&self, current: Commitment<F, D>) -> Result<(), Error<F>> {
        validate_batch_applicable(current, self.db, self.ancestors.iter().copied())
    }

    /// Return how many batches of this chain, counting this batch and then its retained
    /// ancestors newest first, a database at `current` has not applied. Returns `None` when
    /// `current` is not a state of the chain.
    fn unapplied(&self, current: Commitment<F, D>) -> Option<usize> {
        // A batch from `to_batch` has `tip == db`, and a database at that state has applied it, so
        // the tip is checked first.
        if current == self.tip {
            return Some(0);
        }
        if current == self.db {
            return Some(self.ancestors.len() + 1);
        }
        self.ancestors
            .iter()
            .position(|state| *state == current)
            .map(|newer| newer + 1)
    }
}

/// Iterate over a batch's reachable ancestors, newest first, starting at `parent`.
///
/// Iteration stops at the first dropped ancestor, so an older ancestor is unreachable even while
/// another handle holds it.
pub(crate) fn ancestors<T, P>(
    parent: Option<&Weak<T>>,
    mut parent_of: P,
) -> impl Iterator<Item = Arc<T>> + use<T, P>
where
    P: for<'a> FnMut(&'a T) -> Option<&'a Weak<T>>,
{
    let mut next = parent.and_then(Weak::upgrade);
    iter::from_fn(move || {
        let batch = next.take()?;
        next = parent_of(&batch).and_then(Weak::upgrade);
        Some(batch)
    })
}

/// Validate that a batch can be applied to the database at the given [`Commitment`].
///
/// A batch is applicable if the database has not advanced since the batch was merkleized, or if
/// it has advanced to one of the batch's ancestor [`Commitment`]s, given by `ancestors`.
fn validate_batch_applicable<F: Family, D: Digest>(
    current: Commitment<F, D>,
    batch_db: Commitment<F, D>,
    ancestors: impl IntoIterator<Item = Commitment<F, D>>,
) -> Result<(), Error<F>> {
    // A separate base check is unnecessary: the base of a batch that retains no ancestor is
    // `batch_db`, and the base of any other batch is its first ancestor.
    if current == batch_db || ancestors.into_iter().any(|state| state == current) {
        return Ok(());
    }

    Err(Error::StaleBatch)
}

/// Validate that a batch can be merkleized against `db` at `current`. Returns the witness that
/// database reads require and the ancestors `current` has not applied, newest first.
///
/// `parent` is the batch's parent and its bounds, or `None` for a batch created from the database
/// at `base`. `ancestors_of` iterates the parent's reachable ancestors. The batch records
/// `current` as its database boundary and retains the returned ancestors. The witness holds no
/// ancestor, so callers must hold the returned batches until merkleization finishes.
///
/// # Errors
///
/// Returns [`Error::StaleBatch`] if `current` is not a state of the chain the batch builds on, or
/// if an ancestor that `current` has not applied was dropped.
#[allow(clippy::type_complexity)]
pub(crate) fn merkleizable<'a, 'p, T, B, P, I, F: Family, D: Digest>(
    db: &'a T,
    current: Commitment<F, D>,
    base: Commitment<F, D>,
    parent: Option<(&'p Arc<B>, &Bounds<F, D>)>,
    ancestors_of: P,
) -> Result<(Compatible<'a, T>, Vec<Arc<B>>), Error<F>>
where
    P: FnOnce(&'p Arc<B>) -> I,
    I: IntoIterator<Item = Arc<B>>,
{
    let Some((parent, bounds)) = parent else {
        return if current == base {
            Ok((Compatible(db), Vec::new()))
        } else {
            Err(Error::StaleBatch)
        };
    };
    let unapplied = bounds.unapplied(current).ok_or(Error::StaleBatch)?;
    let mut ancestors = Vec::with_capacity(unapplied);
    if unapplied > 0 {
        ancestors.push(Arc::clone(parent));
        ancestors.extend(ancestors_of(parent).into_iter().take(unapplied - 1));
    }
    if ancestors.len() < unapplied {
        return Err(Error::StaleBatch);
    }
    Ok((Compatible(db), ancestors))
}

/// Validate a batch's floor against the floor it builds on (`start`) and its own commit location.
///
/// Each ancestor's floor was validated when it was merkleized. A batch from `to_batch` carries the
/// database's floor.
///
/// # Errors
///
/// Returns [`Error::FloorRegressed`] if `floor < start` and [`Error::FloorBeyondCommit`] if
/// `floor > commit_loc`.
pub(crate) fn validate_merkleize_floor<F: Family>(
    start: Location<F>,
    floor: Location<F>,
    commit_loc: Location<F>,
) -> Result<(), Error<F>> {
    if floor < start {
        return Err(Error::FloorRegressed(floor, start));
    }
    if floor > commit_loc {
        return Err(Error::FloorBeyondCommit(floor, commit_loc));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::mmr;
    use commonware_codec::{DecodeExt as _, Encode as _};
    use commonware_cryptography::sha256;
    use std::sync::{Arc, Weak};

    type F = mmr::Family;
    type D = sha256::Digest;

    struct TestBatch {
        id: u8,
        parent: Option<Weak<Self>>,
    }

    const fn loc(n: u64) -> Location<F> {
        Location::new(n)
    }

    fn state(size: u64, marker: u8) -> Commitment<F, D> {
        Commitment {
            size: Location::new(size),
            root: D::from([marker; 32]),
        }
    }

    /// A commitment encodes as its size's varint and its root, and decoding refuses a size above
    /// the family's maximum leaf count.
    #[test]
    fn commitment_round_trips_and_refuses_a_size_beyond_the_family() {
        let commitment = state(14, 14);
        let encoded = commitment.encode();
        assert_eq!(encoded.len(), commitment.encode_size());
        assert_eq!(encoded[0], 14);
        assert_eq!(&encoded[1..], commitment.root.as_ref());
        assert_eq!(Commitment::<F, D>::decode(encoded).unwrap(), commitment);

        let beyond = Commitment {
            size: F::MAX_LEAVES + 1,
            root: commitment.root,
        };
        assert!(matches!(
            Commitment::<F, D>::decode(beyond.encode()),
            Err(CodecError::Invalid("Location", _))
        ));
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use crate::merkle::mmb;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<Commitment<mmr::Family, sha256::Digest>>,
            CodecConformance<Commitment<mmb::Family, sha256::Digest>>,
        }
    }

    #[test]
    fn validate_batch_applicable_accepts_valid_boundaries() {
        let ancestors = [state(12, 12), state(16, 16)];
        // Current matches the recorded DB state.
        assert!(validate_batch_applicable::<F, D>(state(10, 1), state(10, 1), ancestors).is_ok());
        // Current matches one of the ancestor states.
        assert!(validate_batch_applicable::<F, D>(state(16, 16), state(10, 1), ancestors).is_ok());
    }

    #[test]
    fn validate_batch_applicable_rejects_stale_batch() {
        let ancestors = [state(12, 12), state(16, 16)];
        let result = validate_batch_applicable::<F, D>(state(18, 18), state(10, 1), ancestors);
        assert!(matches!(result, Err(Error::StaleBatch)));
    }

    #[test]
    fn validate_batch_applicable_rejects_equal_size_sibling() {
        let ancestors = [state(16, 16)];
        let result = validate_batch_applicable::<F, D>(state(16, 99), state(10, 1), ancestors);
        assert!(matches!(result, Err(Error::StaleBatch)));
    }

    #[test]
    fn compatible_accepts_own_states_only() {
        // Ancestors are newest-first, and the batch builds on the newest one's tip.
        let bounds = Bounds::<F, D> {
            base: state(16, 16),
            db: state(10, 1),
            tip: state(18, 18),
            ancestors: vec![state(16, 16), state(12, 12)],
            inactivity_floor: loc(14),
        };

        // Own tip, database boundary, and ancestor tips are readable.
        assert!(bounds.compatible(&(), state(18, 18)).is_ok());
        assert!(bounds.compatible(&(), state(10, 1)).is_ok());
        assert!(bounds.compatible(&(), state(16, 16)).is_ok());

        // Foreign states are not, including at sizes the chain also reaches.
        assert!(matches!(
            bounds.compatible(&(), state(19, 19)),
            Err(Error::StaleRead)
        ));
        assert!(matches!(
            bounds.compatible(&(), state(16, 99)),
            Err(Error::StaleRead)
        ));
        assert!(matches!(
            bounds.compatible(&(), state(18, 99)),
            Err(Error::StaleRead)
        ));
    }

    #[test]
    fn compatible_from_base_commitment_requires_unchanged_state() {
        let base = state(10, 1);
        assert!(base.compatible(&(), state(10, 1)).is_ok());
        assert!(matches!(
            base.compatible(&(), state(10, 2)),
            Err(Error::StaleRead)
        ));
        assert!(matches!(
            base.compatible(&(), state(11, 1)),
            Err(Error::StaleRead)
        ));
    }

    #[test]
    fn ancestors_iterates_parent_first() {
        let grandparent = Arc::new(TestBatch {
            id: 1,
            parent: None,
        });
        let parent = Arc::new(TestBatch {
            id: 2,
            parent: Some(Arc::downgrade(&grandparent)),
        });

        let ids: Vec<_> = ancestors(Some(&Arc::downgrade(&parent)), |batch| {
            batch.parent.as_ref()
        })
        .map(|batch| batch.id)
        .collect();

        assert_eq!(ids, vec![2, 1]);
    }

    /// Bounds of `parent` in the chain `db(10) <- a(12) <- b(16) <- parent(18)`, merkleized with
    /// the database at `db`.
    fn parent_bounds() -> Bounds<F, D> {
        Bounds {
            base: state(16, 16),
            db: state(10, 1),
            tip: state(18, 18),
            ancestors: vec![state(16, 16), state(12, 12)],
            inactivity_floor: loc(0),
        }
    }

    /// The ids of the ancestors a child of `parent` retains when merkleized at `current`.
    fn retained(parent: &Arc<TestBatch>, current: Commitment<F, D>) -> Result<Vec<u8>, Error<F>> {
        let bounds = parent_bounds();
        merkleizable(
            &(),
            current,
            bounds.tip,
            Some((parent, &bounds)),
            |parent| ancestors(parent.parent.as_ref(), |batch| batch.parent.as_ref()),
        )
        .map(|(_, ancestors)| ancestors.iter().map(|batch| batch.id).collect())
    }

    #[test]
    fn merkleizable_retains_the_ancestors_the_database_has_not_applied() {
        let a = Arc::new(TestBatch {
            id: 1,
            parent: None,
        });
        let b = Arc::new(TestBatch {
            id: 2,
            parent: Some(Arc::downgrade(&a)),
        });
        let parent = Arc::new(TestBatch {
            id: 3,
            parent: Some(Arc::downgrade(&b)),
        });

        // Each state of the parent's chain leaves the batches above it unapplied.
        assert_eq!(retained(&parent, state(10, 1)).unwrap(), vec![3, 2, 1]);
        assert_eq!(retained(&parent, state(12, 12)).unwrap(), vec![3, 2]);
        assert_eq!(retained(&parent, state(16, 16)).unwrap(), vec![3]);
        assert_eq!(retained(&parent, state(18, 18)).unwrap(), Vec::<u8>::new());

        // A state off the chain is stale, including a sibling at a size the chain reaches and a
        // state before the parent's recorded boundary.
        for current in [state(16, 99), state(9, 9), state(20, 20)] {
            assert!(matches!(retained(&parent, current), Err(Error::StaleBatch)));
        }
    }

    #[test]
    fn merkleizable_requires_each_unapplied_ancestor() {
        let a = Arc::new(TestBatch {
            id: 1,
            parent: None,
        });
        let b = Arc::new(TestBatch {
            id: 2,
            parent: Some(Arc::downgrade(&a)),
        });
        let parent = Arc::new(TestBatch {
            id: 3,
            parent: Some(Arc::downgrade(&b)),
        });

        // Dropping `a` matters only while the database has not applied it.
        drop(a);
        assert!(matches!(
            retained(&parent, state(10, 1)),
            Err(Error::StaleBatch)
        ));
        assert_eq!(retained(&parent, state(12, 12)).unwrap(), vec![3, 2]);

        // Likewise for `b`.
        drop(b);
        assert!(matches!(
            retained(&parent, state(12, 12)),
            Err(Error::StaleBatch)
        ));
        assert_eq!(retained(&parent, state(16, 16)).unwrap(), vec![3]);
    }

    #[test]
    fn merkleizable_without_a_parent_requires_the_base() {
        let merkleize = |current| {
            merkleizable(
                &(),
                current,
                state(10, 1),
                None::<(&Arc<TestBatch>, &Bounds<F, D>)>,
                |_| iter::empty(),
            )
            .map(|(_, ancestors)| ancestors.len())
        };
        assert_eq!(merkleize(state(10, 1)).unwrap(), 0);
        assert!(matches!(merkleize(state(10, 2)), Err(Error::StaleBatch)));
        assert!(matches!(merkleize(state(11, 1)), Err(Error::StaleBatch)));
    }

    #[test]
    fn bounds_validates_apply_to_current_state() {
        let bounds = Bounds::<F, D> {
            base: state(10, 1),
            db: state(10, 1),
            tip: state(14, 14),
            ancestors: vec![state(12, 12)],
            inactivity_floor: loc(11),
        };
        assert!(bounds.validate_apply_to(state(10, 1)).is_ok());
        assert!(bounds.validate_apply_to(state(12, 12)).is_ok());

        let result = bounds.validate_apply_to(state(11, 11));
        assert!(matches!(result, Err(Error::StaleBatch)));

        // The batch's own tip is readable but not applicable, since an applied batch cannot be
        // applied again.
        let result = bounds.validate_apply_to(state(14, 14));
        assert!(matches!(result, Err(Error::StaleBatch)));
    }
}
