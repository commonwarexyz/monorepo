//! Operations for immutable authenticated databases.
//!
//! This module provides the [Operation] type for databases that only support
//! adding new keyed values (no updates or deletions).
//!
//! The operation type is generic over the value encoding, which determines
//! whether operations are fixed-size or variable-size on disk.

pub(crate) mod fixed;
pub(crate) mod variable;

pub use crate::qmdb::operation::{COMMIT_CONTEXT, SET_CONTEXT};
use crate::{
    merkle::{Family, Location},
    qmdb::{
        operation::{Committable, Key},
        value::ValueEncoding,
    },
};
use commonware_codec::{Buf, Encode, Error as CodecError, Read, ReadExt as _};
use commonware_formatting::hex;
use core::fmt::Display;

/// Read the prefix of a stored operation without decoding its value or metadata.
pub trait ReadKey<K: Key>: Read {
    /// Return the key of a set or `None` for a commit.
    fn read_key(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Option<K>, CodecError>;
}

fn read_key_prefix<K: Key>(buf: &mut impl Buf, cfg: &K::Cfg) -> Result<Option<K>, CodecError> {
    match u8::read(buf)? {
        SET_CONTEXT => Ok(Some(K::read_cfg(buf, cfg)?)),
        COMMIT_CONTEXT => Ok(None),
        tag => Err(CodecError::InvalidEnum(tag)),
    }
}

/// An operation applied to an immutable authenticated database.
///
/// Unlike mutable database operations, immutable operations only support
/// setting new values and committing - no updates or deletions.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub enum Operation<F: Family, K: Key, V: ValueEncoding> {
    /// Set a key to a value. The key must be set at most once across the database history.
    Set(K, V::Value),

    /// Commit with optional metadata and the inactivity floor location.
    /// Operations before the floor are declared inactive by the application.
    Commit(Option<V::Value>, Location<F>),
}

impl<F: Family, K: Key, V: ValueEncoding> Operation<F, K, V> {
    /// If this is an operation involving a key, returns the key. Otherwise, returns None.
    pub const fn key(&self) -> Option<&K> {
        match self {
            Self::Set(key, _) => Some(key),
            Self::Commit(_, _) => None,
        }
    }

    /// Returns true if this is a commit operation.
    pub const fn is_commit(&self) -> bool {
        matches!(self, Self::Commit(_, _))
    }

    /// Returns the inactivity floor location if this is a commit operation.
    pub const fn inactivity_floor(&self) -> Option<Location<F>> {
        match self {
            Self::Commit(_, loc) => Some(*loc),
            Self::Set(_, _) => None,
        }
    }
}

impl<F: Family, K: Key, V: ValueEncoding> Committable<F> for Operation<F, K, V> {
    fn inactivity_floor(&self) -> Option<Location<F>> {
        self.inactivity_floor()
    }

    fn initial_commit() -> Self {
        Self::Commit(None, Location::new(0))
    }

    fn is_commit(&self) -> bool {
        self.is_commit()
    }
}

impl<F: Family, K: Key, V: ValueEncoding> Display for Operation<F, K, V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Set(key, value) => {
                write!(
                    f,
                    "[key:{} value:{}]",
                    hex(key.as_ref()),
                    hex(&value.encode())
                )
            }
            Self::Commit(value, floor) => {
                if let Some(value) = value {
                    write!(f, "[commit {} floor:{}]", hex(&value.encode()), **floor)
                } else {
                    write!(f, "[commit floor:{}]", **floor)
                }
            }
        }
    }
}

#[cfg(feature = "arbitrary")]
impl<F: Family, K: Key, V: ValueEncoding> arbitrary::Arbitrary<'_> for Operation<F, K, V>
where
    K: for<'a> arbitrary::Arbitrary<'a>,
    V::Value: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let choice = u.int_in_range(0..=1)?;
        match choice {
            0 => {
                let key = K::arbitrary(u)?;
                let value = V::Value::arbitrary(u)?;
                Ok(Self::Set(key, value))
            }
            1 => {
                let metadata = Option::<V::Value>::arbitrary(u)?;
                let max_loc = F::MAX_LEAVES;
                let floor = u.int_in_range(0..=*max_loc)?;
                Ok(Self::Commit(metadata, Location::new(floor)))
            }
            _ => unreachable!(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{merkle::mmr, qmdb::value::VariableEncoding};
    use commonware_codec::Encode;
    use commonware_utils::sequence::U64;

    type VarOp = Operation<mmr::Family, U64, VariableEncoding<U64>>;

    #[test]
    fn test_operation_key() {
        let key = U64::new(1234);
        let value = U64::new(56789);

        let set_op = VarOp::Set(key.clone(), value.clone());
        assert_eq!(&key, set_op.key().unwrap());

        let commit_op = VarOp::Commit(Some(value), Location::new(0));
        assert_eq!(None, commit_op.key());

        let commit_op_none = VarOp::Commit(None, Location::new(0));
        assert_eq!(None, commit_op_none.key());
    }

    #[test]
    fn test_operation_is_commit() {
        let key = U64::new(1234);
        let value = U64::new(56789);

        let set_op = VarOp::Set(key, value.clone());
        assert!(!set_op.is_commit());

        let commit_op = VarOp::Commit(Some(value), Location::new(0));
        assert!(commit_op.is_commit());

        let commit_op_none = VarOp::Commit(None, Location::new(0));
        assert!(commit_op_none.is_commit());
    }

    #[test]
    fn test_operation_inactivity_floor() {
        let key = U64::new(1234);
        let value = U64::new(56789);

        let set_op = VarOp::Set(key, value.clone());
        assert_eq!(
            <VarOp as Committable<mmr::Family>>::inactivity_floor(&set_op),
            None
        );

        let commit_op = VarOp::Commit(Some(value), Location::new(42));
        assert_eq!(
            <VarOp as Committable<mmr::Family>>::inactivity_floor(&commit_op),
            Some(Location::new(42))
        );

        let commit_op_none = VarOp::Commit(None, Location::new(0));
        assert_eq!(
            <VarOp as Committable<mmr::Family>>::inactivity_floor(&commit_op_none),
            Some(Location::new(0))
        );
    }

    #[test]
    fn test_operation_display() {
        let key = U64::new(1234);
        let value = U64::new(56789);

        let set_op = VarOp::Set(key.clone(), value.clone());
        assert_eq!(
            format!("{set_op}"),
            format!("[key:{} value:{}]", hex(&key), hex(&value.encode()))
        );

        let commit_op = VarOp::Commit(Some(value.clone()), Location::new(10));
        assert_eq!(
            format!("{commit_op}"),
            format!("[commit {} floor:10]", hex(&value.encode()))
        );

        let commit_op = VarOp::Commit(None, Location::new(0));
        assert_eq!(format!("{commit_op}"), "[commit floor:0]");
    }
}
