use crate::{
    merkle::{Family, Location},
    qmdb::{operation::Committable, value::ValueEncoding},
};
use commonware_codec::{Buf, Encode as _, Error as CodecError, Read, ReadExt as _, Write};
use commonware_formatting::hex;
use commonware_runtime::BufMut;
use std::fmt;

pub(crate) mod fixed;
pub(crate) mod update;
pub(crate) mod variable;
pub use crate::qmdb::operation::{COMMIT_CONTEXT, DELETE_CONTEXT, UPDATE_CONTEXT};
pub use update::Update;

pub type Ordered<F, K, V> = Operation<F, update::Ordered<K, V>>;
pub type Unordered<F, K, V> = Operation<F, update::Unordered<K, V>>;

/// Delegates Operation-level codec (Write, Read) to the value encoding.
///
/// Fixed and variable encodings have different wire formats. Fixed pads to a uniform size,
/// variable does not. A single blanket `impl Write for Operation<F, S>` dispatches here, while the
/// two impls of this trait (on FixedEncoding and VariableEncoding) live on different Self types
/// and therefore do not overlap.
pub trait OperationCodec<F: Family, S: Update<ValueEncoding = Self>>: ValueEncoding {
    type ReadCfg: Clone + Send + Sync + 'static;

    /// Read only the tag and primary key. Returns `(key, is_delete)` for updates and
    /// deletes, or `None` for commits. The rest of the operation stays unread.
    fn read_key(
        buf: &mut impl Buf,
        cfg: &<Operation<F, S> as Read>::Cfg,
    ) -> Result<Option<(S::Key, bool)>, CodecError>;

    fn write_operation(op: &Operation<F, S>, buf: &mut impl BufMut);
    fn read_operation(
        buf: &mut impl Buf,
        cfg: &Self::ReadCfg,
    ) -> Result<Operation<F, S>, CodecError>;
}

// Both encodings put the primary key immediately after the update or delete tag.
fn read_key_prefix<K: Read>(
    buf: &mut impl Buf,
    cfg: &K::Cfg,
) -> Result<Option<(K, bool)>, CodecError> {
    match u8::read(buf)? {
        tag @ (UPDATE_CONTEXT | DELETE_CONTEXT) => {
            Ok(Some((K::read_cfg(buf, cfg)?, tag == DELETE_CONTEXT)))
        }
        COMMIT_CONTEXT => Ok(None),
        tag => Err(CodecError::InvalidEnum(tag)),
    }
}

/// The primary key of an indexed update. The journal bounds the input to one
/// operation, so the rest of the frame can be skipped without decoding the value.
pub(crate) struct UpdateKey<K>(pub K);

impl<K: Read> Read for UpdateKey<K> {
    type Cfg = K::Cfg;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, CodecError> {
        let Some((key, false)) = read_key_prefix(buf, cfg)? else {
            return Err(CodecError::Invalid("UpdateKey", "expected an update"));
        };
        buf.advance(buf.remaining());
        Ok(Self(key))
    }
}

#[derive(Clone, Eq, PartialEq, Debug)]
pub enum Operation<F: Family, S: Update> {
    Delete(S::Key),
    Update(S),
    Commit(Option<S::Value>, Location<F>),
}

#[cfg(feature = "arbitrary")]
impl<F: Family, S: Update> arbitrary::Arbitrary<'_> for Operation<F, S>
where
    S::Key: for<'a> arbitrary::Arbitrary<'a>,
    S::Value: for<'a> arbitrary::Arbitrary<'a>,
    S: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let choice = u.int_in_range(0..=2)?;
        match choice {
            0 => Ok(Self::Delete(u.arbitrary()?)),
            1 => Ok(Self::Update(u.arbitrary()?)),
            2 => Ok(Self::Commit(u.arbitrary()?, u.arbitrary()?)),
            _ => unreachable!(),
        }
    }
}

impl<F: Family, S: Update> crate::qmdb::operation::Operation<F> for Operation<F, S> {
    type Key = S::Key;

    fn key(&self) -> Option<&Self::Key> {
        match self {
            Self::Delete(k) => Some(k),
            Self::Update(p) => Some(p.key()),
            Self::Commit(_, _) => None,
        }
    }

    fn into_key(self) -> Option<Self::Key> {
        match self {
            Self::Delete(k) => Some(k),
            Self::Update(p) => Some(p.into_key()),
            Self::Commit(_, _) => None,
        }
    }

    fn is_update(&self) -> bool {
        matches!(self, Self::Update(_))
    }

    fn is_delete(&self) -> bool {
        matches!(self, Self::Delete(_))
    }
}

impl<F: Family, S: Update> Committable<F> for Operation<F, S> {
    fn inactivity_floor(&self) -> Option<Location<F>> {
        match self {
            Self::Commit(_, loc) => Some(*loc),
            _ => None,
        }
    }

    fn initial_commit() -> Self {
        Self::Commit(None, Location::new(0))
    }
}

// Blanket Write via delegation.
impl<F: Family, S: Update> Write for Operation<F, S>
where
    S::ValueEncoding: OperationCodec<F, S>,
{
    fn write(&self, buf: &mut impl BufMut) {
        S::ValueEncoding::write_operation(self, buf)
    }
}

// Blanket Read via delegation.
impl<F: Family, S: Update> Read for Operation<F, S>
where
    S::ValueEncoding: OperationCodec<F, S>,
{
    type Cfg = <S::ValueEncoding as OperationCodec<F, S>>::ReadCfg;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, CodecError> {
        S::ValueEncoding::read_operation(buf, cfg)
    }
}

impl<F: Family, S: Update> fmt::Display for Operation<F, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Delete(key) => write!(f, "[key:{} <deleted>]", hex(key.as_ref())),
            Self::Update(payload) => payload.fmt(f),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qmdb::{
        operation::Operation as _,
        value::{FixedEncoding, VariableEncoding},
    };
    use commonware_codec::{Decode, Encode, EncodeSize, FixedSize, RangeCfg, Read};
    use commonware_utils::sequence::FixedBytes;

    type F = crate::merkle::mmr::Family;

    fn roundtrip<S: Update>(value: &Operation<F, S>, cfg: &<Operation<F, S> as Read>::Cfg)
    where
        S::ValueEncoding: OperationCodec<F, S>,
        Operation<F, S>: Encode + PartialEq + fmt::Debug,
    {
        // Full decoding must preserve the operation and its encoding.
        let mut encoded = value.encode();
        let decoded = Operation::<F, S>::decode_cfg(encoded.clone(), cfg).expect("decode");
        assert_eq!(decoded, *value);
        assert_eq!(encoded, decoded.encode());

        // Index replay must stop after the primary key, or after the tag for a commit.
        let prefix = 1 + value.key().map_or(0, EncodeSize::encode_size);
        let len = encoded.len();
        let key = S::ValueEncoding::read_key(&mut encoded, cfg).unwrap();
        assert_eq!(key, value.key().cloned().map(|k| (k, value.is_delete())));
        assert_eq!(len - encoded.len(), prefix);
    }

    #[test]
    fn ordered_fixed_roundtrip() {
        type K = FixedBytes<4>;
        type V = u64;
        type Op = Ordered<F, K, FixedEncoding<V>>;

        let delete = Op::Delete(FixedBytes::from([1, 2, 3, 4]));
        let update = Op::Update(update::Ordered {
            key: FixedBytes::from([4, 3, 2, 1]),
            value: 0xdead_beef_u64,
            next_key: FixedBytes::from([9, 9, 9, 9]),
        });
        let commit_some = Op::Commit(Some(123u64), crate::mmr::Location::new(5));
        let commit_none = Op::Commit(None, crate::mmr::Location::new(7));

        roundtrip(&delete, &());
        roundtrip(&update, &());
        roundtrip(&commit_some, &());
        roundtrip(&commit_none, &());
    }

    #[test]
    fn unordered_fixed_roundtrip() {
        type K = FixedBytes<4>;
        type V = u64;
        type Op = Unordered<F, K, FixedEncoding<V>>;

        let delete = Op::Delete(FixedBytes::from([0, 0, 0, 1]));
        let update = Op::Update(update::Unordered(FixedBytes::from([9, 8, 7, 6]), 77u64));
        let commit = Op::Commit(Some(555u64), crate::mmr::Location::new(3));

        roundtrip(&delete, &());
        roundtrip(&update, &());
        roundtrip(&commit, &());
    }

    #[test]
    fn commit_display() {
        type Op = Unordered<F, FixedBytes<4>, FixedEncoding<u64>>;

        let commit = Op::Commit(Some(555u64), crate::mmr::Location::new(3));
        assert_eq!(
            format!("{commit}"),
            format!("[commit {} floor:3]", hex(&555u64.encode()))
        );
        let commit = Op::Commit(None, crate::mmr::Location::new(7));
        assert_eq!(format!("{commit}"), "[commit floor:7]");
    }

    #[test]
    fn fixed_commit_nonzero_trailing_padding_rejected() {
        type K = FixedBytes<8>;
        type V = u64;
        type Op = Ordered<F, K, FixedEncoding<V>>;

        // With 8-byte keys the update variant is the largest, so commit records carry trailing
        // padding beyond the commit payload.
        let op = Op::Commit(None, crate::mmr::Location::new(7));
        let mut buf: Vec<u8> = op.encode().to_vec();
        assert!(buf.len() > 1 + 1 + u64::SIZE + u64::SIZE);
        *buf.last_mut().unwrap() = 0x01;
        assert!(Op::decode_cfg(buf, &()).is_err());
    }

    #[test]
    fn ordered_variable_roundtrip() {
        type K = FixedBytes<4>;
        type V = Vec<u8>;
        type Op = Ordered<F, K, VariableEncoding<V>>;
        let cfg = ((), (RangeCfg::from(..), ()));

        let delete = Op::Delete(FixedBytes::from([1, 1, 1, 1]));
        let update = Op::Update(update::Ordered {
            key: FixedBytes::from([2, 2, 2, 2]),
            value: vec![1, 2, 3, 4, 5],
            next_key: FixedBytes::from([3, 3, 3, 3]),
        });
        let commit_some = Op::Commit(Some(vec![9, 9, 9]), crate::mmr::Location::new(9));
        let commit_none = Op::Commit(None, crate::mmr::Location::new(10));

        roundtrip(&delete, &cfg);
        roundtrip(&update, &cfg);
        roundtrip(&commit_some, &cfg);
        roundtrip(&commit_none, &cfg);
    }

    #[test]
    fn unordered_variable_roundtrip() {
        type K = FixedBytes<4>;
        type V = Vec<u8>;
        type Op = Unordered<F, K, VariableEncoding<V>>;
        let cfg = ((), (RangeCfg::from(..), ()));

        let delete = Op::Delete(FixedBytes::from([4, 4, 4, 4]));
        let update = Op::Update(update::Unordered(
            FixedBytes::from([5, 5, 5, 5]),
            vec![7, 7, 7, 7],
        ));
        let commit = Op::Commit(Some(vec![8, 8]), crate::mmr::Location::new(12));

        roundtrip(&delete, &cfg);
        roundtrip(&update, &cfg);
        roundtrip(&commit, &cfg);
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use crate::{
            merkle::{mmb, mmr},
            qmdb::any::{
                ordered::Operation as OrderedOperation, unordered::Operation as UnorderedOperation,
            },
        };
        use commonware_codec::conformance::CodecConformance;
        use commonware_utils::sequence::U64;

        commonware_conformance::conformance_tests! {
            CodecConformance<OrderedOperation<mmr::Family, U64, FixedEncoding<U64>>>,
            CodecConformance<OrderedOperation<mmr::Family, U64, VariableEncoding<Vec<u8>>>>,
            CodecConformance<UnorderedOperation<mmr::Family, U64, FixedEncoding<U64>>>,
            CodecConformance<UnorderedOperation<mmr::Family, U64, VariableEncoding<Vec<u8>>>>,
            CodecConformance<OrderedOperation<mmb::Family, U64, FixedEncoding<U64>>>,
            CodecConformance<OrderedOperation<mmb::Family, U64, VariableEncoding<Vec<u8>>>>,
            CodecConformance<UnorderedOperation<mmb::Family, U64, FixedEncoding<U64>>>,
            CodecConformance<UnorderedOperation<mmb::Family, U64, VariableEncoding<Vec<u8>>>>,
        }
    }
}
