//! Messages of the counted channel. The layout is in [the channel's docs](crate::simplex::marshal::counted).

use super::PAGE_MAX;
use crate::types::Height;
use bytes::BufMut;
use commonware_codec::{
    Buf, EncodeSize, Error as CodecError, FixedSize, Read, ReadExt as _, Write,
};
use commonware_cryptography::Digest;

const REQUEST: u8 = 0;
const PAGE: u8 = 1;

/// A range of `len` heights starting at `start`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct Range {
    start: Height,
    len: u8,
}

impl Range {
    /// Returns the range of `len` heights from `start`, if `len` is in `1..=PAGE_MAX` and the
    /// last height does not overflow.
    pub(crate) fn new(start: Height, len: usize) -> Option<Self> {
        if len == 0 || len > PAGE_MAX {
            return None;
        }
        start.get().checked_add(len as u64 - 1)?;
        Some(Self {
            start,
            len: len as u8,
        })
    }

    /// Returns the range from `start` to `last`, both included.
    pub(crate) fn inclusive(start: Height, last: Height) -> Option<Self> {
        let len = last.get().checked_sub(start.get())?.checked_add(1)?;
        Self::new(start, usize::try_from(len).ok()?)
    }

    pub(crate) const fn start(&self) -> Height {
        self.start
    }

    pub(crate) const fn len(&self) -> usize {
        self.len as usize
    }

    /// Returns the last height of the range.
    pub(crate) const fn last(&self) -> Height {
        Height::new(self.start.get() + (self.len as u64 - 1))
    }

    /// Returns whether `height` is in the range.
    pub(crate) fn contains(&self, height: Height) -> bool {
        self.start <= height && height <= self.last()
    }

    /// Returns the heights of the range in ascending order.
    pub(crate) fn heights(&self) -> impl Iterator<Item = Height> {
        (self.start.get()..=self.last().get()).map(Height::new)
    }
}

impl Write for Range {
    fn write(&self, buf: &mut impl BufMut) {
        self.start.write(buf);
        self.len.write(buf);
    }
}

impl Read for Range {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let start = Height::read(buf)?;
        let len = u8::read(buf)?;
        Self::new(start, len as usize).ok_or(CodecError::Invalid("Range", "length or overflow"))
    }
}

impl EncodeSize for Range {
    fn encode_size(&self) -> usize {
        self.start.encode_size() + u8::SIZE
    }
}

/// A message of the counted channel.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Message<C: Digest> {
    /// Asks for the final commitments of a range.
    Request { range: Range },
    /// The final commitments of a range, lowest height first.
    Page { range: Range, commitments: Vec<C> },
}

impl<C: Digest> Write for Message<C> {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Request { range } => {
                REQUEST.write(buf);
                range.write(buf);
            }
            Self::Page { range, commitments } => {
                PAGE.write(buf);
                range.write(buf);
                for commitment in commitments {
                    commitment.write(buf);
                }
            }
        }
    }
}

impl<C: Digest> Read for Message<C> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let tag = u8::read(buf)?;
        let range = Range::read(buf)?;
        match tag {
            REQUEST => Ok(Self::Request { range }),
            PAGE => {
                let commitments = (0..range.len())
                    .map(|_| C::read(buf))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(Self::Page { range, commitments })
            }
            tag => Err(CodecError::InvalidEnum(tag)),
        }
    }
}

impl<C: Digest> EncodeSize for Message<C> {
    fn encode_size(&self) -> usize {
        u8::SIZE
            + match self {
                Self::Request { range } => range.encode_size(),
                Self::Page { range, commitments } => {
                    range.encode_size() + commitments.len() * C::SIZE
                }
            }
    }
}

/// Returns the encoded size bound for a page of `PAGE_MAX` commitments.
#[commonware_macros::stability(ALPHA)]
pub(crate) const fn max_message_size<C: Digest>() -> usize {
    u8::SIZE
        + <Height as commonware_codec::MaxEncodeSize>::MAX_ENCODE_SIZE
        + u8::SIZE
        + PAGE_MAX * C::SIZE
}

#[cfg(feature = "arbitrary")]
impl<C: Digest> arbitrary::Arbitrary<'_> for Message<C>
where
    C: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let len = u.int_in_range(1..=PAGE_MAX)?;
        let start = u.int_in_range(0..=u64::MAX - (len as u64 - 1))?;
        let range = Range::new(Height::new(start), len).expect("range is valid");
        if u.arbitrary()? {
            return Ok(Self::Request { range });
        }
        let commitments = (0..len)
            .map(|_| u.arbitrary())
            .collect::<arbitrary::Result<Vec<C>>>()?;
        Ok(Self::Page { range, commitments })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{DecodeExt as _, Encode as _};
    use commonware_cryptography::{Hasher as _, Sha256, sha256::Digest as D};

    fn page(start: u64, n: u8) -> Message<D> {
        Message::Page {
            range: Range::new(Height::new(start), n as usize).unwrap(),
            commitments: (0..n).map(|i| Sha256::hash(&[&[i]])).collect(),
        }
    }

    #[test]
    fn test_messages_round_trip_at_their_bounds() {
        let messages = [
            Message::<D>::Request {
                range: Range::new(Height::zero(), 1).unwrap(),
            },
            Message::Request {
                range: Range::new(Height::new(u64::MAX - 31), PAGE_MAX).unwrap(),
            },
            page(u64::MAX, 1),
            page(u64::MAX - 31, PAGE_MAX as u8),
        ];
        for message in messages {
            let encoded = message.encode();
            assert_eq!(encoded.len(), message.encode_size());
            assert_eq!(Message::<D>::decode(encoded).unwrap(), message);
        }
        let largest = page(u64::MAX - 31, PAGE_MAX as u8);
        assert_eq!(largest.encode().len(), max_message_size::<D>());
        assert_eq!(max_message_size::<D>(), 12 + 32 * 32);
    }

    /// Fails if the length bound or the overflow check is removed from decoding.
    #[test]
    fn test_malformed_messages_fail_to_decode() {
        let encode = |tag: u8, start: u64, len: u8, rest: &[u8]| {
            let mut buf = Vec::new();
            tag.write(&mut buf);
            Height::new(start).write(&mut buf);
            len.write(&mut buf);
            buf.extend_from_slice(rest);
            bytes::Bytes::from(buf)
        };

        // Lengths 0 and PAGE_MAX + 1.
        for len in [0u8, PAGE_MAX as u8 + 1] {
            assert!(Message::<D>::decode(encode(REQUEST, 1, len, &[])).is_err());
            let page = vec![0u8; len as usize * 32];
            assert!(Message::<D>::decode(encode(PAGE, 1, len, &page)).is_err());
        }

        // A range whose last height overflows, an unknown tag, a short page and trailing bytes.
        assert!(Message::<D>::decode(encode(REQUEST, u64::MAX, 2, &[])).is_err());
        assert!(Message::<D>::decode(encode(2, 1, 1, &[0; 32])).is_err());
        assert!(Message::<D>::decode(encode(PAGE, 1, 2, &[0; 32])).is_err());
        assert!(Message::<D>::decode(encode(PAGE, 1, 1, &[0; 33])).is_err());
        assert!(Message::<D>::decode(encode(REQUEST, 1, 1, &[0])).is_err());

        // The bounds themselves decode.
        assert!(Message::<D>::decode(encode(REQUEST, u64::MAX, 1, &[])).is_ok());
        assert!(Message::<D>::decode(encode(REQUEST, 1, PAGE_MAX as u8, &[])).is_ok());
    }

    #[test]
    fn test_range_bounds() {
        let h = Height::new;
        assert!(Range::new(h(5), 0).is_none());
        assert!(Range::new(h(5), PAGE_MAX + 1).is_none());
        assert!(Range::new(h(u64::MAX), 2).is_none());
        assert_eq!(Range::new(h(5), 3).unwrap().last(), h(7));
        assert_eq!(Range::inclusive(h(5), h(7)), Range::new(h(5), 3));
        assert!(Range::inclusive(h(7), h(5)).is_none());
        assert!(Range::inclusive(h(0), h(u64::MAX)).is_none());
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<Message<D>>
        }
    }
}
