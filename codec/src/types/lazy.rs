//! This module exports the [`Lazy`] type.

use crate::{
    Buf, BufsMut, Decode, Encode, EncodeSize, Read, ReadSize, Viewing, Write, util::at_least,
};
use bytes::{Buf as _, Bytes};
use core::hash::Hash;
#[cfg(feature = "std")]
use std::sync::OnceLock;

/// A type which can be deserialized lazily.
///
/// This is useful when deserializing a value is expensive, and you don't want
/// to immediately pay this cost. This type allows you to move this cost to a
/// later point in your program, or use parallelism to spread the cost across
/// computing cores.
///
/// # Usage
///
/// Any usage of the type requires that `T` implements [`Read`], because we need
/// to know what type [`Read::Cfg`] is.
///
/// ## Construction
///
/// If you have a `T`, you can use [`Lazy::new`]:
///
/// ```
/// # use commonware_codec::types::lazy::Lazy;
/// let l = Lazy::new(4000u64);
/// ```
///
/// or [`Into`]:
///
/// ```
/// # use commonware_codec::types::lazy::Lazy;
/// let l: Lazy<u64> = 4000u64.into();
/// ```
///
/// If you have an immutable `T` that will be serialized repeatedly (for example,
/// a BLS signature whose encoding is expensive), use [`Lazy::encoded`] to eagerly
/// cache its encoded bytes:
///
/// ```
/// # use commonware_codec::types::lazy::Lazy;
/// let l = Lazy::encoded(4000u64);
/// ```
///
/// If you *don't* have a `T`, then you can instead create a [`Lazy`] using
/// bytes and a [`Read::Cfg`]:
///
/// ```
/// # use commonware_codec::{Encode, types::lazy::Lazy};
/// let l: Lazy<u64> = Lazy::deferred(&mut 4000u64.encode(), ());
/// ```
///
/// ## Consumption
///
/// Given a [`Lazy`], use [`Lazy::get`] to access the value:
///
/// ```
/// # use commonware_codec::{Encode, types::lazy::Lazy};
/// let l = Lazy::<u64>::deferred(&mut 4000u64.encode(), ());
/// assert_eq!(l.get(), Some(&4000u64));
/// // Does not pay the cost of deserializing again
/// assert_eq!(l.get(), Some(&4000u64));
/// ```
///
/// This returns an [`Option`], because deserialization might fail.
///
/// ## Traits
///
/// [`Read`] uses [`ReadSize`] to retain one complete encoding. An invalid size prefix or a
/// truncated value fails the read. If the contents are invalid, [`Self::get`] returns `None`.
/// With `std`, decoding happens on first access. Without `std`, the read caches the result.
///
/// Furthermore, we implement [`Eq`], [`Ord`], [`Hash`] based on the implementation
/// of `T` as well. These methods will force deserialization of the value, except that
/// two deferred values with identical bytes are equal without decoding (so compare only
/// values deferred with the same [`Read::Cfg`]).
///
/// A deferred or pre-encoded value must not be changed through interior mutability in a way that
/// affects its equality, ordering, hash, or encoded representation.
#[derive(Clone)]
pub struct Lazy<T: Read> {
    inner: Inner<T>,
}

#[derive(Clone)]
enum Inner<T: Read> {
    /// Materialized value, optionally with cached encoded bytes from [`Lazy::encoded`].
    Ready { value: T, bytes: Option<Bytes> },
    /// Encoded bytes awaiting lazy decode.
    Deferred {
        bytes: Bytes,
        #[cfg_attr(not(feature = "std"), allow(dead_code))]
        cfg: T::Cfg,
        #[cfg(feature = "std")]
        value: OnceLock<Option<T>>,
        #[cfg(not(feature = "std"))]
        value: Option<T>,
    },
}

impl<T: Read> Lazy<T> {
    // I considered calling this "now", but this was too close to "new".
    /// Create a [`Lazy`] using a value.
    pub const fn new(value: T) -> Self {
        Self {
            inner: Inner::Ready { value, bytes: None },
        }
    }

    /// Create a [`Lazy`] by deferring decoding of an underlying value.
    ///
    /// Retains the remaining encoded bytes, sharing the input allocation when possible
    /// and copying otherwise.
    ///
    /// Use [`Self::get`] to access the actual value, by decoding these bytes.
    pub fn deferred(buf: &mut impl Buf, cfg: T::Cfg) -> Self {
        let bytes = buf.copy_to_bytes(buf.remaining());
        cfg_if::cfg_if! {
            if #[cfg(feature = "std")] {
                Self {
                    inner: Inner::Deferred {
                        bytes,
                        cfg,
                        value: Default::default(),
                    },
                }
            } else {
                let value = T::decode_cfg(Viewing::new(&bytes), &cfg).ok();
                Self {
                    inner: Inner::Deferred { bytes, cfg, value },
                }
            }
        }
    }

    /// Force decoding of the underlying value.
    ///
    /// This will return `None` only if decoding the value fails.
    ///
    /// This function wil incur the cost of decoding the value only once,
    /// so there's no need to cache its output.
    #[cfg(feature = "std")]
    pub fn get(&self) -> Option<&T> {
        match &self.inner {
            Inner::Ready { value, .. } => Some(value),
            Inner::Deferred { bytes, cfg, value } => value
                .get_or_init(|| T::decode_cfg(Viewing::new(bytes), cfg).ok())
                .as_ref(),
        }
    }

    /// Returns a reference to the underlying value, or `None` if decoding failed.
    #[cfg(not(feature = "std"))]
    pub const fn get(&self) -> Option<&T> {
        match &self.inner {
            Inner::Ready { value, .. } => Some(value),
            Inner::Deferred { value, .. } => value.as_ref(),
        }
    }
}

impl<T: Read + Encode> Lazy<T> {
    /// Create a [`Lazy`] using a value and eagerly cache its encoded bytes.
    ///
    /// Subsequent calls to [`EncodeSize`], [`Write::write`], and [`Write::write_bufs`] reuse
    /// the cached bytes instead of re-encoding `value`.
    ///
    /// Like [`Self::deferred`], the wrapped value must not be changed through interior
    /// mutability in a way that changes its encoded representation.
    pub fn encoded(value: T) -> Self {
        let bytes = value.encode();
        Self {
            inner: Inner::Ready {
                value,
                bytes: Some(bytes),
            },
        }
    }
}

impl<T: Read + Encode> From<T> for Lazy<T> {
    fn from(value: T) -> Self {
        Self::new(value)
    }
}

// Deferred and pre-encoded values keep their original bytes for sizing and writing.
impl<T: Read + EncodeSize> EncodeSize for Lazy<T> {
    fn encode_size(&self) -> usize {
        match &self.inner {
            Inner::Ready {
                bytes: Some(bytes), ..
            }
            | Inner::Deferred { bytes, .. } => bytes.len(),
            Inner::Ready { value, bytes: None } => value.encode_size(),
        }
    }

    fn encode_inline_size(&self) -> usize {
        match &self.inner {
            Inner::Ready { bytes: Some(_), .. } | Inner::Deferred { .. } => 0,
            Inner::Ready { value, bytes: None } => value.encode_inline_size(),
        }
    }
}

impl<T: Read + Write> Write for Lazy<T> {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        match &self.inner {
            Inner::Ready {
                bytes: Some(bytes), ..
            }
            | Inner::Deferred { bytes, .. } => {
                // Write raw bytes without length prefix (Bytes::write adds a length prefix)
                buf.put_slice(bytes);
            }
            Inner::Ready { value, bytes: None } => value.write(buf),
        }
    }

    fn write_bufs(&self, buf: &mut impl BufsMut) {
        match &self.inner {
            Inner::Ready {
                bytes: Some(bytes), ..
            }
            | Inner::Deferred { bytes, .. } => {
                // Write raw bytes without length prefix (Bytes::write_bufs adds a length prefix)
                buf.push(bytes.clone());
            }
            Inner::Ready { value, bytes: None } => value.write_bufs(buf),
        }
    }
}

impl<T: ReadSize> Read for Lazy<T> {
    type Cfg = T::Cfg;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, crate::Error> {
        let len = T::peek_size(buf, cfg)?;
        at_least(buf, len)?;
        Ok(Self::deferred(&mut buf.take(len), cfg.clone()))
    }
}

// # Forwarded Impls
//
// We want to provide some convenience functions which might exist on the underlying
// value in a Lazy. To do so, we really on `get` to access that value.

impl<T: Read + Eq> PartialEq for Lazy<T> {
    fn eq(&self, other: &Self) -> bool {
        // Eq makes every value equal to itself, so identical bytes decode to equal values.
        if let (Inner::Deferred { bytes: a, .. }, Inner::Deferred { bytes: b, .. }) =
            (&self.inner, &other.inner)
            && a == b
        {
            return true;
        }
        self.get() == other.get()
    }
}

impl<T: Read + Eq> Eq for Lazy<T> {}

impl<T: Read + PartialOrd + Eq> PartialOrd for Lazy<T> {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        self.get().partial_cmp(&other.get())
    }
}

impl<T: Read + Ord> Ord for Lazy<T> {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.get().cmp(&other.get())
    }
}

impl<T: Read + Hash> Hash for Lazy<T> {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.get().hash(state);
    }
}

impl<T: Read + core::fmt::Debug> core::fmt::Debug for Lazy<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.get().fmt(f)
    }
}

#[cfg(any(test, feature = "fuzz"))]
#[commonware_macros::stability(ALPHA)]
pub(crate) mod fuzz {
    use super::Lazy;
    use crate::{DecodeExt, Encode, FixedSize, Read, Write};
    use arbitrary::{Arbitrary, Unstructured};

    /// A byte that's always <= 100
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub(super) struct Small(pub(super) u8);

    impl FixedSize for Small {
        const SIZE: usize = 1;
    }

    impl Write for Small {
        fn write(&self, buf: &mut impl bytes::BufMut) {
            self.0.write(buf);
        }
    }

    impl Read for Small {
        type Cfg = ();

        fn read_cfg(buf: &mut impl crate::Buf, _cfg: &Self::Cfg) -> Result<Self, crate::Error> {
            let byte = u8::read_cfg(buf, &())?;
            if byte > 100 {
                return Err(crate::Error::Invalid("Small", "value > 100"));
            }
            Ok(Self(byte))
        }
    }

    impl<'a> Arbitrary<'a> for Small {
        fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
            Ok(Self(u.int_in_range(0..=100)?))
        }
    }

    /// Inputs for checking [`Lazy`] against direct decoding.
    #[derive(Debug)]
    pub struct Plan {
        a: Small,
        b: Small,
        raw: [u8; 2],
    }

    impl<'a> Arbitrary<'a> for Plan {
        fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
            let (a, b, raw) = u.arbitrary()?;
            Ok(Self { a, b, raw })
        }
    }

    impl Plan {
        /// Check that lazy values preserve encoded bytes and agree with eager
        /// decoding and comparison, including when decoding fails.
        pub fn run(self) {
            let Self { a, b, raw } = self;
            let encoded = a.encode();
            let from_new = Lazy::new(a);
            let from_deferred = Lazy::<Small>::deferred(&mut encoded.clone(), ());
            assert_eq!(from_new.encode(), encoded);
            assert_eq!(from_deferred.encode(), encoded);
            assert_eq!(from_new, from_deferred);

            let other = Lazy::new(b);
            assert_eq!(a == b, from_new == other);
            assert_eq!(a < b, from_new < other);
            assert_eq!(a >= b, from_new >= other);

            let raw = raw.map(|byte| byte.encode());
            let [a, b] = raw.clone().map(|bytes| Small::decode(bytes).ok());
            let [la, lb] = raw.clone().map(|bytes| {
                Lazy::<Small>::decode(bytes)
                    .ok()
                    .and_then(|value| value.get().copied())
            });
            assert_eq!((a, b), (la, lb));
            let [la, lb] = raw.map(|mut bytes| Lazy::<Small>::deferred(&mut bytes, ()));
            assert_eq!(a == b, la == lb);
        }
    }
}

#[cfg(test)]
mod test {
    use super::{
        Lazy,
        fuzz::{Plan, Small},
    };
    use crate::{
        Buf, Copying, Decode, Encode, EncodeSize, Error, Read, ReadExt, ReadSize, Write,
        types::tests::TrackingWriteBuf,
    };
    use bytes::{Buf as _, Bytes};
    use commonware_invariants::minifuzz;

    #[test]
    fn test_lazy_matches_direct() {
        minifuzz::Builder::default()
            .with_search_limit(1024)
            .test(|u| {
                u.arbitrary::<Plan>()?.run();
                Ok(())
            });
    }

    struct Tagged(Option<Small>);

    impl Read for Tagged {
        type Cfg = ();

        fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, Error> {
            Option::read(buf).map(Self)
        }
    }

    impl ReadSize for Tagged {
        fn peek_size(buf: &impl Buf, _: &()) -> Result<usize, Error> {
            match buf.chunk().first() {
                Some(0) => Ok(1),
                Some(1) => Ok(2),
                Some(_) => Err(Error::InvalidBool),
                None => Err(Error::EndOfBuffer),
            }
        }
    }

    #[test]
    fn test_lazy_variable_fields() {
        // The first tag and its payload can live in separate chunks.
        //
        //   Some(7)   None   Some(invalid)   next field
        //   01 | 07    00      01 ff            2a
        let mut buf = Bytes::from_static(&[1]).chain(Bytes::from_static(&[7, 0, 1, 255, 42]));
        let first = Lazy::<Tagged>::read(&mut buf).unwrap();
        let second = Lazy::<Tagged>::read(&mut buf).unwrap();
        let third = Lazy::<Tagged>::read(&mut buf).unwrap();
        assert_eq!(u8::read(&mut buf).unwrap(), 42);

        // The tag determines the boundary even when the contents are invalid.
        #[cfg(feature = "std")]
        assert!(
            matches!(&first.inner, super::Inner::Deferred { value, .. } if value.get().is_none())
        );
        assert_eq!(first.get().unwrap().0, Some(Small(7)));
        assert_eq!(second.get().unwrap().0, None);
        assert!(third.get().is_none());
    }

    #[test]
    fn test_lazy_rejects_incomplete_or_unknown_tags_without_advancing() {
        for bytes in [&[][..], &[1], &[2]] {
            let mut buf = Copying(bytes);
            assert!(Lazy::<Tagged>::read(&mut buf).is_err());
            assert_eq!(buf.remaining(), bytes.len());
        }
    }

    #[cfg(feature = "std")]
    #[test]
    fn test_lazy_eq_equal_bytes_skips_decode() {
        let is_decoded = |lazy: &Lazy<Small>| matches!(&lazy.inner, super::Inner::Deferred { value, .. } if value.get().is_some());

        let a = Lazy::<Small>::deferred(&mut Small(7).encode(), ());
        let b = Lazy::<Small>::deferred(&mut Small(7).encode(), ());
        assert!(a == b);
        assert!(!is_decoded(&a));
        assert!(!is_decoded(&b));

        // Differing bytes fall back to comparing decoded values.
        let c = Lazy::<Small>::deferred(&mut Small(8).encode(), ());
        assert!(a != c);
        assert!(is_decoded(&a));
        assert!(is_decoded(&c));
    }

    #[test]
    fn test_lazy_view() {
        let value: Vec<Lazy<Small>> = (0..64u8).map(|i| Lazy::new(Small(i))).collect();
        let source = value.encode();
        let cfg = ((..).into(), ());
        let range = source.as_ptr_range();

        // Decoding from the owned buffer defers every element as a view of it
        let decoded = Vec::<Lazy<Small>>::decode_cfg(source.clone(), &cfg).unwrap();
        assert_eq!(decoded, value);
        let mut buf = TrackingWriteBuf::new();
        decoded.write_bufs(&mut buf);
        assert_eq!(buf.pushed.len(), value.len());
        assert!(buf.pushed.iter().all(|b| range.contains(&b.as_ptr())));

        // Decoding from a slice of it copies every element
        let copied = Vec::<Lazy<Small>>::decode_cfg(Copying(&source), &cfg).unwrap();
        assert_eq!(copied, value);
        let mut buf = TrackingWriteBuf::new();
        copied.write_bufs(&mut buf);
        assert_eq!(buf.pushed.len(), value.len());
        assert!(buf.pushed.iter().all(|b| !range.contains(&b.as_ptr())));
    }

    #[test]
    fn test_lazy_get_shares_retained_bytes() {
        let encoded = Bytes::from_static(b"hello").encode();
        let range = encoded.as_ptr_range();
        let lazy = Lazy::<Bytes>::deferred(&mut encoded.clone(), (..).into());
        let value = lazy.get().unwrap();
        assert_eq!(value, &b"hello"[..]);
        assert!(range.contains(&value.as_ptr()));

        // Retained fields after a scalar slice at their own offsets.
        let fields = (
            Bytes::from_static(b"hello"),
            7u32,
            Bytes::from_static(b"world"),
        );
        let fields = fields.encode();
        let cfg = ((..).into(), (), (..).into());
        let lazy = Lazy::<(Bytes, u32, Bytes)>::deferred(&mut fields.clone(), cfg);
        let (first, scalar, second) = lazy.get().unwrap();
        assert_eq!(first, &b"hello"[..]);
        assert_eq!(*scalar, 7);
        assert_eq!(second, &b"world"[..]);
        assert_eq!(first.as_ptr(), fields[1..].as_ptr());
        assert_eq!(second.as_ptr(), fields[11..].as_ptr());

        // Trailing bytes fail decoding.
        let mut extra = encoded.to_vec();
        extra.push(0);
        let lazy = Lazy::<Bytes>::deferred(&mut Bytes::from(extra), (..).into());
        assert!(lazy.get().is_none());
    }

    #[test]
    fn test_lazy_encoded_caches_bytes() {
        let cached = Lazy::encoded(Small(42));
        let uncached = Lazy::new(Small(42));
        let from = Lazy::from(Small(42));
        let deferred = Lazy::<Small>::deferred(&mut Small(42).encode(), ());

        // Repeated writes share the cached Bytes allocation instead of re-encoding.
        let mut first = TrackingWriteBuf::new();
        cached.write_bufs(&mut first);
        let mut second = TrackingWriteBuf::new();
        cached.write_bufs(&mut second);
        assert_eq!(first.pushed.len(), 1);
        assert_eq!(second.pushed.len(), 1);
        assert_eq!(first.pushed[0].as_ptr(), second.pushed[0].as_ptr());

        // Size accounting, encoding, and equality match uncached, From, and deferred variants.
        assert_eq!(cached.encode_size(), uncached.encode_size());
        assert_eq!(cached.encode_size(), deferred.encode_size());
        assert_eq!(cached.encode_inline_size(), 0);
        assert_eq!(deferred.encode_inline_size(), 0);
        assert_eq!(
            uncached.encode_inline_size(),
            Small(42).encode_inline_size()
        );
        assert_eq!(from.encode_inline_size(), Small(42).encode_inline_size());
        let mut uncached_buf = TrackingWriteBuf::new();
        uncached.write_bufs(&mut uncached_buf);
        assert!(uncached_buf.pushed.is_empty());
        assert_eq!(cached.encode(), uncached.encode());
        assert_eq!(cached.encode(), from.encode());
        assert_eq!(cached.encode(), deferred.encode());
        assert_eq!(cached.get(), Some(&Small(42)));
        assert_eq!(cached, uncached);
        assert_eq!(cached, from);
        assert_eq!(cached, deferred);
        assert_eq!(cached, Lazy::encoded(Small(42)));
        assert_ne!(cached, Lazy::encoded(Small(7)));
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct CellByte(core::cell::Cell<u8>);

    impl crate::FixedSize for CellByte {
        const SIZE: usize = 1;
    }

    impl Write for CellByte {
        fn write(&self, buf: &mut impl bytes::BufMut) {
            self.0.get().write(buf);
        }
    }

    impl crate::Read for CellByte {
        type Cfg = ();

        fn read_cfg(buf: &mut impl crate::Buf, _: &()) -> Result<Self, crate::Error> {
            Ok(Self(core::cell::Cell::new(u8::read_cfg(buf, &())?)))
        }
    }

    #[test]
    fn test_lazy_from_matches_new_with_interior_mutability() {
        let from = Lazy::from(CellByte(core::cell::Cell::new(1)));
        let new = Lazy::new(CellByte(core::cell::Cell::new(2)));
        from.get().unwrap().0.set(2);
        assert_eq!(from, new);
        assert_eq!(from.encode(), new.encode());
        assert_eq!(from.encode(), Bytes::from_static(&[2]));
    }
}
