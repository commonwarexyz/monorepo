//! This module exports the [`Lazy`] type.

use crate::{Buf, BufsMut, Decode, Encode, EncodeSize, FixedSize, Read, Viewing, Write};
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
/// [`Lazy`] can be serialized and deserialized, implementing [`Read`], [`Write`],
/// and [`EncodeSize`], based on the underlying implementation of `T`.
///
/// Furthermore, we implement [`Eq`], [`Ord`], [`Hash`] based on the implementation
/// of `T` as well. These methods will force deserialization of the value, except that
/// two deferred values with identical bytes are equal without decoding (so compare only
/// values deferred with the same [`Read::Cfg`]).
///
/// A deferred value must not be changed through interior mutability in a way that
/// affects its equality, ordering, or hash.
#[derive(Clone)]
pub struct Lazy<T: Read> {
    /// Raw encoded bytes, either deferred for decoding or pre-encoded from a constructed value.
    pending: Option<Encoded<T>>,
    #[cfg(feature = "std")]
    value: OnceLock<Option<T>>,
    #[cfg(not(feature = "std"))]
    value: Option<T>,
}

#[derive(Clone)]
enum Encoded<T: Read> {
    Deferred(Pending<T>),
    Cached(Bytes),
}

impl<T: Read> Encoded<T> {
    const fn bytes(&self) -> &Bytes {
        match self {
            Self::Deferred(pending) => &pending.bytes,
            Self::Cached(bytes) => bytes,
        }
    }
}

#[derive(Clone)]
struct Pending<T: Read> {
    bytes: Bytes,
    #[cfg_attr(not(feature = "std"), allow(dead_code))]
    cfg: T::Cfg,
}

impl<T: Read> Lazy<T> {
    // I considered calling this "now", but this was too close to "new".
    /// Create a [`Lazy`] using a value.
    #[cfg(feature = "std")]
    pub fn new(value: T) -> Self {
        Self {
            pending: None,
            value: OnceLock::from(Some(value)),
        }
    }

    /// Create a [`Lazy`] using a value.
    #[cfg(not(feature = "std"))]
    pub const fn new(value: T) -> Self {
        Self {
            pending: None,
            value: Some(value),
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
                    pending: Some(Encoded::Deferred(Pending { bytes, cfg })),
                    value: Default::default(),
                }
            } else {
                Self {
                    value: T::decode_cfg(Viewing::new(&bytes), &cfg).ok(),
                    pending: Some(Encoded::Deferred(Pending { bytes, cfg })),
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
        self.value
            .get_or_init(|| {
                let Some(Encoded::Deferred(Pending { bytes, cfg })) = self.pending.as_ref() else {
                    unreachable!("Lazy should have deferred bytes if value is not initialized");
                };
                T::decode_cfg(Viewing::new(bytes), cfg).ok()
            })
            .as_ref()
    }

    /// Returns a reference to the underlying value, or `None` if decoding failed.
    #[cfg(not(feature = "std"))]
    pub const fn get(&self) -> Option<&T> {
        self.value.as_ref()
    }
}

impl<T: Read + Encode> From<T> for Lazy<T> {
    fn from(value: T) -> Self {
        let bytes = value.encode();
        Self {
            pending: Some(Encoded::Cached(bytes)),
            #[cfg(feature = "std")]
            value: OnceLock::from(Some(value)),
            #[cfg(not(feature = "std"))]
            value: Some(value),
        }
    }
}

// # Implementing Codec.
//
// The strategy here is that for writing, we use the underlying bytes stored
// in the value, and for reading, we rely on the type having a fixed size.

impl<T: Read + EncodeSize> EncodeSize for Lazy<T> {
    fn encode_size(&self) -> usize {
        if let Some(pending) = &self.pending {
            return pending.bytes().len();
        }
        self.get()
            .expect("Lazy should have a value if pending is None")
            .encode_size()
    }

    fn encode_inline_size(&self) -> usize {
        if self.pending.is_some() {
            return 0;
        }
        self.get()
            .expect("Lazy should have a value if pending is None")
            .encode_inline_size()
    }
}

impl<T: Read + Write> Write for Lazy<T> {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        if let Some(pending) = &self.pending {
            // Write raw bytes without length prefix (Bytes::write adds a length prefix)
            buf.put_slice(pending.bytes());
            return;
        }
        self.get()
            .expect("Lazy should have a value if pending is None")
            .write(buf);
    }

    fn write_bufs(&self, buf: &mut impl BufsMut) {
        if let Some(pending) = &self.pending {
            // Write raw bytes without length prefix (Bytes::write_bufs adds a length prefix)
            buf.push(pending.bytes().clone());
            return;
        }
        self.get()
            .expect("Lazy should have a value if pending is None")
            .write_bufs(buf);
    }
}

impl<T: Read + FixedSize> Read for Lazy<T> {
    type Cfg = T::Cfg;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, crate::Error> {
        // In this case, we can be a bit more helpful, and fail earlier, rather
        // than deferring this error until later.
        if buf.remaining() < T::SIZE {
            return Err(crate::Error::EndOfBuffer);
        }
        Ok(Self::deferred(&mut buf.take(T::SIZE), cfg.clone()))
    }
}

// # Forwarded Impls
//
// We want to provide some convenience functions which might exist on the underlying
// value in a Lazy. To do so, we really on `get` to access that value.

impl<T: Read + Eq> PartialEq for Lazy<T> {
    fn eq(&self, other: &Self) -> bool {
        // Eq makes every value equal to itself, so identical bytes decode to equal values.
        match (&self.pending, &other.pending) {
            (Some(Encoded::Deferred(a)), Some(Encoded::Deferred(b))) if a.bytes == b.bytes => {
                return true;
            }
            (Some(Encoded::Cached(a)), Some(Encoded::Cached(b))) if a == b => {
                return true;
            }
            _ => {}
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
    use crate::{Copying, Decode, Encode, Write, types::tests::TrackingWriteBuf};
    use bytes::Bytes;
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

    #[cfg(feature = "std")]
    #[test]
    fn test_lazy_eq_equal_bytes_skips_decode() {
        let a = Lazy::<Small>::deferred(&mut Small(7).encode(), ());
        let b = Lazy::<Small>::deferred(&mut Small(7).encode(), ());
        assert!(a == b);
        assert!(a.value.get().is_none());
        assert!(b.value.get().is_none());

        // Differing bytes fall back to comparing decoded values.
        let c = Lazy::<Small>::deferred(&mut Small(8).encode(), ());
        assert!(a != c);
        assert!(a.value.get().is_some());
        assert!(c.value.get().is_some());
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
}
