/// Define a distinct fixed-width digest shared by the implementations of one hash function.
#[doc(hidden)]
#[macro_export]
macro_rules! define_digest {
    ($name:literal, $len:expr, $hasher:ty) => {
        #[doc = concat!("The ", $name, " digest in byte order.")]
        #[derive(
            Clone, Copy, Eq, PartialEq, Hash, commonware_codec::FixedArray, zeroize::Zeroize,
        )]
        #[fixed_array(infallible)]
        #[repr(transparent)]
        pub struct Digest(pub [u8; $len]);

        impl Ord for Digest {
            #[inline]
            fn cmp(&self, other: &Self) -> core::cmp::Ordering {
                $crate::__private::FixedBytes::new(self.0)
                    .cmp(&$crate::__private::FixedBytes::new(other.0))
            }
        }

        impl PartialOrd for Digest {
            #[inline]
            fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
                Some(self.cmp(other))
            }
        }

        #[cfg(feature = "arbitrary")]
        impl<'a> arbitrary::Arbitrary<'a> for Digest {
            fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
                let len = u.int_in_range(0..=256)?;
                Ok(<$hasher as $crate::Hasher>::hash(&[u.bytes(len)?]))
            }
        }

        impl commonware_codec::Write for Digest {
            fn write(&self, buf: &mut impl $crate::__private::BufMut) {
                self.0.write(buf);
            }
        }

        impl commonware_codec::Read for Digest {
            type Cfg = ();

            fn read_cfg(
                buf: &mut impl commonware_codec::Buf,
                _: &(),
            ) -> Result<Self, commonware_codec::Error> {
                commonware_codec::ReadExt::read(buf).map(Self)
            }
        }

        impl commonware_codec::FixedSize for Digest {
            const SIZE: usize = $len;
        }

        impl $crate::__private::Span for Digest {}
        impl $crate::__private::Array for Digest {}

        impl AsRef<[u8]> for Digest {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }

        impl core::ops::Deref for Digest {
            type Target = [u8];

            fn deref(&self) -> &[u8] {
                &self.0
            }
        }

        impl core::fmt::Debug for Digest {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                core::fmt::Display::fmt(self, f)
            }
        }

        impl core::fmt::Display for Digest {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "{}", commonware_formatting::Hex(&self.0))
            }
        }

        impl $crate::Digest for Digest {
            const EMPTY: Self = Self([0; $len]);
        }

        impl $crate::__private::Random for Digest {
            fn random(mut rng: impl $crate::__private::CryptoRng) -> Self {
                let mut array = [0; $len];
                rng.fill_bytes(&mut array);
                Self(array)
            }
        }
    };
}
