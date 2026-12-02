//! Draw values so that the ones that matter come up often.
//!
//! [`Draw`] adds ways of drawing a value to [`Unstructured`]. Each reads plain bytes, so a test
//! that draws with them runs under any fuzzer, and each is made so that the values that matter
//! come up often: the ends of a range are drawn far more often than any value in between.
//!
//! ```
//! use arbitrary::Unstructured;
//! use commonware_invariants::draw::Draw as _;
//!
//! let mut u = Unstructured::new(&[0xFF, 0x12, 0x34]);
//! assert_eq!(u.int(0..=1000u32).unwrap(), 1000);
//! ```

use arbitrary::{Result, Unstructured};
use std::ops::RangeInclusive;

mod sealed {
    pub trait Sealed {}
}

/// An integer that [`Draw`] draws.
pub trait Int: sealed::Sealed + Copy {
    #[doc(hidden)]
    fn widen(self) -> i128;

    #[doc(hidden)]
    fn narrow(wide: i128) -> Self;
}

macro_rules! impl_int {
    ($($t:ty),*) => {$(
        impl sealed::Sealed for $t {}

        impl Int for $t {
            fn widen(self) -> i128 {
                self as i128
            }

            fn narrow(wide: i128) -> Self {
                wide as Self
            }
        }
    )*};
}

impl_int!(u8, u16, u32, u64, usize, i8, i16, i32, i64, isize);

/// A draw whose first byte is below this takes one of the ends of its range.
const ENDS: u8 = 16;

/// A draw whose first byte is at least this takes the highest value of its range.
const HIGHEST: u8 = 240;

/// Ways of drawing a value from [`Unstructured`] so that the values that matter come up often.
pub trait Draw {
    /// Draws an integer of a range, and one of its ends often.
    ///
    /// Reads a byte that says how to choose, and then the bytes that `int_in_range` reads for
    /// the range. One first byte in sixteen takes the highest value, one in sixteen takes either
    /// end, and the others take any value, as `int_in_range` does. Bytes that are all zero draw
    /// the lowest value, and bytes that are all one the highest. A range of one value reads
    /// nothing.
    ///
    /// # Panics
    ///
    /// Panics if the range is empty.
    fn int<T: Int>(&mut self, range: RangeInclusive<T>) -> Result<T>;
}

impl Draw for Unstructured<'_> {
    fn int<T: Int>(&mut self, range: RangeInclusive<T>) -> Result<T> {
        let (low, high) = (range.start().widen(), range.end().widen());
        assert!(low <= high, "`Draw::int` requires a non-empty range");
        if low == high {
            return Ok(T::narrow(low));
        }
        // The widest integer is 64 bits, so the range spans at most that much.
        let span = (high - low) as u64;
        let how: u8 = self.arbitrary()?;
        let any = self.int_in_range(0..=span)?;
        let value = match how {
            HIGHEST.. => high,
            ..ENDS if any % 2 == 1 => high,
            ..ENDS => low,
            _ => low + i128::from(any),
        };
        Ok(T::narrow(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn int_of_zeros_is_lowest() {
        let mut u = Unstructured::new(&[0; 16]);
        assert_eq!(u.int(3..=1000u16).unwrap(), 3);
        assert_eq!(u.int(i64::MIN..=i64::MAX).unwrap(), i64::MIN);
        assert_eq!(u.int(-5..=5i8).unwrap(), -5);
    }

    #[test]
    fn int_of_ones_is_highest() {
        let mut u = Unstructured::new(&[0xFF; 16]);
        assert_eq!(u.int(3..=1000u16).unwrap(), 1000);
        assert_eq!(u.int(i64::MIN..=i64::MAX).unwrap(), i64::MAX);
        assert_eq!(u.int(-5..=5i8).unwrap(), 5);
    }

    #[test]
    fn int_of_no_data_is_lowest() {
        let mut u = Unstructured::new(&[]);
        assert_eq!(u.int(3..=1000u16).unwrap(), 3);
    }

    #[test]
    fn int_of_one_value_reads_nothing() {
        let mut u = Unstructured::new(&[1, 2, 3]);
        assert_eq!(u.int(7..=7u64).unwrap(), 7);
        assert_eq!(u.len(), 3);
    }

    #[test]
    fn int_is_in_range() {
        for how in 0..=u8::MAX {
            for any in 0..=u8::MAX {
                let sample = [how, any, !any];
                let mut u = Unstructured::new(&sample);
                assert!((-300..=300).contains(&u.int(-300..=300i16).unwrap()));
                assert_eq!(u.len(), 0);
                let mut u = Unstructured::new(&sample);
                assert!((250..=254).contains(&u.int(250..=254u8).unwrap()));
                assert_eq!(u.len(), 1);
            }
        }
    }

    #[test]
    fn int_takes_every_value() {
        let mut seen = [false; 5];
        for any in 0..=u8::MAX {
            let sample = [0x80, any];
            let mut u = Unstructured::new(&sample);
            seen[u.int(250..=254u8).unwrap() as usize - 250] = true;
        }
        assert_eq!(seen, [true; 5]);
    }

    #[test]
    #[should_panic(expected = "non-empty range")]
    #[allow(clippy::reversed_empty_ranges)]
    fn int_of_empty_range() {
        let _ = Unstructured::new(&[]).int(2..=1u8);
    }
}
