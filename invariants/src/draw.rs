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
//!
//! # What to draw with
//!
//! A test knows which of its values matter, and each of these is a way to say so.
//!
//! | To draw | Use | Which often takes |
//! |---|---|---|
//! | A size, a count | [`int`](Draw::int) | Both ends of the range |
//! | A size with thresholds | [`int_at`](Draw::int_at), [`int_near`](Draw::int_near) | The thresholds, and the values next to them |
//! | Which operation to run, an entry of a table | [`choice`](Draw::choice), [`one_of`](Draw::one_of) | Every alternative as often as any other |
//! | The same, but some more often | [`weighted`](Draw::weighted) | Each alternative as often as its weight says |
//! | A position in a collection | [`index`](Draw::index), [`split`](Draw::split) | The first and the last |
//! | A key of a sequence of operations | [`recur`](Draw::recur) | A key drawn before |
//! | A message | [`shaped_bytes`](Draw::shaped_bytes) | Bytes that are all zero, all the same, or count up |
//! | A batch | [`items`](Draw::items) | Items that are all the same, or all but one |
//! | A value of a type that has distinguished values | [`special`](Draw::special) | Each of them |
//! | An encoding that must be rejected | [`corrupted`](Draw::corrupted) | Each way of being wrong |

use arbitrary::{Arbitrary, Error, Result, Unstructured};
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

/// The values of a type that a test ought to see, because code is likely to treat them in a way
/// of their own: the least and the most, an identity, an encoding that is not canonical.
pub trait Landmarks: Sized {
    /// Returns those values.
    fn landmarks() -> Vec<Self>;
}

/// A draw without marks whose first byte is below this takes one of the ends of its range.
const ENDS: u8 = 16;

/// A draw with marks whose first byte is below this takes one of its marks, or one of the ends
/// of its range.
const MARKS: u8 = 128;

/// A draw whose first byte is at least this takes the highest value of its range.
const HIGHEST: u8 = 240;

/// Ways of drawing a value from [`Unstructured`] so that the values that matter come up often.
pub trait Draw<'a> {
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

    /// Draws an integer of a range, and often one of its ends or one of some marks: the values
    /// in between that matter, such as the sizes at which code goes another way.
    ///
    /// Reads what [`int`](Self::int) reads. Half of the first bytes take an end or a mark. A
    /// mark outside of the range is never taken.
    ///
    /// # Panics
    ///
    /// Panics if the range is empty.
    fn int_at<T: Int>(&mut self, range: RangeInclusive<T>, marks: &[T]) -> Result<T>;

    /// Draws an integer of a range, and often one of its ends, one of some marks, or a value one
    /// below or one above a mark.
    ///
    /// Reads what [`int`](Self::int) reads, and chooses as [`int_at`](Self::int_at) does.
    ///
    /// # Panics
    ///
    /// Panics if the range is empty.
    fn int_near<T: Int>(&mut self, range: RangeInclusive<T>, marks: &[T]) -> Result<T>;

    /// Draws which of `count` alternatives to take, from 0, each as often as any other.
    ///
    /// Reads the bytes that `int_in_range` reads for `0..=count - 1`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::EmptyChoose`] if there are no alternatives.
    fn choice(&mut self, count: usize) -> Result<usize>;

    /// Draws one of some items, each as often as any other.
    ///
    /// Reads what [`choice`](Self::choice) reads.
    ///
    /// # Errors
    ///
    /// Returns [`Error::EmptyChoose`] if there are no items.
    fn one_of<'t, T>(&mut self, items: &'t [T]) -> Result<&'t T>;

    /// Draws which of some alternatives to take, from 0, each as often as its weight is of the
    /// sum of the weights.
    ///
    /// Reads the bytes that `int_in_range` reads for a range of as many values as that sum.
    ///
    /// # Errors
    ///
    /// Returns [`Error::EmptyChoose`] if the weights are all zero.
    fn weighted(&mut self, weights: &[u32]) -> Result<usize>;

    /// Draws a position in a collection of `len` items, and the first or the last often.
    ///
    /// Reads what [`int`](Self::int) reads for `0..=len - 1`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::EmptyChoose`] if the collection is empty.
    fn index(&mut self, len: usize) -> Result<usize>;

    /// Draws where to split a collection of `len` items in two: how many go to the first part.
    /// Often one part is empty, or holds a single item.
    ///
    /// Reads what [`int`](Self::int) reads for `0..=len`.
    fn split(&mut self, len: usize) -> Result<usize>;

    /// Draws a value that was seen before, or a fresh one. With nothing seen, draws a fresh one.
    ///
    /// A sequence of operations on keys only does much when keys recur, which keys drawn each
    /// on their own all but never do.
    fn recur<T: Clone>(
        &mut self,
        seen: &[T],
        fresh: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T>;

    /// Draws `len` bytes of some shape: all zero, all one, all the same, counting up, or any.
    fn shaped_bytes(&mut self, len: usize) -> Result<Vec<u8>>;

    /// Draws `len` items of some shape: each drawn on its own, all the same, or all the same
    /// but for one.
    fn items<T: Clone>(
        &mut self,
        len: usize,
        item: impl FnMut(&mut Self) -> Result<T>,
    ) -> Result<Vec<T>>;

    /// Draws a value of a type, and one of its [`Landmarks`] half of the time.
    fn special<T: Landmarks + Arbitrary<'a>>(&mut self) -> Result<T>;

    /// Draws bytes that differ from some valid ones in one way: a bit is flipped, the end is
    /// cut off, a byte is added, or a byte is set to zero or to all ones.
    ///
    /// What reads the valid bytes ought to reject most of what this draws.
    fn corrupted(&mut self, valid: &[u8]) -> Result<Vec<u8>>;
}

impl<'a> Draw<'a> for Unstructured<'a> {
    fn int<T: Int>(&mut self, range: RangeInclusive<T>) -> Result<T> {
        let (low, high) = bounds(&range, "int");
        chosen(self, low, high, 0, |_| 0).map(T::narrow)
    }

    fn int_at<T: Int>(&mut self, range: RangeInclusive<T>, marks: &[T]) -> Result<T> {
        let (low, high) = bounds(&range, "int_at");
        chosen(self, low, high, marks.len(), |mark| marks[mark].widen()).map(T::narrow)
    }

    fn int_near<T: Int>(&mut self, range: RangeInclusive<T>, marks: &[T]) -> Result<T> {
        let (low, high) = bounds(&range, "int_near");
        chosen(self, low, high, 3 * marks.len(), |mark| {
            marks[mark / 3].widen() + (mark % 3) as i128 - 1
        })
        .map(T::narrow)
    }

    fn choice(&mut self, count: usize) -> Result<usize> {
        if count == 0 {
            return Err(Error::EmptyChoose);
        }
        self.int_in_range(0..=count - 1)
    }

    fn one_of<'t, T>(&mut self, items: &'t [T]) -> Result<&'t T> {
        self.choice(items.len()).map(|item| &items[item])
    }

    fn weighted(&mut self, weights: &[u32]) -> Result<usize> {
        let ends: Vec<u64> = weights
            .iter()
            .scan(0, |sum, &weight| {
                *sum += u64::from(weight);
                Some(*sum)
            })
            .collect();
        let sum = ends.last().copied().unwrap_or(0);
        if sum == 0 {
            return Err(Error::EmptyChoose);
        }
        let any = self.int_in_range(0..=sum - 1)?;
        Ok(ends.partition_point(|&end| end <= any))
    }

    fn index(&mut self, len: usize) -> Result<usize> {
        if len == 0 {
            return Err(Error::EmptyChoose);
        }
        chosen(self, 0, len as i128 - 1, 0, |_| 0).map(usize::narrow)
    }

    fn split(&mut self, len: usize) -> Result<usize> {
        let len = len as i128;
        chosen(self, 0, len, 2, |mark| [1, len - 1][mark]).map(usize::narrow)
    }

    fn recur<T: Clone>(
        &mut self,
        seen: &[T],
        fresh: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        if seen.is_empty() || self.choice(2)? == 0 {
            return fresh(self);
        }
        // The last of them is the one that the test is the most likely to still hold.
        let back = self.index(seen.len())?;
        Ok(seen[seen.len() - 1 - back].clone())
    }

    fn shaped_bytes(&mut self, len: usize) -> Result<Vec<u8>> {
        let mut bytes = vec![0; len];
        match self.choice(5)? {
            0 => {}
            1 => bytes.fill(u8::MAX),
            2 => bytes.fill(self.arbitrary()?),
            3 => {
                let first: u8 = self.arbitrary()?;
                for (at, byte) in bytes.iter_mut().enumerate() {
                    *byte = first.wrapping_add(at as u8);
                }
            }
            _ => self.fill_buffer(&mut bytes)?,
        }
        Ok(bytes)
    }

    fn items<T: Clone>(
        &mut self,
        len: usize,
        mut item: impl FnMut(&mut Self) -> Result<T>,
    ) -> Result<Vec<T>> {
        if len < 2 {
            return (0..len).map(|_| item(self)).collect();
        }
        match self.choice(3)? {
            0 => (0..len).map(|_| item(self)).collect(),
            1 => Ok(vec![item(self)?; len]),
            _ => {
                let mut items = vec![item(self)?; len];
                let odd = self.index(len)?;
                items[odd] = item(self)?;
                Ok(items)
            }
        }
    }

    fn special<T: Landmarks + Arbitrary<'a>>(&mut self) -> Result<T> {
        if self.choice(2)? == 0 {
            return self.arbitrary();
        }
        let mut landmarks = T::landmarks();
        if landmarks.is_empty() {
            return self.arbitrary();
        }
        let landmark = self.choice(landmarks.len())?;
        Ok(landmarks.swap_remove(landmark))
    }

    fn corrupted(&mut self, valid: &[u8]) -> Result<Vec<u8>> {
        let mut bytes = valid.to_vec();
        // Nothing can be taken from no bytes.
        let way = if bytes.is_empty() { 0 } else { self.choice(4)? };
        match way {
            0 => bytes.push(self.arbitrary()?),
            1 => {
                let bit = self.index(8 * bytes.len())?;
                bytes[bit / 8] ^= 1 << (bit % 8);
            }
            2 => {
                let len = self.index(bytes.len())?;
                bytes.truncate(len);
            }
            _ => {
                let byte = self.index(bytes.len())?;
                bytes[byte] = match bytes[byte] {
                    0 => u8::MAX,
                    u8::MAX => 0,
                    _ if self.choice(2)? == 0 => 0,
                    _ => u8::MAX,
                };
            }
        }
        Ok(bytes)
    }
}

/// The ends of a range, which may not be empty.
fn bounds<T: Int>(range: &RangeInclusive<T>, draw: &str) -> (i128, i128) {
    let (low, high) = (range.start().widen(), range.end().widen());
    assert!(low <= high, "`Draw::{draw}` requires a non-empty range");
    (low, high)
}

/// Draws an integer of a range from a byte that says how to choose, and then the bytes of any
/// value of the range. The range has `marks` marks, each given by `mark`.
fn chosen(
    u: &mut Unstructured<'_>,
    low: i128,
    high: i128,
    marks: usize,
    mark: impl Fn(usize) -> i128,
) -> Result<i128> {
    if low == high {
        return Ok(low);
    }
    // The widest integer is 64 bits, so the range spans at most that much.
    let span = (high - low) as u64;
    let how: u8 = u.arbitrary()?;
    let any = u.int_in_range(0..=span)?;
    let landmarks = if marks == 0 { ENDS } else { MARKS };
    let landmark = (any % (marks as u64 + 2)) as usize;
    Ok(match how {
        HIGHEST.. => high,
        _ if how >= landmarks => low + i128::from(any),
        _ if landmark == 0 => low,
        _ if landmark == 1 => high,
        _ => Some(mark(landmark - 2))
            .filter(|mark| (low..=high).contains(mark))
            .unwrap_or(low + i128::from(any)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// A first byte that makes a draw take any value of its range.
    const ANY: u8 = 0x80;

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

    /// Every value that two bytes make a draw take.
    fn taken<T: std::hash::Hash + Eq>(
        draw: impl Fn(&mut Unstructured<'_>) -> Result<T>,
    ) -> HashSet<T> {
        (0..=u16::MAX)
            .map(|sample| draw(&mut Unstructured::new(&sample.to_be_bytes())).unwrap())
            .collect()
    }

    #[test]
    fn int_at_takes_its_marks_in_range() {
        let marks = [-7, 0, 3, 100, 101];
        // Marks alone: a first byte below `MARKS` and a second that picks one.
        let landmarks: HashSet<_> = (0..MARKS)
            .flat_map(|how| (0..=u8::MAX).map(move |any| [how, any]))
            .map(|sample| {
                Unstructured::new(&sample)
                    .int_at(-100..=100i8, &marks)
                    .unwrap()
            })
            .filter(|value| marks.contains(value) || [-100, 100].contains(value))
            .collect();
        assert_eq!(landmarks, HashSet::from([-100, -7, 0, 3, 100]));
        assert_eq!(taken(|u| u.int_at(-100..=100i8, &marks)).len(), 201);
    }

    #[test]
    fn int_near_takes_the_values_next_to_its_marks() {
        let taken: HashSet<_> = (0..MARKS)
            .flat_map(|how| (0..=u8::MAX).map(move |any| [how, 0, any]))
            .map(|sample| {
                Unstructured::new(&sample)
                    .int_near(0..=1000u16, &[64, 1000])
                    .unwrap()
            })
            .collect();
        for value in [0, 63, 64, 65, 999, 1000] {
            assert!(taken.contains(&value), "{value}");
        }
    }

    #[test]
    fn choice_reads_what_int_in_range_reads() {
        for sample in 0..=u16::MAX {
            let sample = sample.to_be_bytes();
            let (mut choice, mut range) = (Unstructured::new(&sample), Unstructured::new(&sample));
            assert_eq!(
                choice.choice(300).unwrap(),
                range.int_in_range(0..=299).unwrap()
            );
            assert_eq!(choice.len(), range.len());
        }
        assert!(matches!(
            Unstructured::new(&[]).choice(0),
            Err(Error::EmptyChoose)
        ));
    }

    #[test]
    fn one_of_takes_every_item() {
        let items = ["a", "b", "c"];
        assert_eq!(taken(|u| u.one_of(&items).copied()), HashSet::from(items));
        assert!(matches!(
            Unstructured::new(&[]).one_of::<u8>(&[]),
            Err(Error::EmptyChoose)
        ));
    }

    #[test]
    fn weighted_takes_each_as_often_as_its_weight() {
        let mut counts = [0; 4];
        for sample in 0..100u8 {
            counts[Unstructured::new(&[sample])
                .weighted(&[80, 0, 15, 5])
                .unwrap()] += 1;
        }
        assert_eq!(counts, [80, 0, 15, 5]);
        assert!(matches!(
            Unstructured::new(&[]).weighted(&[0, 0]),
            Err(Error::EmptyChoose)
        ));
    }

    #[test]
    fn index_is_in_the_collection() {
        assert_eq!(taken(|u| u.index(5)), HashSet::from([0, 1, 2, 3, 4]));
        assert_eq!(Unstructured::new(&[0xFF; 4]).index(5).unwrap(), 4);
        assert!(matches!(
            Unstructured::new(&[]).index(0),
            Err(Error::EmptyChoose)
        ));
    }

    #[test]
    fn split_is_up_to_the_length() {
        assert_eq!(taken(|u| u.split(3)), HashSet::from([0, 1, 2, 3]));
        assert_eq!(Unstructured::new(&[1, 2, 3]).split(0).unwrap(), 0);
    }

    #[test]
    fn recur_takes_what_was_seen() {
        let fresh = |u: &mut Unstructured<'_>| u.arbitrary::<u64>();
        // Nothing has been seen, so nothing says whether to take it.
        assert_eq!(Unstructured::new(&[1]).recur(&[], fresh).unwrap(), 1);
        let seen = [5, 6, 7];
        assert_eq!(Unstructured::new(&[0, 1]).recur(&seen, fresh).unwrap(), 1);
        // The last one seen is the first to be taken again.
        for (back, again) in [(0, 7), (1, 6), (2, 5)] {
            let sample = [1, ANY, back];
            assert_eq!(
                Unstructured::new(&sample).recur(&seen, fresh).unwrap(),
                again
            );
        }
    }

    #[test]
    fn shaped_bytes_takes_every_shape() {
        let taken = taken(|u| u.shaped_bytes(3));
        for shape in [[0, 0, 0], [255, 255, 255], [7, 7, 7], [254, 255, 0]] {
            assert!(taken.contains(shape.as_slice()), "{shape:?}");
        }
        assert!(taken.iter().all(|bytes| bytes.len() == 3));
        assert_eq!(
            Unstructured::new(&[4, 9, 8, 7]).shaped_bytes(3).unwrap(),
            [9, 8, 7]
        );
    }

    #[test]
    fn items_takes_every_shape() {
        let item = |u: &mut Unstructured<'_>| u.arbitrary::<u8>();
        assert_eq!(
            Unstructured::new(&[0, 1, 2, 3]).items(3, item).unwrap(),
            [1, 2, 3]
        );
        assert_eq!(
            Unstructured::new(&[1, 5]).items(3, item).unwrap(),
            [5, 5, 5]
        );
        assert_eq!(
            Unstructured::new(&[2, 5, 0xFF, 0, 6])
                .items(3, item)
                .unwrap(),
            [5, 5, 6]
        );
        assert_eq!(Unstructured::new(&[9]).items(1, item).unwrap(), [9]);
        assert!(Unstructured::new(&[9]).items(0, item).unwrap().is_empty());
    }

    #[derive(Debug, PartialEq, Eq, Hash, Arbitrary)]
    struct Angle(u8);

    impl Landmarks for Angle {
        fn landmarks() -> Vec<Self> {
            vec![Self(0), Self(90), Self(180)]
        }
    }

    #[test]
    fn special_takes_every_landmark() {
        assert_eq!(
            Unstructured::new(&[0, 33]).special::<Angle>().unwrap(),
            Angle(33)
        );
        let landmarks: HashSet<_> = (0..3)
            .map(|landmark| {
                Unstructured::new(&[1, landmark])
                    .special::<Angle>()
                    .unwrap()
            })
            .collect();
        assert_eq!(landmarks, HashSet::from_iter(Angle::landmarks()));
    }

    #[test]
    fn corrupted_differs_in_one_way() {
        let valid = [0x00, 0x5A, 0xFF];
        assert!(
            taken(|u| u.corrupted(&valid))
                .iter()
                .all(|bytes| bytes != &valid)
        );
        let corrupted: [(&[u8], &[u8]); 8] = [
            (&[0, 0x33], &[0x00, 0x5A, 0xFF, 0x33]),
            (&[1, 0xFF], &[0x00, 0x5A, 0x7F]),
            (&[2, 0xFF], &[0x00, 0x5A]),
            (&[2, 0x00], &[]),
            (&[3, 0x00], &[0xFF, 0x5A, 0xFF]),
            (&[3, ANY, 1, 0], &[0x00, 0x00, 0xFF]),
            (&[3, ANY, 1, 1], &[0x00, 0xFF, 0xFF]),
            (&[3, 0xFF], &[0x00, 0x5A, 0x00]),
        ];
        for (sample, corrupt) in corrupted {
            assert_eq!(
                Unstructured::new(sample).corrupted(&valid).unwrap(),
                corrupt
            );
        }
        assert_eq!(Unstructured::new(&[7]).corrupted(&[]).unwrap(), [7]);
    }
}
