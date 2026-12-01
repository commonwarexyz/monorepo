#![no_main]

//! Decode vectors of non-zero integers against a model of their encoding.
//!
//! A vector of non-zero integers decodes through `read_fixed_vec`, which must reject a count
//! that the buffer cannot hold before it allocates or decodes anything. The input is a declared
//! count and a body of bytes. The model reads the declared number of big-endian elements from
//! the body. The helper and the vector decoder must agree with the model on the values, on the
//! bytes they consume, and on the error for a short body and for a zero element.

use arbitrary::{Arbitrary, Result, Unstructured};
use commonware_codec::{
    Copying, Encode, Error, FixedSize, RangeCfg, Read, util::read_fixed_vec, varint::UInt,
};
use libfuzzer_sys::fuzz_target;
use std::{
    fmt::Debug,
    num::{NonZeroU16, NonZeroU32, NonZeroU64},
};

const MIN_ITEMS: usize = 1;
const MAX_ITEMS: usize = 24;

/// Bytes a body may hold after its elements.
const MAX_TRAILING: usize = 9;

/// The element type of the vector.
#[derive(Clone, Copy, Debug)]
enum Width {
    U16,
    U32,
    U64,
}

impl Width {
    const fn size(self) -> usize {
        match self {
            Self::U16 => NonZeroU16::SIZE,
            Self::U32 => NonZeroU32::SIZE,
            Self::U64 => NonZeroU64::SIZE,
        }
    }
}

/// How the declared count and the body differ from a well-formed vector.
enum Shape {
    /// The body holds exactly the declared elements.
    Exact,
    /// The body holds bytes after the declared elements.
    Trailing(u8),
    /// The body lacks bytes of the declared elements.
    Short(u8),
    /// One element is zero.
    Zero(u8),
    /// The count declares more elements than the body holds.
    Overclaim(Claim),
}

/// A declared count above the number of elements in the body.
enum Claim {
    OneMore,
    /// The largest count a length prefix can carry.
    Prefix,
    /// The smallest count whose byte size overflows.
    Overflow,
    Largest,
}

fn shape(u: &mut Unstructured<'_>) -> Result<Shape> {
    Ok(match u.int_in_range(0..=7u8)? {
        0..=1 => Shape::Exact,
        2..=3 => Shape::Overclaim(match u.int_in_range(0..=3u8)? {
            0 => Claim::OneMore,
            1 => Claim::Prefix,
            2 => Claim::Overflow,
            _ => Claim::Largest,
        }),
        4 => Shape::Short(u.arbitrary()?),
        5 => Shape::Zero(u.arbitrary()?),
        6 => Shape::Trailing(u.arbitrary()?),
        _ => Shape::Exact,
    })
}

#[derive(Debug)]
struct FuzzInput {
    width: Width,
    declared: usize,
    body: Vec<u8>,
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> Result<Self> {
        let shape = shape(u)?;
        let width = match u.int_in_range(0..=2u8)? {
            0 => Width::U16,
            1 => Width::U32,
            _ => Width::U64,
        };
        let size = width.size();

        // An exhausted input yields the longest vector, and every element is non-zero.
        let count = MAX_ITEMS - u.int_in_range(0..=MAX_ITEMS - MIN_ITEMS)?;
        let mut body = Vec::with_capacity(count * size + MAX_TRAILING);
        for _ in 0..count {
            let mut element = u64::arbitrary(u)?.to_be_bytes();
            let element = &mut element[u64::SIZE - size..];
            if element.iter().all(|byte| *byte == 0) {
                element.fill(u8::MAX);
            }
            body.extend_from_slice(element);
        }

        let mut declared = count;
        match shape {
            Shape::Exact => {}
            Shape::Trailing(extra) => {
                let extra = usize::from(extra) % MAX_TRAILING + 1;
                body.extend(std::iter::repeat_n(u8::MAX, extra));
            }
            Shape::Short(cut) => {
                let cut = usize::from(cut) % body.len() + 1;
                body.truncate(body.len() - cut);
            }
            Shape::Zero(at) => {
                let at = usize::from(at) % count * size;
                body[at..at + size].fill(0);
            }
            Shape::Overclaim(claim) => {
                declared = match claim {
                    Claim::OneMore => count + 1,
                    Claim::Prefix => u32::MAX as usize,
                    Claim::Overflow => usize::MAX / size + 1,
                    Claim::Largest => usize::MAX,
                };
            }
        }
        Ok(Self {
            width,
            declared,
            body,
        })
    }
}

/// What a decoder must make of `declared` elements of a body.
#[derive(Debug)]
enum Expected<T> {
    Values(Vec<T>),
    /// The body is shorter than the declared elements.
    Short,
    /// The body holds the declared elements and one of them is zero.
    Zero,
}

fn expected<T: FixedSize>(
    declared: usize,
    body: &[u8],
    element: impl Fn(&[u8]) -> Option<T>,
) -> Expected<T> {
    let Some(needed) = declared
        .checked_mul(T::SIZE)
        .filter(|needed| *needed <= body.len())
    else {
        return Expected::Short;
    };
    body[..needed]
        .chunks_exact(T::SIZE)
        .map(element)
        .collect::<Option<Vec<T>>>()
        .map_or(Expected::Zero, Expected::Values)
}

/// Compare what a decoder returned, and the bytes it left of `body`, with the model.
fn check_decoded<T: FixedSize + PartialEq + Debug>(
    expected: &Expected<T>,
    decoded: std::result::Result<Vec<T>, Error>,
    left: usize,
    body: &[u8],
) {
    match (expected, decoded) {
        (Expected::Values(values), Ok(decoded)) => {
            assert_eq!(&decoded, values, "decoded other elements");
            assert_eq!(
                left,
                body.len() - values.len() * T::SIZE,
                "consumed other bytes than the elements"
            );
        }
        (Expected::Short, Err(Error::EndOfBuffer)) => {
            assert_eq!(left, body.len(), "a short body must be rejected unread");
        }
        (Expected::Zero, Err(Error::Invalid(_, _))) => {}
        (expected, decoded) => panic!("expected {expected:?}, decoded {decoded:?}"),
    }
}

fn check<T>(input: &FuzzInput, element: impl Fn(&[u8]) -> Option<T>)
where
    T: Read<Cfg = ()> + FixedSize + PartialEq + Debug,
{
    let FuzzInput { declared, body, .. } = input;
    let expected = expected(*declared, body, element);

    // The helper itself takes any count.
    let mut buf = Copying(body);
    let decoded = read_fixed_vec::<T>(&mut buf, *declared, &());
    check_decoded(&expected, decoded, buf.0.len(), body);

    // The vector decoder reads the count from a length prefix, which carries a `u32`.
    let Ok(prefix) = u32::try_from(*declared) else {
        return;
    };
    let mut encoded = UInt(prefix).encode().to_vec();
    encoded.extend_from_slice(body);
    let mut buf = Copying(&encoded);
    let decoded = Vec::<T>::read_cfg(&mut buf, &(RangeCfg::from(..), ()));
    check_decoded(&expected, decoded, buf.0.len(), body);
}

fn fuzz(input: FuzzInput) {
    match input.width {
        Width::U16 => check(&input, |bytes| {
            NonZeroU16::new(u16::from_be_bytes(bytes.try_into().unwrap()))
        }),
        Width::U32 => check(&input, |bytes| {
            NonZeroU32::new(u32::from_be_bytes(bytes.try_into().unwrap()))
        }),
        Width::U64 => check(&input, |bytes| {
            NonZeroU64::new(u64::from_be_bytes(bytes.try_into().unwrap()))
        }),
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
