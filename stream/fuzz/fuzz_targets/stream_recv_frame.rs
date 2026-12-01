#![no_main]

//! Receive length-prefixed frames from a scripted peer.
//!
//! The peer writes whole frames and then ends the script: it closes the stream, or it sends a
//! length above the receiver's limit, a malformed length, or a frame it never finishes. The
//! model parses the script as canonical LEB128 `u32` lengths and tells what each `recv_frame`
//! call must return: the payload, `RecvTooLarge` with the declared length, `InvalidVarint`, or
//! `RecvFailed` once the peer is gone. The stream buffers a few bytes or none, so a length
//! arrives from the buffer or one byte at a time.

use arbitrary::{Arbitrary, Result, Unstructured};
use commonware_codec::{Encode, varint::UInt};
use commonware_runtime::{Runner, Sink as _, Spawner as _, Supervisor as _, deterministic, mocks};
use commonware_stream::utils::codec::{Error, recv_frame};
use libfuzzer_sys::fuzz_target;
use std::ops::Range;

const MAX_FRAMES: usize = 8;

/// Largest receive limit. It needs a length prefix of two bytes.
const MAX_LIMIT: u32 = 300;

/// Bytes the stream may buffer ahead of a read.
const BUFFER_SIZES: [usize; 6] = [64, 0, 1, 2, 5, 1024];

/// Bytes a length prefix may take.
const MAX_PREFIX: usize = 5;

/// Largest value of the last byte of a five-byte prefix.
const LAST_PREFIX_BYTE: u8 = 0x0f;

const CONTINUATION: u8 = 0x80;

/// How the peer ends the script after its whole frames.
#[derive(Debug)]
enum Ending {
    /// A length prefix above the limit.
    TooLarge(u32),
    /// The peer closes the stream.
    Closed,
    /// A malformed length prefix.
    Malformed(Vec<u8>),
    /// A length prefix and less payload than it declares.
    Cut { declared: u32, payload: Vec<u8> },
}

#[derive(Debug)]
struct FuzzInput {
    limit: u32,
    buffer_size: usize,
    /// Payloads of the whole frames, each within the limit.
    frames: Vec<Vec<u8>>,
    ending: Ending,
}

/// A payload of `len` bytes that differ by position, also when the input is exhausted.
fn payload(u: &mut Unstructured<'_>, len: u32) -> Result<Vec<u8>> {
    let mut payload = vec![0; len as usize];
    u.fill_buffer(&mut payload)?;
    for (position, byte) in payload.iter_mut().enumerate() {
        *byte ^= position as u8;
    }
    Ok(payload)
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> Result<Self> {
        let ending = u.int_in_range(0..=3u8)?;

        // An exhausted input yields the largest limit and the most and longest frames.
        let limit = MAX_LIMIT - u.int_in_range(0..=MAX_LIMIT)?;
        let buffer_size = *u.choose(&BUFFER_SIZES)?;
        let count = MAX_FRAMES - u.int_in_range(0..=MAX_FRAMES)?;
        let frames = (0..count)
            .map(|_| {
                let len = limit - u.int_in_range(0..=limit)?;
                payload(u, len)
            })
            .collect::<Result<Vec<_>>>()?;

        let ending = match ending {
            0 => Ending::TooLarge(match u.int_in_range(0..=2u8)? {
                0 => limit + 1,
                1 => u.int_in_range(limit + 1..=u32::MAX)?,
                _ => u32::MAX,
            }),
            1 => Ending::Closed,
            2 => {
                // Continuation bytes, then a byte that cannot end a canonical `u32` length: a
                // zero byte, or a fifth byte with bits a `u32` cannot hold.
                let continued = u.int_in_range(1..=MAX_PREFIX - 1)?;
                let mut prefix = vec![CONTINUATION | u.int_in_range(1..=0x7fu8)?; continued];
                prefix.push(if continued == MAX_PREFIX - 1 && u.arbitrary()? {
                    u.int_in_range(LAST_PREFIX_BYTE + 1..=u8::MAX)?
                } else {
                    0
                });
                Ending::Malformed(prefix)
            }
            _ => {
                let declared = u.int_in_range(1..=limit.max(1))?;
                let len = u.int_in_range(0..=declared - 1)?;
                Ending::Cut {
                    declared,
                    payload: payload(u, len)?,
                }
            }
        };
        Ok(Self {
            limit,
            buffer_size,
            frames,
            ending,
        })
    }
}

impl FuzzInput {
    /// The bytes the peer writes before it closes the stream.
    fn script(&self) -> Vec<u8> {
        let mut script = Vec::new();
        for payload in &self.frames {
            script.extend_from_slice(&UInt(payload.len() as u32).encode());
            script.extend_from_slice(payload);
        }
        match &self.ending {
            Ending::TooLarge(declared) => script.extend_from_slice(&UInt(*declared).encode()),
            Ending::Closed => {}
            Ending::Malformed(prefix) => script.extend_from_slice(prefix),
            Ending::Cut { declared, payload } => {
                script.extend_from_slice(&UInt(*declared).encode());
                script.extend_from_slice(payload);
            }
        }
        script
    }
}

/// What the next `recv_frame` call must return.
enum Step {
    /// The payload at this range of the script.
    Payload(Range<usize>),
    /// A canonical length above the limit.
    TooLarge(usize),
    /// A length that is not a canonical LEB128 `u32`.
    Malformed,
    /// The script ends inside the frame.
    Closed,
}

/// Parse the frame that starts at `at`.
fn step(script: &[u8], at: usize, limit: u32) -> Step {
    let mut declared = 0u32;
    for index in 0..MAX_PREFIX {
        let Some(&byte) = script.get(at + index) else {
            return Step::Closed;
        };
        let last = index == MAX_PREFIX - 1;
        if (index > 0 && byte == 0) || (last && byte > LAST_PREFIX_BYTE) {
            return Step::Malformed;
        }
        declared |= u32::from(byte & !CONTINUATION) << (7 * index);
        if byte & CONTINUATION != 0 {
            continue;
        }
        let len = declared as usize;
        if declared > limit {
            return Step::TooLarge(len);
        }
        let start = at + index + 1;
        if script.len() - start < len {
            return Step::Closed;
        }
        return Step::Payload(start..start + len);
    }
    unreachable!("the last byte of a prefix carries no continuation bit")
}

fn fuzz(input: FuzzInput) {
    let script = input.script();
    deterministic::Runner::default().start(|context| async move {
        let (mut sink, mut stream) = mocks::Channel::init_with_buffer_size(input.buffer_size);

        // The peer blocks while the stream buffers less than the script, so it writes from a
        // task of its own. It closes the stream after the last byte.
        let written = script.clone();
        let peer = context.child("peer").spawn(|_| async move {
            let _ = sink.send(written).await;
        });

        let mut at = 0;
        loop {
            let received = recv_frame(&mut stream, input.limit).await;
            match step(&script, at, input.limit) {
                Step::Payload(range) => {
                    let received = received.expect("a whole frame within the limit must arrive");
                    assert_eq!(
                        received.coalesce().as_ref(),
                        &script[range.clone()],
                        "received another payload"
                    );
                    at = range.end;
                }
                Step::TooLarge(declared) => {
                    assert!(
                        matches!(received, Err(Error::RecvTooLarge(len)) if len == declared),
                        "a length of {declared} above the limit: {received:?}"
                    );
                    break;
                }
                Step::Malformed => {
                    assert!(
                        matches!(received, Err(Error::InvalidVarint)),
                        "a malformed length: {received:?}"
                    );
                    break;
                }
                Step::Closed => {
                    assert!(
                        matches!(received, Err(Error::RecvFailed(_))),
                        "a frame the peer never finished: {received:?}"
                    );
                    break;
                }
            }
        }
        peer.abort();
    });
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
