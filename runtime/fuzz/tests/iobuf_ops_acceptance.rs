//! Acceptance tests derived from the `iobuf_ops` section of `runtime/fuzz/SPEC.md`.

use arbitrary::{Arbitrary as _, Unstructured};
use commonware_cryptography::{Hasher as _, Sha256};
use commonware_runtime_fuzz::{
    iobuf,
    iobuf::{Amount, Collect, MutSource},
    iobuf_ops::{
        AnyOp, ArrayLen, BufsFrom, BufsMutFrom, DecodeInput, ExtOp, FuzzInput, InitChunk,
        Invariant, MutFrom, Owned, Reader, Request, Seam, Start, Tamper, run,
    },
};
use std::{
    collections::BTreeSet,
    panic::{AssertUnwindSafe, catch_unwind},
};

const MOVE_PINS: [&str; 257] = include!("iobuf_move_pin.inc");

fn decoded(bytes: &[u8]) -> FuzzInput {
    FuzzInput::arbitrary_take_rest(Unstructured::new(bytes))
        .expect("every input length must decode")
}

fn fixed_inputs() -> Vec<Vec<u8>> {
    let mut inputs = vec![Vec::new()];
    inputs.extend((0u64..=255).map(|seed| seed.to_le_bytes().to_vec()));
    inputs
}

fn short_inputs() -> Vec<Vec<u8>> {
    let mut inputs = vec![Vec::new()];
    inputs.extend((0u8..=255).map(|byte| vec![byte]));
    inputs
}

fn expected_measured() -> BTreeSet<Invariant> {
    [
        Invariant::I1,
        Invariant::I2,
        Invariant::I3,
        Invariant::I4,
        Invariant::I5,
        Invariant::I6,
        Invariant::I7,
        Invariant::I8,
        Invariant::I9,
        Invariant::I10,
        Invariant::I11,
        Invariant::I12,
        Invariant::I13,
        Invariant::I14,
        Invariant::I15,
    ]
    .into_iter()
    .collect()
}

fn first_invariant(op: &ExtOp) -> Invariant {
    match op {
        ExtOp::ReadSlice {
            request: Request::Fits(_),
            ..
        } => Invariant::I1,
        ExtOp::ReadSlice {
            request: Request::Over(_),
            ..
        }
        | ExtOp::BufsTakeOwned {
            request: Request::Over(_),
            ..
        } => Invariant::I2,
        ExtOp::MutPutBuf { .. } => Invariant::I3,
        ExtOp::NewMutFrom(_) => Invariant::I4,
        ExtOp::NewBufsFrom(_) => Invariant::I5,
        ExtOp::NewBufsMutFrom(_) | ExtOp::NewBufsMutInit { .. } => Invariant::I6,
        ExtOp::BufsMutAdvanceMut { .. } => Invariant::I7,
        ExtOp::BufsMutChunkMut { .. } => Invariant::I8,
        ExtOp::BufsTakeOwned {
            request: Request::Fits(_),
            ..
        } => Invariant::I9,
        ExtOp::BufCodec { .. } => Invariant::I10,
        ExtOp::Eq { .. } => Invariant::I12,
        ExtOp::Debug { .. } => Invariant::I13,
        ExtOp::BufSliceExcluded { .. } => Invariant::I14,
    }
}

fn empty_start() -> Start {
    Start {
        mut_len: 0,
        mut_spare: 0,
        buf_len: 0,
        bufs_front: 0,
        bufs_back: 0,
        cap_front: 0,
        cap_back: 0,
        fill: Amount::Zero,
    }
}

fn hand(start: Start, first: ExtOp, ops: Vec<AnyOp>) -> FuzzInput {
    FuzzInput {
        start,
        first,
        ops,
        entropy: decoded(&[]).entropy,
    }
}

fn advance_mut_input() -> FuzzInput {
    hand(
        empty_start(),
        ExtOp::NewBufsMutInit {
            chunks: vec![
                InitChunk {
                    source: MutSource::WithCapacity { cap: 4 },
                    keep: Amount::Zero,
                },
                InitChunk {
                    source: MutSource::WithCapacity { cap: 4 },
                    keep: Amount::Zero,
                },
            ],
            collect: Collect::Vec,
        },
        vec![AnyOp::Ext(ExtOp::BufsMutAdvanceMut {
            pick: 0,
            cnt: Amount::All,
        })],
    )
}

fn controls() -> Vec<(Invariant, Option<&'static str>, FuzzInput)> {
    let mut start = empty_start();
    start.mut_len = 8;
    let i1 = hand(
        start,
        ExtOp::ReadSlice {
            target: Reader::Mut,
            pick: 0,
            request: Request::Fits(Amount::All),
            fallible: false,
        },
        vec![],
    );

    let mut start = empty_start();
    start.mut_len = 8;
    let i2 = hand(
        start,
        ExtOp::ReadSlice {
            target: Reader::Mut,
            pick: 0,
            request: Request::Over(0),
            fallible: true,
        },
        vec![],
    );

    let mut start = empty_start();
    start.mut_spare = 16;
    start.bufs_front = 4;
    start.bufs_back = 4;
    let i3 = hand(
        start,
        ExtOp::MutPutBuf {
            pick: 0,
            from: 0,
            len: Amount::All,
        },
        vec![],
    );

    let i4 = hand(
        empty_start(),
        ExtOp::NewMutFrom(MutFrom::Array(ArrayLen::L4)),
        vec![],
    );
    let i5 = hand(
        empty_start(),
        ExtOp::NewBufsFrom(BufsFrom::Static {
            start: 0,
            n: ArrayLen::L4,
        }),
        vec![],
    );
    let i6 = hand(
        empty_start(),
        ExtOp::NewBufsMutFrom(BufsMutFrom::Bytes(ArrayLen::L4)),
        vec![],
    );

    let i7 = advance_mut_input();

    let mut start = empty_start();
    start.cap_front = 4;
    start.cap_back = 4;
    let i8 = hand(start, ExtOp::BufsMutChunkMut { pick: 0 }, vec![]);

    let mut start = empty_start();
    start.bufs_front = 4;
    start.bufs_back = 4;
    let i9 = hand(
        start,
        ExtOp::BufsTakeOwned {
            pick: 0,
            request: Request::Fits(Amount::All),
            owned: Owned::IoBuf,
            fallible: false,
        },
        vec![],
    );

    let mut start = empty_start();
    start.buf_len = 4;
    let i10 = hand(
        start,
        ExtOp::BufCodec {
            pick: 0,
            input: DecodeInput::Bufs,
            tamper: Tamper::None,
        },
        vec![],
    );

    let mut start = empty_start();
    start.buf_len = 4;
    let i11 = hand(
        start,
        ExtOp::BufCodec {
            pick: 0,
            input: DecodeInput::Bufs,
            tamper: Tamper::Extra(0),
        },
        vec![],
    );

    let mut start = empty_start();
    start.buf_len = 4;
    let i12 = hand(
        start,
        ExtOp::Eq {
            target: Reader::Buf,
            pick: 0,
            flip: None,
        },
        vec![],
    );

    let mut start = empty_start();
    start.mut_spare = 4;
    let i13 = hand(
        start,
        ExtOp::Debug {
            target: Reader::Mut,
            pick: 0,
        },
        vec![],
    );

    let mut start = empty_start();
    start.buf_len = 8;
    let i14 = hand(
        start,
        ExtOp::BufSliceExcluded {
            pick: 0,
            start: Amount::Few(2),
            end: Amount::Few(3),
            inclusive: true,
        },
        vec![],
    );

    let i15 = hand(
        empty_start(),
        ExtOp::Debug {
            target: Reader::Mut,
            pick: 0,
        },
        vec![],
    );

    let mut start = empty_start();
    start.mut_len = 8;
    let i16 = hand(
        start,
        ExtOp::ReadSlice {
            target: Reader::Mut,
            pick: 0,
            request: Request::Over(0),
            fallible: true,
        },
        vec![],
    );

    vec![
        (Invariant::I1, Some("[conversion_content]"), i1),
        (Invariant::I2, Some("[try_get_error]"), i2),
        (Invariant::I3, Some("[content_mismatch]"), i3),
        (Invariant::I4, Some("[len_or_capacity]"), i4),
        (Invariant::I5, Some("[content_mismatch]"), i5),
        (Invariant::I6, Some("[content_mismatch]"), i6),
        (Invariant::I7, Some("[content_mismatch]"), i7),
        (Invariant::I8, Some("[pointer_identity]"), i8),
        (Invariant::I9, Some("[conversion_content]"), i9),
        (Invariant::I10, Some("[len_or_capacity]"), i10),
        (Invariant::I11, Some("[decode_result]"), i11),
        (Invariant::I12, Some("[eq_result]"), i12),
        (Invariant::I13, Some("[debug_text]"), i13),
        (Invariant::I14, Some("[content_mismatch]"), i14),
        (Invariant::I15, Some("[len_or_capacity]"), i15),
        (Invariant::I16, None, i16),
    ]
}

fn panic_text(panic: Box<dyn std::any::Any + Send>) -> String {
    panic
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| panic.downcast_ref::<&str>().map(|text| (*text).to_string()))
        .unwrap_or_else(|| "non-string panic".to_string())
}

#[test]
fn fixed_inputs_run_clean_and_cover_all_invariants() {
    let mut measured = BTreeSet::new();
    for (index, bytes) in fixed_inputs().iter().enumerate() {
        let input = decoded(bytes);
        measured.extend(run(&input, Seam::default()));
        assert!(
            !measured.contains(&Invariant::I16),
            "fixed input {index} reported IB-I16 as measured"
        );
    }
    assert_eq!(measured, expected_measured());
}

#[test]
fn fixed_inputs_replay_deterministically() {
    for (index, bytes) in fixed_inputs().iter().enumerate() {
        let input = decoded(bytes);
        let first = run(&input, Seam::default());
        let second = run(&input, Seam::default());
        assert_eq!(first, second, "fixed input {index}");
    }
}

#[test]
fn moved_iobuf_decoding_matches_pins() {
    for (index, (bytes, expected)) in fixed_inputs().iter().zip(MOVE_PINS).enumerate() {
        let input = iobuf::FuzzInput::arbitrary_take_rest(Unstructured::new(bytes))
            .expect("every fixed input must decode");
        let actual = Sha256::hash(&[format!("{input:?}").as_bytes()]).to_string();
        assert_eq!(actual, expected, "fixed input {index}");
    }
}

#[test]
fn negative_controls_name_their_invariants() {
    const CLASS_TAGS: [&str; 8] = [
        "[content_mismatch]",
        "[len_or_capacity]",
        "[chunk_shape]",
        "[pointer_identity]",
        "[try_get_error]",
        "[decode_result]",
        "[eq_result]",
        "[debug_text]",
    ];

    for (invariant, class, input) in controls() {
        let panic = catch_unwind(AssertUnwindSafe(|| {
            run(&input, Seam::corrupt(invariant));
        }))
        .unwrap_err();
        let message = panic_text(panic);
        let first_line = message.lines().next().unwrap_or(&message);
        if let Some(class) = class {
            assert!(
                first_line.contains(class),
                "{} control reported the wrong class: {first_line}",
                invariant.id()
            );
            assert!(
                first_line.contains(invariant.id()),
                "{} control did not name its invariant: {first_line}",
                invariant.id()
            );
        } else {
            assert!(
                CLASS_TAGS.iter().all(|class| !first_line.contains(class)),
                "IB-I16 control reported an oracle class: {first_line}"
            );
        }
    }
}

#[test]
fn advance_mut_runs_clean() {
    let measured = run(&advance_mut_input(), Seam::default());
    assert!(measured.contains(&Invariant::I7));
}

#[test]
fn empty_and_one_byte_inputs_run_whole_scenarios() {
    for (index, bytes) in short_inputs().iter().enumerate() {
        let input = decoded(bytes);
        let expected_first = first_invariant(&input.first);
        let measured = run(&input, Seam::default());
        assert!(
            measured.contains(&Invariant::I15),
            "short input {index} did not measure IB-I15"
        );
        assert!(
            measured.contains(&expected_first),
            "short input {index} did not measure {} for its first operation",
            expected_first.id()
        );
    }
}
