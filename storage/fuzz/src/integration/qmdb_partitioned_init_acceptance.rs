//! The stream that storage fuzz targets sample their scenarios from (`crate::stream`).

use crate::{SEED_BYTES, STREAM_BYTES, stream};
use arbitrary::Unstructured;
use commonware_utils::FuzzRng;
use rand::Rng as _;

fn expected_stream(input: &[u8]) -> Vec<u8> {
    let seed_len = input.len().min(SEED_BYTES);
    let mut expected = vec![0; STREAM_BYTES];
    FuzzRng::new(input[..seed_len].to_vec()).fill_bytes(&mut expected);
    let literal = &input[seed_len..input.len().min(seed_len + STREAM_BYTES)];
    expected[..literal.len()].copy_from_slice(literal);
    expected
}

#[test]
fn acceptance_at_004_stream_contract() {
    assert_eq!(SEED_BYTES, 8);
    assert_eq!(STREAM_BYTES, 1 << 12);

    let mut inputs = vec![Vec::new(), vec![b'\n'], (0u8..10).collect()];
    let mut before_limit = vec![0; SEED_BYTES + STREAM_BYTES + 1];
    let mut after_limit = before_limit.clone();
    before_limit[SEED_BYTES + STREAM_BYTES] = 1;
    after_limit[SEED_BYTES + STREAM_BYTES] = 2;
    inputs.extend([before_limit.clone(), after_limit.clone()]);

    for input in inputs {
        let actual = stream(&mut Unstructured::new(&input)).expect("the stream always decodes");
        assert_eq!(actual.len(), STREAM_BYTES);
        assert_eq!(actual, expected_stream(&input));
    }
    assert_eq!(
        stream(&mut Unstructured::new(&before_limit)).unwrap(),
        stream(&mut Unstructured::new(&after_limit)).unwrap(),
        "input after the seed and stream must be ignored"
    );

    let ten: Vec<u8> = (0..10).collect();
    let actual = stream(&mut Unstructured::new(&ten)).unwrap();
    assert_eq!(&actual[..2], &ten[8..]);
    assert_eq!(&actual[2..], &expected_stream(&ten[..8])[2..]);
}
