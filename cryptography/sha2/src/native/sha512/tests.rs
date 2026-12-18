use super::*;
use commonware_formatting::hex;
use core::array;

// NIST CAVP byte-oriented SHA512ShortMsg.rsp and SHA512LongMsg.rsp.
// https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip
const VECTORS: &[(&[u8], [u8; 64])] = &[
    (
        &[],
        hex!(
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
            "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        ),
    ),
    (
        &hex!(
            "324533e685f1852e358eea8ea8b81c288b3f3beb1f2bc2b8d3fdbac318382e3d"
            "7120de30c9c237aa0a34831deb1e5e060a7969cd3a9742ec1e64b354f7eb290c"
            "ba1c681c66cc7ea994fdf5614f604d1a2718aab581c1c94931b1387e4b7dc736"
            "35bf3a7301174075fa70a9227d85d3"
        ),
        hex!(
            "3b26c5170729d0814153becb95f1b65cd42f9a6d0649d914e4f69d938b5e9dc0"
            "41cd0f5c8da0b484d7c7bc7b1bdefb08fe8b1bfedc81109345bc9e9a399feedf"
        ),
    ),
    (
        &hex!(
            "518985977ee21d2bf622a20567124fcbf11c72df805365835ab3c041f4a9cd8a"
            "0ad63c9dee1018aa21a9fa3720f47dc48006f1aa3dba544950f87e627f369bc2"
            "793ede21223274492cceb77be7eea50e5a509059929a16d33a9f54796cde5770"
            "c74bd3ecc25318503f1a41976407aff2"
        ),
        hex!(
            "c00926a374cde55b8fbd77f50da1363da19744d3f464e07ce31794c5a61b6f9c"
            "85689fa1cfe136553527fd876be91673c2cac2dd157b2defea360851b6d92cf4"
        ),
    ),
    (
        &hex!(
            "fd2203e467574e834ab07c9097ae164532f24be1eb5d88f1af7748ceff0d2c67"
            "a21f4e4097f9d3bb4e9fbf97186e0db6db0100230a52b453d421f8ab9c9a6043"
            "aa3295ea20d2f06a2f37470d8a99075f1b8a8336f6228cf08b5942fc1fb4299c"
            "7d2480e8e82bce175540bdfad7752bc95b577f229515394f3ae5cec870a4b2f8"
        ),
        hex!(
            "a21b1077d52b27ac545af63b32746c6e3c51cb0cb9f281eb9f3580a6d4996d5c"
            "9917d2a6e484627a9d5a06fa1b25327a9d710e027387fc3e07d7c4d14c6086cc"
        ),
    ),
    (
        &hex!(
            "4f05600950664d5190a2ebc29c9edb89c20079a4d3e6bc3b27d75e34e2fa3d02"
            "768502bd69790078598d5fcf3d6779bfed1284bbe5ad72fb456015181d9587d6"
            "e864c940564eaafb4f2fead4346ea09b6877d9340f6b82eb1515880872213da3"
            "ad88feba9f4f13817a71d6f90a1a17c43a15c038d988b5b29edffe2d6a062813"
            "cedbe852cde302b3e33b696846d2a8e36bd680efcc6cd3f9e9a4c1ae8cac10cc"
            "5244d131677140399176ed46700019a004a163806f7fa467fc4e17b4617bbd76"
            "41aaff7ff56396ba8c08a8be100b33a20b5daf134a2aefa5e1c3496770dcf6ba"
            "a4f7bb"
        ),
        hex!(
            "a9db490c708cc72548d78635aa7da79bb253f945d710e5cb677a474efc7c65a2"
            "aab45bc7ca1113c8ce0f3c32e1399de9c459535e8816521ab714b2a6cd200525"
        ),
    ),
];

#[test]
fn published_vectors() {
    for &(input, expected) in VECTORS {
        // Check the delimiter and length field on both sides of the padding boundary.
        assert_eq!(hash(input), expected);
        let mut out = [[0; 64]; 9];
        hash_many(&[input; 9], &mut out);
        assert_eq!(out, [expected; 9]);

        // Fragmentation, empty parts and snapshots must leave the message unchanged.
        for i in 0..=input.len() {
            let (left, right) = input.split_at(i);
            let parts = [left, &[], right];
            assert_eq!(hash_parts(&parts), expected);
            let mut h = Hasher::default();
            h.update(left);
            assert_eq!(h.finalize(), hash(left));
            h.update(&[]).update(right);
            assert_eq!(h.finalize(), expected);
            assert_eq!(h.reset().finalize(), VECTORS[0].1);
        }
    }
}

#[test]
fn every_padding_length_and_merkle_pair() {
    // Use overlapping inputs so a lane swap or read past a part boundary is visible.
    let data: [u8; 641] = array::from_fn(|i| (i as u8).wrapping_mul(37));
    for len in 0..=640 {
        let first = &data[..len];
        let second = &data[1..][..len];
        let split = len / 2;
        let a = [&first[..split], &first[split..]];
        let b = [&second[..split], &second[split..]];
        assert_eq!(hash_pair_parts(&a, &b), (hash(first), hash(second)));

        // A pair can also have different padding and unrelated part counts.
        let short = &first[..split];
        assert_eq!(hash_pair_parts(&a, &[short]), (hash(first), hash(short)));
    }
}

#[test]
fn batches_resume_full_and_partial_prefixes() {
    // Cross group boundaries with empty messages, repeated lengths and unequal tails.
    let data: [u8; 768] = array::from_fn(|i| (i as u8).wrapping_mul(23));
    let lengths = [
        0, 70, 70, 70, 70, 70, 70, 70, 70, 86, 86, 111, 112, 127, 128, 129, 513,
    ];
    let messages: Vec<_> = lengths
        .iter()
        .enumerate()
        .map(|(i, &len)| &data[i..i + len])
        .collect();
    for n in [0, 1, 111, 112, 127, 128, 129, 256] {
        let mut prefix = Hasher::new();
        prefix.update(&data[..n]);
        let mut out = [[0xa5; 64]; 17];
        prefix.finalize_many(&messages, &mut out);

        // Hash each complete input independently and reuse the original prefix.
        for (m, result) in messages.iter().zip(out) {
            assert_eq!(result, hash(&[&data[..n], *m].concat()));
        }
        assert_eq!(prefix.finalize(), hash(&data[..n]));
    }
    hash_many::<&[u8]>(&[], &mut []);
}

#[test]
#[should_panic(expected = "each message requires one digest")]
fn mismatched_output_count() {
    hash_many(&[b"abc"], &mut []);
}
