//! Reads and prints private shares.

use commonware_codec::{
    Copying, DecodeExt as _, EncodeSize as _, Write as _, varint::MAX_U32_VARINT_SIZE,
};
use commonware_cryptography::{
    bls12381::primitives::group::{PRIVATE_KEY_LENGTH, Share},
    secret::WipeOnDrop,
};
use std::io::{self, Write};

/// Holds the encoding of any share.
pub type Staging = [u8; MAX_U32_VARINT_SIZE + PRIVATE_KEY_LENGTH];

/// Writes `share` to `out` as hexadecimal text.
///
/// The encoding is only in `staging`, which is wiped on return and on unwind. The text goes to `out`
/// one byte at a time, so no buffer here holds it.
pub fn export(share: &Share, staging: &mut Staging, out: &mut impl Write) -> io::Result<()> {
    let mut staging = WipeOnDrop::new(staging);
    share.write(&mut &mut staging[..]);
    for byte in &staging[..share.encode_size()] {
        write!(out, "{byte:02x}")?;
    }
    Ok(())
}

/// Reads a share from the hexadecimal text that [export] writes. Like
/// [commonware_formatting::from_hex], it ignores whitespace and a `0x` prefix.
///
/// The encoding is only in `staging`, which is wiped on return and on unwind. The caller owns
/// `text`.
pub fn import(text: &str, staging: &mut Staging) -> Option<Share> {
    let mut staging = WipeOnDrop::new(staging);
    let mut digits = text
        .chars()
        .filter(|digit| !matches!(digit, '\t' | '\n' | '\r' | ' '));
    let mut rest = digits.clone();
    if rest.next() == Some('0') && matches!(rest.next(), Some('x' | 'X')) {
        digits = rest;
    }

    let mut len = 0;
    while let Some(high) = digits.next() {
        let byte = high.to_digit(16)? << 4 | digits.next()?.to_digit(16)?;
        *staging.get_mut(len)? = byte as u8;
        len += 1;
    }
    Share::decode(Copying(&staging[..len])).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::Encode as _;
    use commonware_cryptography::bls12381::primitives::group::Private;
    use commonware_formatting::hex;
    use commonware_math::algebra::Random as _;
    use commonware_utils::{Participant, test_rng};

    const USED: Staging = [1; size_of::<Staging>()];
    const WIPED: Staging = [0; size_of::<Staging>()];

    #[test]
    fn export_prints_the_encoding_and_wipes_it() {
        for index in [0, 300] {
            let share = Share::new(Participant::new(index), Private::random(test_rng()));
            let mut staging = USED;
            let mut text = Vec::new();
            export(&share, &mut staging, &mut text).unwrap();
            assert_eq!(text, hex(&share.encode()).into_bytes());
            assert_eq!(staging, WIPED);
        }
    }

    #[test]
    fn import_reads_the_text_and_wipes_the_encoding() {
        let share = Share::new(Participant::new(300), Private::random(test_rng()));
        let text = hex(&share.encode());
        for text in [
            text.clone(),
            format!("0x{text}"),
            format!(" 0X{}\n", text.to_uppercase()),
        ] {
            let mut staging = USED;
            assert_eq!(import(&text, &mut staging), Some(share.clone()));
            assert_eq!(staging, WIPED);
        }

        // An odd number of digits, another character, too many bytes, and a missing byte.
        for text in [
            text[1..].to_string(),
            format!("{}g", &text[1..]),
            text.repeat(2),
            text[..text.len() - 2].to_string(),
        ] {
            let mut staging = USED;
            assert_eq!(import(&text, &mut staging), None);
            assert_eq!(staging, WIPED);
        }
    }
}
