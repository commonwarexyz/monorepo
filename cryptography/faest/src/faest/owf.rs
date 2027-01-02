//! FAEST v3.0 one-way function and degree-7 witness.

use super::params::Params;
use commonware_cryptography::secret::WipeOnDrop;
use commonware_cryptography_aes::{
    Aes128, Aes192, Aes256,
    rijndael::{Rijndael192, Rijndael256},
};

/// Derives the public output and the witness from one expanded key.
pub(crate) fn expand(
    key: &[u8],
    input: &[u8],
    output: &mut [u8],
    witness: &mut [u8],
    params: &Params,
) {
    // Each witness starts with the secret key.
    let (prefix, rest) = witness.split_at_mut(key.len());
    prefix.copy_from_slice(key);

    // Even-Mansour uses the public input as the cipher key.
    if params.is_em {
        macro_rules! em {
            ($cipher:ty) => {{
                let cipher = <$cipher>::new(input.try_into().unwrap());
                let block = key.try_into().unwrap();
                let mut encrypted = cipher.trace_even_shift_rows(block, rest.try_into().unwrap());
                let encrypted = WipeOnDrop::new(&mut encrypted);
                for (i, dst) in output.iter_mut().enumerate() {
                    *dst = encrypted[i] ^ key[i];
                }
            }};
        }
        match params.lambda {
            128 => em!(Aes128),
            192 => em!(Rijndael192),
            256 => em!(Rijndael256),
            _ => unreachable!(),
        }
        return;
    }

    // The standard variants include each expanded word that uses SubWord,
    // then the even-round states for one or two plaintext blocks.
    let (schedule, traces) = rest.split_at_mut(params.s_ke);
    let first: [u8; 16] = input.try_into().unwrap();
    let mut blocks = [first, first];
    blocks[1][0] ^= 1;
    let blocks = &mut blocks[..params.beta];
    macro_rules! aes {
        ($cipher:ty, $stride:literal) => {{
            let cipher = <$cipher>::new(key.try_into().unwrap());
            let words = cipher.round_keys().as_flattened();
            for (i, dst) in schedule.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                dst.copy_from_slice(&words[key.len() / 4 + i * $stride].to_le_bytes());
            }
            for (block, trace) in blocks
                .iter_mut()
                .zip(traces.chunks_exact_mut(params.l_enc / 8))
            {
                *block = cipher.trace_even_shift_rows(block, trace.try_into().unwrap());
            }
        }};
    }
    match params.lambda {
        128 => aes!(Aes128, 4),
        192 => aes!(Aes192, 6),
        256 => aes!(Aes256, 4),
        _ => unreachable!(),
    }
    output.copy_from_slice(blocks.as_flattened());
}
