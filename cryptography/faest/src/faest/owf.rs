//! FAEST v3.0 one-way function evaluation and degree-7 witness extension, backed by
//! `commonware-cryptography-aes`.

use super::params::Params;
use commonware_cryptography_aes::{
    Aes128, Aes192, Aes256,
    rijndael::{Rijndael192, Rijndael256},
};
use zeroize::Zeroizing;

/// Evaluates the FAEST one-way function `OWF(key, input) -> output`.
pub(crate) fn owf(key: &[u8], input: &[u8], output: &mut [u8], params: &Params) {
    if params.is_em {
        match params.lambda {
            128 => {
                let cipher = Aes128::new(input[..16].try_into().unwrap());
                let ct = Zeroizing::new(cipher.encrypt_block(key[..16].try_into().unwrap()));
                for i in 0..16 {
                    output[i] = ct[i] ^ key[i];
                }
            }
            192 => {
                let cipher = Rijndael192::new(input[..24].try_into().unwrap());
                let ct = Zeroizing::new(cipher.encrypt_block(key[..24].try_into().unwrap()));
                for i in 0..24 {
                    output[i] = ct[i] ^ key[i];
                }
            }
            256 => {
                let cipher = Rijndael256::new(input[..32].try_into().unwrap());
                let ct = Zeroizing::new(cipher.encrypt_block(key[..32].try_into().unwrap()));
                for i in 0..32 {
                    output[i] = ct[i] ^ key[i];
                }
            }
            _ => unreachable!(),
        }
    } else {
        let in0: [u8; 16] = input[..16].try_into().unwrap();
        let mut in1 = in0;
        in1[0] ^= 0x01;
        match params.lambda {
            128 => {
                let cipher = Aes128::new(key[..16].try_into().unwrap());
                output[..16].copy_from_slice(&cipher.encrypt_block(&in0));
            }
            192 => {
                let cipher = Aes192::new(key[..24].try_into().unwrap());
                let mut blocks = [in0, in1];
                cipher.encrypt_blocks(&mut blocks);
                output[..16].copy_from_slice(&blocks[0]);
                output[16..32].copy_from_slice(&blocks[1]);
            }
            256 => {
                let cipher = Aes256::new(key[..32].try_into().unwrap());
                let mut blocks = [in0, in1];
                cipher.encrypt_blocks(&mut blocks);
                output[..16].copy_from_slice(&blocks[0]);
                output[16..32].copy_from_slice(&blocks[1]);
            }
            _ => unreachable!(),
        }
    }
}

/// Computes the extended degree-7 witness (`params.ell / 8` bytes) for signing.
pub(crate) fn extend_witness_7(w: &mut [u8], key: &[u8], input: &[u8], params: &Params) {
    if params.is_em {
        let lb = params.lambda_bytes();
        w[..lb].copy_from_slice(&key[..lb]);
        match params.lambda {
            128 => {
                let cipher = Aes128::new(input[..16].try_into().unwrap());
                let dst: &mut [u8; 64] = (&mut w[lb..lb + 64]).try_into().unwrap();
                cipher.trace_even_shift_rows(key[..16].try_into().unwrap(), dst);
            }
            192 => {
                let cipher = Rijndael192::new(input[..24].try_into().unwrap());
                let dst: &mut [u8; 120] = (&mut w[lb..lb + 120]).try_into().unwrap();
                cipher.trace_even_shift_rows(key[..24].try_into().unwrap(), dst);
            }
            256 => {
                let cipher = Rijndael256::new(input[..32].try_into().unwrap());
                let dst: &mut [u8; 192] = (&mut w[lb..lb + 192]).try_into().unwrap();
                cipher.trace_even_shift_rows(key[..32].try_into().unwrap(), dst);
            }
            _ => unreachable!(),
        }
        return;
    }

    let in0: [u8; 16] = input[..16].try_into().unwrap();
    let mut in1 = in0;
    in1[0] ^= 0x01;
    let l_ke_bytes = params.l_ke / 8;
    let l_enc_bytes = params.l_enc / 8;

    match params.lambda {
        128 => {
            let cipher = Aes128::new(key[..16].try_into().unwrap());
            let rks = cipher.round_keys();
            let mut pos = 0usize;
            for i in 0..4 {
                w[pos..pos + 4].copy_from_slice(&rks[i / 4][i % 4].to_le_bytes());
                pos += 4;
            }
            let mut ik = 4usize;
            for _ in 0..(params.s_ke / 4) {
                w[pos..pos + 4].copy_from_slice(&rks[ik / 4][ik % 4].to_le_bytes());
                pos += 4;
                ik += 4;
            }
            debug_assert_eq!(pos, l_ke_bytes);
            let dst: &mut [u8; 64] = (&mut w[l_ke_bytes..l_ke_bytes + l_enc_bytes])
                .try_into()
                .unwrap();
            cipher.trace_even_shift_rows(&in0, dst);
        }
        192 => {
            let cipher = Aes192::new(key[..24].try_into().unwrap());
            let rks = cipher.round_keys();
            let mut pos = 0usize;
            for i in 0..6 {
                w[pos..pos + 4].copy_from_slice(&rks[i / 4][i % 4].to_le_bytes());
                pos += 4;
            }
            let mut ik = 6usize;
            for _ in 0..(params.s_ke / 4) {
                w[pos..pos + 4].copy_from_slice(&rks[ik / 4][ik % 4].to_le_bytes());
                pos += 4;
                ik += 6;
            }
            debug_assert_eq!(pos, l_ke_bytes);
            let dst0: &mut [u8; 80] = (&mut w[l_ke_bytes..l_ke_bytes + l_enc_bytes])
                .try_into()
                .unwrap();
            cipher.trace_even_shift_rows(&in0, dst0);
            let dst1: &mut [u8; 80] = (&mut w
                [l_ke_bytes + l_enc_bytes..l_ke_bytes + 2 * l_enc_bytes])
                .try_into()
                .unwrap();
            cipher.trace_even_shift_rows(&in1, dst1);
        }
        256 => {
            let cipher = Aes256::new(key[..32].try_into().unwrap());
            let rks = cipher.round_keys();
            let mut pos = 0usize;
            for i in 0..8 {
                w[pos..pos + 4].copy_from_slice(&rks[i / 4][i % 4].to_le_bytes());
                pos += 4;
            }
            let mut ik = 8usize;
            for _ in 0..(params.s_ke / 4) {
                w[pos..pos + 4].copy_from_slice(&rks[ik / 4][ik % 4].to_le_bytes());
                pos += 4;
                ik += 4;
            }
            debug_assert_eq!(pos, l_ke_bytes);
            let dst0: &mut [u8; 96] = (&mut w[l_ke_bytes..l_ke_bytes + l_enc_bytes])
                .try_into()
                .unwrap();
            cipher.trace_even_shift_rows(&in0, dst0);
            let dst1: &mut [u8; 96] = (&mut w
                [l_ke_bytes + l_enc_bytes..l_ke_bytes + 2 * l_enc_bytes])
                .try_into()
                .unwrap();
            cipher.trace_even_shift_rows(&in1, dst1);
        }
        _ => unreachable!(),
    }
}
