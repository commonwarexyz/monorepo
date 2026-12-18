use super::K;
use crate::sha256::platform::{DIGEST_LENGTH, Digest, IV, simd::X16_LANES as LANES};
use core::arch::asm;

/// Bytes in one SHA-256 compression block per message.
const BLOCK_LENGTH: usize = 64;

/// 32-bit words in each message's SHA-256 chaining state.
const DIGEST_WORDS: usize = 8;

/// Keeps vector data on 64-byte boundaries to avoid split cache-line accesses.
#[repr(align(64))]
struct Align64<T>(T);

/// Word-major chaining state: each row holds one state word across all messages.
type StateWords = [[u32; LANES]; DIGEST_WORDS];

/// Reverses bytes within each 32-bit word to load SHA-256's big-endian words.
/// The 128-bit shuffle pattern is repeated and broadcast across the vector.
static BYTE_SWAP_MASK: Align64<[u8; 32]> = Align64([
    3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12, 3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15,
    14, 13, 12,
]);

/// Hash exactly 16 equal-length contiguous messages in independent SIMD lanes.
///
/// Input lane `i` maps to output lane `i`.
///
/// # Safety
///
/// The caller must establish AVX512F, AVX512BW, and AVX512VL availability and
/// ensure every input has the same length.
#[target_feature(enable = "avx512f,avx512bw,avx512vl")]
pub(in crate::sha256::platform::simd) unsafe fn hash_x16_equal(
    inputs: [&[u8]; LANES],
) -> [Digest; LANES] {
    let len = inputs[0].len();
    assert!(
        inputs[1..].iter().all(|input| input.len() == len),
        "SHA-256 x16 inputs must have equal lengths"
    );

    let mut state = Align64([[0u32; LANES]; DIGEST_WORDS]);
    for (word, lanes) in state.0.iter_mut().enumerate() {
        lanes.fill(IV[word]);
    }

    let full_blocks = len / BLOCK_LENGTH;
    if full_blocks != 0 {
        let mut data_pointers: [*const u8; LANES] =
            core::array::from_fn(|lane| inputs[lane].as_ptr());

        // SAFETY: Equal lengths give every pointer `full_blocks` readable
        // blocks. The function target features satisfy the compressor.
        unsafe { compress_blocks(&mut state, &mut data_pointers, full_blocks) };
    }

    let full_len = full_blocks * BLOCK_LENGTH;
    let remainder = len - full_len;
    let padding_blocks = if remainder < 56 { 1 } else { 2 };
    let padding_len = padding_blocks * BLOCK_LENGTH;
    let mut padding = [[0u8; 2 * BLOCK_LENGTH]; LANES];
    let bit_len = (len as u64).wrapping_mul(8).to_be_bytes();

    for lane in 0..LANES {
        padding[lane][..remainder].copy_from_slice(&inputs[lane][full_len..]);
        padding[lane][remainder] = 0x80;
        padding[lane][padding_len - 8..padding_len].copy_from_slice(&bit_len);
    }

    let mut padding_pointers: [*const u8; LANES] =
        core::array::from_fn(|lane| padding[lane].as_ptr());

    // SAFETY: Every padding lane has 128 initialized bytes, and
    // `padding_blocks` is one or two. The function establishes all features.
    unsafe { compress_blocks(&mut state, &mut padding_pointers, padding_blocks) };

    let mut output = [Digest([0u8; DIGEST_LENGTH]); LANES];
    for (lane, digest) in output.iter_mut().enumerate() {
        for (word, lanes) in state.0.iter().enumerate() {
            let offset = word * 4;
            digest.0[offset..offset + 4].copy_from_slice(&lanes[lane].to_be_bytes());
        }
    }
    output
}

/// Hash 16 messages that already end in their SHA-256 padding, so each is a
/// whole number of blocks, in one pass over their blocks.
///
/// Writes digests for the first `out.len()` lanes (`out.len() <= LANES`),
/// mapping input lane `i` to `out[i]`.
///
/// # Safety
///
/// The caller must establish AVX512F, AVX512BW, and AVX512VL availability.
#[target_feature(enable = "avx512f,avx512bw,avx512vl")]
pub(in crate::sha256::platform::simd) unsafe fn hash_x16_padded(
    inputs: [&[u8]; LANES],
    out: &mut [Digest],
) {
    assert!(
        out.len() <= LANES,
        "SHA-256 x16 output length exceeds {LANES} lanes"
    );
    let len = inputs[0].len();
    assert!(
        len.is_multiple_of(BLOCK_LENGTH) && inputs[1..].iter().all(|input| input.len() == len),
        "SHA-256 x16 padded inputs must be equal whole blocks"
    );

    let mut state = Align64([[0u32; LANES]; DIGEST_WORDS]);
    for (word, lanes) in state.0.iter_mut().enumerate() {
        lanes.fill(IV[word]);
    }
    let mut data_pointers: [*const u8; LANES] = core::array::from_fn(|lane| inputs[lane].as_ptr());

    // SAFETY: Every input has `len` readable bytes, which are `len / 64`
    // blocks. The function target features satisfy the compressor.
    unsafe { compress_blocks(&mut state, &mut data_pointers, len / BLOCK_LENGTH) };

    for (lane, digest) in out.iter_mut().enumerate() {
        for (word, lanes) in state.0.iter().enumerate() {
            let offset = word * 4;
            digest.0[offset..offset + 4].copy_from_slice(&lanes[lane].to_be_bytes());
        }
    }
}

/// Compress `blocks` consecutive blocks per lane into the word-major state.
///
/// Advances every input pointer by `blocks * BLOCK_LENGTH` bytes. Zero blocks
/// leave the state and pointers unchanged; padding is the caller's responsibility.
///
/// # Safety
///
/// AVX512F, AVX512BW, and AVX512VL must be available. For nonzero `blocks`,
/// each input pointer must address `blocks * BLOCK_LENGTH` initialized, readable
/// bytes for the duration of the call. Input ranges may overlap one another,
/// but must not overlap the mutable state or pointer table. Input alignment is
/// unrestricted.
#[target_feature(enable = "avx512f,avx512bw,avx512vl")]
unsafe fn compress_blocks(
    state: &mut Align64<StateWords>,
    data_pointers: &mut [*const u8; LANES],
    blocks: usize,
) {
    // SAFETY: Each pointer addresses at least `blocks * 64` readable bytes.
    // State, constants, and mask expose 512, 256, and 32 initialized bytes.
    // The assembly mutates only state and the private pointer table. It has no
    // stack access or calls. Every written GPR and SIMD register is declared;
    // flags and memory remain conservatively clobbered.
    unsafe {
        asm!(
            include_str!("sha256_x16.asm"),
            state = in(reg) state.0.as_mut_ptr(),
            data = in(reg) data_pointers.as_mut_ptr(),
            blocks = inout(reg) blocks => _,
            k = in(reg) K.0.as_ptr(),
            mask = in(reg) BYTE_SWAP_MASK.0.as_ptr(),
            out("rax") _, out("r8") _, out("r9") _,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
            out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
            out("xmm16") _, out("xmm17") _, out("xmm18") _, out("xmm19") _,
            out("xmm20") _, out("xmm21") _, out("xmm22") _, out("xmm23") _,
            out("xmm24") _, out("xmm25") _, out("xmm26") _, out("xmm27") _,
            out("xmm28") _, out("xmm29") _, out("xmm30") _, out("xmm31") _,
            options(nostack),
        );
    }
}
