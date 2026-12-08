use super::K;
#[commonware_macros::stability(ALPHA)]
use crate::sha256::WotsLanesX16;
use crate::sha256::{DIGEST_LENGTH, Digest, IV, simd::X16_LANES as LANES};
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
// [0]=pos_step (1<<16), [1]=pad_byte (0x80<<8), [2]=bitlen (336=0x150),
// [3]=sigma1(0x150)=0x0082_0000, [4]=sigma0(0x150)=0xA054_0028
#[commonware_macros::stability(ALPHA)]
static WOTS_CONSTS: Align64<[u32; 8]> = Align64([
    0x0001_0000,
    0x0000_8000,
    0x0000_0150,
    0x0082_0000,
    0xA054_0028,
    0,
    0,
    0,
]);

#[commonware_macros::stability(ALPHA)]
static IV_ALIGNED: Align64<[u32; 8]> = Align64(IV);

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
pub(in crate::sha256::simd) unsafe fn hash_x16_equal(inputs: [&[u8]; LANES]) -> [Digest; LANES] {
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

/// Runs `steps` chained single-block (64-byte) SHA-256 compressions across 16 AVX-512 lanes.
///
/// On each step, compresses each pre-padded 64-byte block, writes the 16-byte truncated
/// big-endian digest directly back into `blocks[lane][val_offset..val_offset + 16]`, and
/// increments `blocks[lane][pos_offset]` by 1 (wrapping).
///
/// # Safety
///
/// The caller must establish AVX512F, AVX512BW, and AVX512VL availability,
/// `pos_offset < BLOCK_LENGTH`, and `val_offset + 16 <= BLOCK_LENGTH`.
#[commonware_macros::stability(ALPHA)]
#[target_feature(enable = "avx512f,avx512bw,avx512vl")]
pub(in crate::sha256::simd) unsafe fn step_chain_x16(
    blocks: &mut [[u8; BLOCK_LENGTH]; LANES],
    pos_offset: usize,
    val_offset: usize,
    steps: usize,
) {
    debug_assert!(pos_offset < BLOCK_LENGTH);
    debug_assert!(val_offset + 16 <= BLOCK_LENGTH);
    let mut state = Align64([[0u32; LANES]; DIGEST_WORDS]);
    for _ in 0..steps {
        for (word, lanes) in state.0.iter_mut().enumerate() {
            lanes.fill(IV[word]);
        }
        let mut ptrs: [*const u8; LANES] = core::array::from_fn(|lane| blocks[lane].as_ptr());
        // SAFETY: Every pointer addresses a 64-byte initialized block and AVX-512
        // features are enabled on this function.
        unsafe { compress_blocks(&mut state, &mut ptrs, 1) };
        for lane in 0..LANES {
            let blk = &mut blocks[lane];
            blk[val_offset..val_offset + 4].copy_from_slice(&state.0[0][lane].to_be_bytes());
            blk[val_offset + 4..val_offset + 8].copy_from_slice(&state.0[1][lane].to_be_bytes());
            blk[val_offset + 8..val_offset + 12].copy_from_slice(&state.0[2][lane].to_be_bytes());
            blk[val_offset + 12..val_offset + 16].copy_from_slice(&state.0[3][lane].to_be_bytes());
            blk[pos_offset] = blk[pos_offset].wrapping_add(1);
        }
    }
}

/// Runs `steps` register-resident word-major 42-byte WOTS+C SHA-256 chain steps
/// across 16 AVX-512 lanes (zero transposes, zero byte swaps, precomputed rounds 0..5).
///
/// # Safety
///
/// The caller must establish AVX512F, AVX512BW, and AVX512VL availability.
#[commonware_macros::stability(ALPHA)]
#[target_feature(enable = "avx512f,avx512bw,avx512vl")]
pub(in crate::sha256::simd) unsafe fn step_wots_x16(lanes: &mut WotsLanesX16, steps: usize) {
    let mut mid = Align64([[0u32; LANES]; DIGEST_WORDS]);
    // SAFETY: `lanes` and `mid` are 64-byte aligned, `K`, `IV_ALIGNED`, and
    // `WOTS_CONSTS` are valid static arrays, and AVX-512F/BW/VL are enabled.
    unsafe {
        asm!(
            include_str!("wots_step_x16.asm"),
            lanes = in(reg) lanes as *mut WotsLanesX16,
            mid = in(reg) mid.0.as_mut_ptr(),
            steps = inout(reg) steps => _,
            k = in(reg) K.0.as_ptr(),
            iv = in(reg) IV_ALIGNED.0.as_ptr(),
            consts = in(reg) WOTS_CONSTS.0.as_ptr(),
            out("r9") _,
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
