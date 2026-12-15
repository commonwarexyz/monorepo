use commonware_cryptography::{Crc32, Hasher};
#[cfg(target_arch = "aarch64")]
use commonware_simd::native::NativeArmV9 as Wide;
#[cfg(target_arch = "x86_64")]
use commonware_simd::native::NativeX86V4C as Wide;
use crc::{CRC_32_ISCSI, Crc};
use crc_fast::{CrcAlgorithm, Digest};
use std::{hint::black_box, time::Instant};

/// CRC-32C using the Castagnoli polynomial.
const ALGO: CrcAlgorithm = CrcAlgorithm::Crc32Iscsi;

/// Reference checksum for validating all three implementations before timing.
const ORACLE: Crc<u32> = Crc::<u32>::new(&CRC_32_ISCSI);

/// Over each cycle of six samples, every library runs twice in each position.
const ORDERS: [[usize; 3]; 6] = [
    [0, 1, 2],
    [2, 1, 0],
    [1, 2, 0],
    [0, 2, 1],
    [2, 0, 1],
    [1, 0, 2],
];

fn legacy(data: &[u8]) -> u32 {
    crc_fast::checksum(ALGO, data) as u32
}

fn freezer_old(data: &[u8]) -> u32 {
    let mut h = Digest::new(ALGO);
    for part in [&data[..8], &data[8..16], &data[16..24], &data[24..]] {
        h.update(part);
    }
    h.finalize_reset() as u32
}

fn freezer_new(data: &[u8]) -> u32 {
    Crc32::hash(&[&data[..8], &data[8..16], &data[16..24], &data[24..]]).as_u32()
}

fn stream_old(data: &[u8]) -> u32 {
    let mut h = Digest::new(ALGO);
    for part in data.chunks(64) {
        h.update(part);
    }
    h.finalize_reset() as u32
}

fn stream_new(data: &[u8]) -> u32 {
    let mut h = Crc32::default();
    for part in data.chunks(64) {
        h.update(part);
    }
    h.finalize().1.as_u32()
}

#[inline(never)]
fn timed<F: Fn(&[u8]) -> u32>(
    op: &F,
    data: &[u8],
    len: usize,
    count: usize,
    rotating: bool,
) -> f64 {
    let start = Instant::now();
    if len == 0 {
        for i in 0..count {
            let size = usize::from(data[i & 65535] & 63);
            let offset = i & 63;
            black_box(op(black_box(&data[offset..offset + size])));
        }
    } else if rotating {
        for _ in 0..count {
            for block in data.chunks_exact(4096) {
                black_box(op(black_box(&block[..len])));
            }
        }
    } else {
        for i in 0..count {
            let offset = i & 63;
            black_box(op(black_box(&data[offset..offset + len])));
        }
    }
    start.elapsed().as_secs_f64() * 1_000_000_000.0
}

fn freezer_crc32c(data: &[u8]) -> u32 {
    [&data[..8], &data[8..16], &data[16..24], &data[24..]]
        .into_iter()
        .fold(0, crc32c::crc32c_append)
}

fn stream_crc32c(data: &[u8]) -> u32 {
    data.chunks(64).fold(0, crc32c::crc32c_append)
}

fn case<A: Fn(&[u8]) -> u32, B: Fn(&[u8]) -> u32, C: Fn(&[u8]) -> u32>(
    name: &str,
    data: &[u8],
    len: usize,
    old: A,
    new: B,
    other: C,
    samples: usize,
) {
    // Check all 64 starting offsets against the reference before timing.
    for offset in 0..64 {
        let msg = &data[offset..offset + if len == 0 { offset } else { len }];
        let expected = ORACLE.checksum(msg);
        assert_eq!(old(msg), expected);
        assert_eq!(new(msg), expected);
        assert_eq!(other(msg), expected);
    }

    // Choose a loop count per library, preserving complete offset cycles or scans.
    let rotating = name == "rotating_128MiB";
    let blocks = if rotating { data.len() / 4096 } else { 1 };
    let cycle = if rotating { 1 } else { 64 };
    let measure = |id, count| match id {
        0 => timed(&old, data, len, count, rotating),
        1 => timed(&new, data, len, count, rotating),
        _ => timed(&other, data, len, count, rotating),
    };
    let goal = 6_000_000.0;
    let counts: [usize; 3] = std::array::from_fn(|id| {
        let mut count = cycle;
        loop {
            let ns = measure(id, count);
            if ns >= 500_000.0 {
                return ((count as f64 * goal / ns).ceil() as usize).next_multiple_of(cycle);
            }
            count *= 4;
        }
    });

    // Rotate the order between samples and normalize each time by the number of checksums.
    let calls = counts.map(|count| count * blocks);
    for sample in 0..samples {
        let order = ORDERS[sample % ORDERS.len()];
        let mut times = [0.0; 3];
        for id in order {
            times[id] = measure(id, counts[id]) / calls[id] as f64;
        }
        println!(
            "{name},{len},{sample},{}{}{},{},{},{},{:.6},{:.6},{:.6}",
            order[0],
            order[1],
            order[2],
            calls[0],
            calls[1],
            calls[2],
            times[0],
            times[1],
            times[2]
        );
    }
}

fn main() {
    let wide = Wide::new().is_some();
    #[cfg(target_arch = "x86_64")]
    assert!(wide || commonware_simd::native::NativeX86V3::new().is_some());
    #[cfg(target_arch = "aarch64")]
    assert!(wide);
    eprintln!(
        "wide={wide} commonware={} crc-fast={}",
        if wide {
            std::any::type_name::<Wide>()
        } else {
            "x86_v3"
        },
        crc_fast::get_calculator_target(ALGO)
    );

    let samples = 12usize;
    let sizes: &[usize] = &[
        8, 25, 32, 64, 72, 128, 255, 256, 257, 512, 1024, 4084, 4096, 16372, 65524, 65536,
        1048576,
    ];
    let mut x = 0x59b7c5407316a3bdu64;
    let data: Vec<u8> = (0..128 * 1024 * 1024)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect();

    println!(
        "workload,bytes,sample,order,crc_fast_calls,commonware_calls,crc32c_calls,crc_fast_ns,commonware_ns,crc32c_ns"
    );
    for &len in sizes {
        case(
            "checksum",
            &data,
            len,
            legacy,
            Crc32::checksum,
            crc32c::crc32c,
            samples,
        );
    }
    case("uniform", &data, 0, legacy, Crc32::checksum, crc32c::crc32c, samples);
    case("rotating_128MiB", &data, 4084, legacy, Crc32::checksum, crc32c::crc32c, samples);
    case("freezer_8_8_8_1", &data, 25, freezer_old, freezer_new, freezer_crc32c, samples);
    case("stream_64", &data, 4096, stream_old, stream_new, stream_crc32c, samples);
    case("rotating_128MiB", &data, 4096, legacy, Crc32::checksum, crc32c::crc32c, samples);
}
