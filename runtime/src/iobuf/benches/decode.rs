//! Decode the same length-prefixed fields from contiguous, spanning and zero-copy inputs.
//! Each iteration clones the input handles and drops the decoded fields.

use commonware_bench::Inputs;
use commonware_codec::{Decode, Encode};
use commonware_runtime::{IoBuf, IoBufs, iobuf::EncodeExt};
use criterion::Criterion;
use std::hint::black_box;

pub fn bench(c: &mut Criterion) {
    let counts: &[usize] = match Inputs::current() {
        Inputs::Smoke => &[1, 8],
        Inputs::Standard => &[1, 8, 512, 4096],
        Inputs::Full => &[1, 8, 512, 4096, 8192],
    };
    for &count in counts {
        let fields: Vec<_> = (0..count)
            .map(|i| IoBuf::from(vec![i as u8; 256]))
            .collect();
        let cfg = ((..=count).into(), (..=256).into());
        let flat = fields.encode();
        // Use three chunks for small inputs and 4 KiB pages for larger ones.
        let width = flat.len().div_ceil(3).min(4096);
        let spanning: IoBufs = flat.chunks(width).map(IoBuf::copy_from_slice).collect();
        for (layout, input) in [
            ("flat", IoBufs::from(flat)),
            ("spanning", spanning),
            ("fields", fields.encode_iobufs()),
        ] {
            let name = format!(
                "{}/layout={layout} count={count} chunks={}",
                module_path!(),
                input.chunk_count()
            );
            c.bench_function(&name, |b| {
                b.iter(|| Vec::<IoBuf>::decode_cfg(black_box(&input).clone(), &cfg).unwrap());
            });
            if layout == "fields" {
                c.bench_function(&format!("{name} borrowed=true"), |b| {
                    b.iter(|| {
                        let mut buf = input.clone();
                        Vec::<IoBuf>::decode_cfg(black_box(&mut buf), &cfg).unwrap()
                    });
                });
            }
        }
    }
}
