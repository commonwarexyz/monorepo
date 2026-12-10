//! Write the cases: one file per function, one line per case.
//!
//! A line is `<function> <arguments> = <result>`. A result is `ok ...`, `err <kind>`, `none`,
//! `some ...` or `panic`. A durability barrier case is one script on one line.

use super::{codec, contiguous, contiguous::fixed, conv, draw, iob, paged, tip, view};
use crate::hex;
use commonware_codec::Encode as _;
use commonware_utils::TestRng;
use rand::RngExt as _;
use std::{
    fmt::Write as _,
    fs,
    panic::{self, AssertUnwindSafe},
    path::Path,
};

/// The result of `f`, or `panic` when it panics.
fn run(f: impl FnOnce() -> String) -> String {
    panic::catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| "panic".into())
}

/// One output file.
struct Out {
    name: &'static str,
    text: String,
}

impl Out {
    const fn new(name: &'static str) -> Self {
        Self {
            name,
            text: String::new(),
        }
    }

    /// Append the case `args` with the result of `f`.
    fn case(&mut self, args: String, f: impl FnOnce() -> String) {
        let _ = writeln!(self.text, "{} {args} = {}", self.name, run(f));
    }
}

/// A random CRC record field set.
fn record(rng: &mut TestRng) -> (u16, u32, u16, u32) {
    (draw::u16_(rng), rng.random(), draw::u16_(rng), rng.random())
}

/// A physical page: logical bytes, then a CRC record whose slots are valid, stale, empty or
/// random, sometimes with one byte flipped and sometimes cut short.
fn page(rng: &mut TestRng) -> Vec<u8> {
    let logical = rng.random_range(0..=48usize);
    let data = draw::bytes(rng, logical);
    let mut out = data.clone();
    for _ in 0..2 {
        let len: u16 = match rng.random_range(0..5u32) {
            0 => 0,
            1 | 2 if logical > 0 => rng.random_range(1..=logical) as u16,
            3 => logical as u16 + rng.random_range(0..3u16),
            _ => draw::u16_(rng),
        };
        let crc = if (len as usize) <= logical && rng.random_bool(0.8) {
            commonware_cryptography::Crc32::checksum(&data[..len as usize])
        } else if rng.random_bool(0.5) {
            0
        } else {
            rng.random()
        };
        out.extend(len.to_be_bytes());
        out.extend(crc.to_be_bytes());
    }
    if rng.random_bool(0.2) {
        let i = rng.random_range(0..out.len());
        out[i] ^= 1 << rng.random_range(0..8u32);
    }
    if rng.random_bool(0.1) {
        out.truncate(rng.random_range(0..=out.len()));
    }
    out
}

/// Optional `u64` token: the value or `-`.
fn opt(v: Option<u64>) -> String {
    v.map_or("-".into(), |v| v.to_string())
}

/// Write every case file for `count` random cases per function, plus the edge cases.
pub fn write_cases(dir: &Path, seed: u64, count: usize) {
    panic::set_hook(Box::new(|_| {}));
    fs::create_dir_all(dir).expect("create output directory");
    let mut rng = TestRng::new(seed);
    let edges = draw::edges();
    let mut files = Vec::new();

    // Page arithmetic.
    let mut f = Out::new("page_size");
    for &e in edges.iter().filter(|&&e| e <= u32::MAX as u64) {
        f.case(format!("{e}"), || paged::page_size_(e as u32));
    }
    for _ in 0..count {
        let x = draw::u32_(&mut rng, &edges);
        f.case(format!("{x}"), || paged::page_size_(x));
    }
    files.push(f);
    let mut f = Out::new("physical_page");
    for &a in &edges {
        for &b in &edges {
            f.case(format!("{a} {b}"), || paged::physical_page_(a, b));
        }
    }
    for _ in 0..count {
        let (a, b) = (draw::u64_(&mut rng, &edges), draw::u64_(&mut rng, &edges));
        f.case(format!("{a} {b}"), || paged::physical_page_(a, b));
    }
    files.push(f);

    // Slots and records with no checksum computation.
    let mut f = Out::new("slot_offset");
    for i in 0..2 {
        f.case(format!("{i}"), || paged::slot_offset(i));
    }
    files.push(f);
    let mut f = Out::new("slot_other");
    for i in 0..2 {
        f.case(format!("{i}"), || paged::slot_other(i));
    }
    files.push(f);
    let mut fa = Out::new("active_new");
    let mut fn_ = Out::new("record_new");
    let mut fau = Out::new("authoritative");
    let mut fg = Out::new("get_slot");
    let mut ft = Out::new("to_bytes");
    let mut fs_ = Out::new("slot_bytes");
    let mut fl = Out::new("slot_len_bytes");
    let mut fw = Out::new("write");
    let mut fr = Out::new("read");
    for _ in 0..count {
        let i = rng.random_range(0..2u8);
        let (len, crc) = (draw::u16_(&mut rng), rng.random::<u32>());
        let r = record(&mut rng);
        let rs = format!("{} {} {} {}", r.0, r.1, r.2, r.3);
        fa.case(format!("{i} {len} {crc}"), || {
            paged::active_new(i, len, crc)
        });
        fn_.case(format!("{len} {crc}"), || paged::record_new(len, crc));
        fau.case(rs.clone(), || paged::authoritative(r));
        fg.case(format!("{rs} {i}"), || paged::get_slot(r, i));
        ft.case(rs.clone(), || paged::to_bytes(r));
        fs_.case(format!("{len} {crc}"), || paged::slot_bytes(len, crc));
        fl.case(format!("{len}"), || paged::slot_len_bytes(len));
        let n = rng.random_range(0..=16usize);
        fw.case(format!("{rs} {n}"), || paged::write(r, n));
        let n = rng.random_range(0..=16usize);
        let b = draw::bytes(&mut rng, n);
        fr.case(hex(&b), || paged::read(&b));
    }
    files.extend([fa, fn_, fau, fg, ft, fs_, fl, fw, fr]);

    // Checksum computation. Pages of 11 to 14 bytes, around the size of the CRC record, with
    // each slot valid or empty, come first.
    let mut fc = Out::new("crc");
    let mut fv = Out::new("validate_page");
    let mut fvs = Out::new("validate_slot");
    let mut fi = Out::new("other_slot_is_inert");
    for logical in 0..=2usize {
        let data = vec![0xa5; logical];
        let crc = commonware_cryptography::Crc32::checksum(&data);
        let len = logical as u16;
        for (l1, c1, l2, c2) in [(len, crc, 0, 0), (0, 0, len, crc), (0, 0, 0, 0)] {
            let mut p = data.clone();
            for x in [
                &l1.to_be_bytes()[..],
                &c1.to_be_bytes(),
                &l2.to_be_bytes(),
                &c2.to_be_bytes(),
            ] {
                p.extend_from_slice(x);
            }
            for q in [&p[..], &p[..p.len() - 1]] {
                fv.case(hex(q), || paged::validate_page(q));
            }
        }
    }
    for _ in 0..count {
        let n = rng.random_range(0..=64usize);
        let b = draw::bytes(&mut rng, n);
        fc.case(hex(&b), || paged::crc(&b));
        let p = page(&mut rng);
        fv.case(hex(&p), || paged::validate_page(&p));
        let r = record(&mut rng);
        let r = if rng.random_bool(0.5) && p.len() >= 12 {
            let t = &p[p.len() - 12..];
            let be16 = |i: usize| u16::from_be_bytes([t[i], t[i + 1]]);
            let be32 = |i: usize| u32::from_be_bytes([t[i], t[i + 1], t[i + 2], t[i + 3]]);
            (be16(0), be32(2), be16(6), be32(8))
        } else {
            r
        };
        let i = rng.random_range(0..2u8);
        let start = rng.random_range(0..=p.len() + 3);
        fvs.case(
            format!("{} {} {} {} {i} {start} {}", r.0, r.1, r.2, r.3, hex(&p)),
            || paged::validate_slot(r, i, &p, start),
        );
        let (len, crc) = (draw::u16_(&mut rng), rng.random::<u32>());
        fi.case(format!("{} {i} {len} {crc}", hex(&p)), || {
            paged::other_slot_is_inert(&p, i, len, crc)
        });
    }
    files.extend([fc, fv, fvs, fi]);

    // Journal position arithmetic.
    let mut fp = Out::new("position_to_blob");
    let mut fb = Out::new("blob_first_position");
    let mut f2 = Out::new("items_to_bytes_u16");
    let mut f4 = Out::new("items_to_bytes_u32");
    for &a in &edges {
        for &b in &edges {
            fp.case(format!("{a} {b}"), || contiguous::position_to_blob_(a, b));
            fb.case(format!("{a} {b}"), || {
                contiguous::blob_first_position_(a, b)
            });
        }
        f2.case(format!("{a}"), || fixed::items_to_bytes::<u16>(a));
        f4.case(format!("{a}"), || fixed::items_to_bytes::<u32>(a));
    }
    for _ in 0..count {
        let (a, b) = (draw::u64_(&mut rng, &edges), draw::u64_(&mut rng, &edges));
        fp.case(format!("{a} {b}"), || contiguous::position_to_blob_(a, b));
        fb.case(format!("{a} {b}"), || {
            contiguous::blob_first_position_(a, b)
        });
        f2.case(format!("{a}"), || fixed::items_to_bytes::<u16>(a));
        f4.case(format!("{a}"), || fixed::items_to_bytes::<u32>(a));
    }
    files.extend([fp, fb, f2, f4]);
    let mut ff = Out::new("first_in_blob");
    let mut fr = Out::new("recover_pruning_boundary");
    for _ in 0..count {
        let ipb = if rng.random_bool(0.5) {
            rng.random_range(0..20u64)
        } else {
            draw::u64_(&mut rng, &edges)
        };
        let (a, b) = (draw::u64_(&mut rng, &edges), draw::u64_(&mut rng, &edges));
        ff.case(format!("{a} {b} {ipb}"), || {
            fixed::first_in_blob_(a, b, ipb)
        });

        // Hints near the oldest blob reach every branch.
        let oldest = rng.random_bool(0.8).then(|| {
            if rng.random_bool(0.6) {
                rng.random_range(0..10u64)
            } else {
                draw::u64_(&mut rng, &edges)
            }
        });
        let hint = rng
            .random_bool(0.8)
            .then(|| match (rng.random_range(0..3u32), oldest) {
                (0, Some(o)) if ipb > 0 => {
                    let blob = o.saturating_add_signed(rng.random_range(-1..=1i64));
                    blob.saturating_mul(ipb)
                        .saturating_add(rng.random_range(0..ipb))
                }
                (1, _) => rng.random_range(0..200u64),
                _ => draw::u64_(&mut rng, &edges),
            });
        fr.case(format!("{} {} {ipb}", opt(hint), opt(oldest)), || {
            fixed::recover_pruning_boundary(hint, oldest, ipb)
        });
    }
    files.extend([ff, fr]);
    let mut fk = Out::new("chunk_size");
    fk.case("u16".into(), || {
        format!("ok {}", fixed::chunk_size::<u16>())
    });
    fk.case("u32".into(), || {
        format!("ok {}", fixed::chunk_size::<u32>())
    });
    files.push(fk);

    // Durability barrier scripts.
    let mut f = Out::new("barrier");
    for _ in 0..count {
        let script = super::barrier::script(&mut rng, &edges);
        f.text.push_str(&script);
        f.text.push('\n');
    }
    files.push(f);

    // The paged view: the cursor over the tail chunks, and the part of a read that a sealed
    // tail serves. Sizes stay small so that reads run past the chunks as often as not.
    let mut fcu = Out::new("cursor_copy_into");
    let mut fto = Out::new("copy_tail_overlap");
    for _ in 0..count {
        let n = rng.random_range(0..=4usize);
        let chunks: Vec<Vec<u8>> = (0..n)
            .map(|_| {
                let l = rng.random_range(0..=6usize);
                draw::bytes(&mut rng, l)
            })
            .collect();
        let total: usize = chunks.iter().map(Vec::len).sum();
        let position = rng.random_range(0..=total + 1);
        let offset = rng.random_range(0..=total + 2);
        let len = rng.random_range(0..=total + 2);
        let listed = if chunks.is_empty() {
            "-".to_string()
        } else {
            chunks.iter().map(|c| hex(c)).collect::<Vec<_>>().join(",")
        };
        fcu.case(format!("{listed} {position} {offset} {len}"), || {
            view::cursor_copy_into(&chunks, position, offset, len)
        });
        let l = rng.random_range(0..=12usize);
        let tail = draw::bytes(&mut rng, l);
        let tail_offset = rng.random_range(0..=20u64);
        let offset =
            tail_offset.saturating_sub(rng.random_range(0..=4u64)) + rng.random_range(0..=2u64);
        let len = rng.random_range(0..=l + 4);
        fto.case(
            format!("{tail_offset} {} {offset} {len}", hex(&tail)),
            || view::copy_tail_overlap(tail_offset, &tail, offset, len),
        );
    }
    files.extend([fcu, fto]);
    files.extend(codec_cases(&mut rng, &edges, count));
    files.extend(conversion_cases(&mut rng, &edges, count));

    for f in files {
        fs::write(dir.join(format!("{}.txt", f.name)), f.text).expect("write cases");
    }
}

/// Bytes that a decoder meets: an encoding of a value, sometimes cut short, extended or with one
/// bit flipped, or random bytes.
fn encoded(rng: &mut TestRng, valid: Vec<u8>) -> Vec<u8> {
    let mut b = if rng.random_bool(0.7) {
        valid
    } else {
        let n = rng.random_range(0..=10usize);
        draw::bytes(rng, n)
    };
    match rng.random_range(0..6u32) {
        0 => b.truncate(rng.random_range(0..=b.len())),
        1 => b.push(rng.random()),
        2 if !b.is_empty() => {
            let i = rng.random_range(0..b.len());
            b[i] ^= 1 << rng.random_range(0..8u32);
        }
        _ => {}
    }
    b
}

/// Codec, formatting, option and writer capacity cases.
fn codec_cases(rng: &mut TestRng, edges: &[u64], count: usize) -> Vec<Out> {
    let mut uw = Out::new("usize_write");
    let mut us = Out::new("usize_size");
    let mut ur = Out::new("usize_read");
    let mut lw = Out::new("u64_write");
    let mut lr = Out::new("u64_read");
    let mut vw = Out::new("vec_u64_write");
    let mut vs = Out::new("vec_u64_size");
    let mut vr = Out::new("vec_u64_read");
    let mut hx = Out::new("hex");
    let mut rv = Out::new("vec_u64_read_vec");
    let mut ra = Out::new("vec_u64_read_array");
    let mut br = Out::new("bytes_read");
    let mut ws = Out::new("vec_u64_write_slice");
    let mut ac = Out::new("adjusted_capacity");
    let mut tb = Out::new("too_big_for_buffer");
    for &e in edges {
        us.case(format!("{e}"), || codec::usize_size(e as usize));
        vs.case(format!("{e}"), || codec::vec_u64_size(e));
    }
    for _ in 0..count {
        let v = draw::u64_(rng, edges);
        let small = u64::from(draw::u32_(rng, edges));
        let n = rng.random_range(0..=10usize);
        uw.case(format!("{v} {n}"), || codec::usize_write(v as usize, n));
        uw.case(format!("{small} {n}"), || {
            codec::usize_write(small as usize, n)
        });
        us.case(format!("{v}"), || codec::usize_size(v as usize));
        lw.case(format!("{v} {n}"), || codec::u64_write(v, n));
        let n = rng.random_range(0..=14usize);
        vw.case(format!("{v} {n}"), || codec::vec_u64_write(v, n));
        vs.case(format!("{v}"), || codec::vec_u64_size(v));

        let b = encoded(rng, (small as usize).encode().to_vec());
        // Ranges that end at the encoded value or next to it, wide ones and random ones.
        let (lo, hi) = match rng.random_range(0..8u32) {
            0 => (small, small),
            1 => (small, u64::MAX),
            2 => (0, small),
            3 => (small + 1, u64::MAX),
            4 => (0, small.saturating_sub(1)),
            5 => (0, u64::MAX),
            _ => (draw::u64_(rng, edges) % 4096, draw::u64_(rng, edges)),
        };
        ur.case(format!("{} {lo} {hi}", hex(&b)), || {
            codec::usize_read(&b, lo as usize, hi as usize)
        });
        let b = encoded(rng, v.encode().to_vec());
        lr.case(hex(&b), || codec::u64_read(&b));
        let b = encoded(
            rng,
            commonware_utils::sequence::VecU64::from(v)
                .encode()
                .to_vec(),
        );
        vr.case(hex(&b), || codec::vec_u64_read(&b));
        // The default bodies of Read::read_vec and Write::write_slice: up to three values, a
        // count that may exceed what the bytes hold, and a slice that may be too short.
        let k = rng.random_range(0..=3usize);
        let mut values = Vec::new();
        let mut wire = Vec::new();
        for _ in 0..k {
            let x = draw::u64_(rng, edges);
            values.push(x.to_string());
            wire.extend_from_slice(&commonware_utils::sequence::VecU64::from(x).encode());
        }
        let b = encoded(rng, wire);
        let len = rng.random_range(0..=4usize);
        rv.case(format!("{} {len}", hex(&b)), || {
            codec::vec_u64_read_vec(&b, len)
        });
        let n = rng.random_range(0..=3usize);
        ra.case(format!("{} {n}", hex(&b)), || {
            codec::vec_u64_read_array(&b, n)
        });
        // A length and that many bytes, sometimes cut short, under bounds that may refuse it.
        let len = rng.random_range(0..=6usize);
        let mut wire = len.encode().to_vec();
        wire.extend(draw::bytes(rng, len));
        let b = encoded(rng, wire);
        let (lo, hi) = match rng.random_range(0..4u32) {
            0 => (0, len),
            1 => (len + 1, usize::MAX),
            2 => (0, len.saturating_sub(1)),
            _ => (0, usize::MAX),
        };
        br.case(format!("{} {lo} {hi}", hex(&b)), || {
            codec::bytes_read(&b, lo, hi)
        });
        let shown = if values.is_empty() {
            "-".to_string()
        } else {
            values.join(",")
        };
        let n = rng.random_range(0..=30usize);
        ws.case(format!("{shown} {n}"), || {
            codec::vec_u64_write_slice(&shown, n)
        });
        let n = rng.random_range(0..=20usize);
        let b = draw::bytes(rng, n);
        hx.case(hex(&b), || codec::hex_text(&b));

        // Page sizes are powers of two in use. Zero and other values check the panics.
        let page = match rng.random_range(0..4u32) {
            0 => 1u64 << rng.random_range(0..17u32),
            1 => rng.random_range(0..5000u64),
            _ => draw::u64_(rng, edges),
        };
        let cap = draw::u64_(rng, edges);
        ac.case(format!("{cap} {page}"), || {
            codec::adjusted_capacity_(cap as usize, page)
        });
        let p = if rng.random_bool(0.7) {
            1u64 << rng.random_range(0..13u32)
        } else {
            draw::u64_(rng, edges)
        };
        let (len, cap, add) = (
            rng.random_range(0..3 * p.min(5000) + 2),
            draw::u64_(rng, edges) % (8 * p.min(5000) + 1),
            draw::u64_(rng, edges),
        );
        // Appends of one whole page after the fill, or next to it, meet the second comparison.
        let fill = if p == 0 {
            0
        } else {
            len.next_multiple_of(p) - len
        };
        let add = match rng.random_range(0..10u32) {
            0..3 => fill
                .saturating_add(p)
                .saturating_add(rng.random_range(0..3u64))
                .saturating_sub(1),
            3..9 => add % (4 * p.min(5000) + 1),
            _ => add,
        };
        tb.case(format!("{len} {cap} {add} {p}"), || {
            codec::too_big_for_buffer_(len as usize, cap as usize, add as usize, p as usize)
        });
    }
    let mut wo = Out::new("write_options");
    for a in 0..4u8 {
        for b in 0..4u8 {
            wo.case(format!("{a} {b}"), || codec::write_options(a, b));
        }
    }
    vec![
        uw, us, ur, lw, lr, vw, vs, vr, rv, ra, br, ws, hx, ac, tb, wo,
    ]
}

/// A short string for an error payload, with a character of two bytes now and then.
fn word(rng: &mut TestRng) -> String {
    const CHARS: [char; 8] = ['a', 'b', 'z', '0', '9', '-', '/', '\u{e9}'];
    (0..rng.random_range(0..6usize))
        .map(|_| CHARS[rng.random_range(0..CHARS.len())])
        .collect()
}

/// Conversions, clones and defaults, the check of a physical page, and scripts on the tip
/// buffer of the paged writer.
fn conversion_cases(rng: &mut TestRng, edges: &[u64], count: usize) -> Vec<Out> {
    let mut vf = Out::new("vec_u64_from");
    let mut wi = Out::new("widen");
    let mut rd = Out::new("read_options_default");
    let mut re = Out::new("runtime_error");
    let mut cl = Out::new("clones");
    let mut vp = Out::new("validate_physical_page");
    let mut tp = Out::new("tip");
    let mut io = Out::new("iob");
    rd.case(String::new(), conv::read_options_default);
    for &e in edges.iter().filter(|&&e| 0 < e && e <= u64::from(u16::MAX)) {
        wi.case(format!("{e}"), || conv::widen(e as u16));
    }
    let mut error = |rng: &mut TestRng, k: u8| {
        let (a, b, c) = (word(rng), word(rng), word(rng));
        let (x, y, z) = (draw::u16_(rng), draw::u16_(rng), draw::u16_(rng));
        let args = format!(
            "{k} {} {} {} {x} {y} {z}",
            hex(a.as_bytes()),
            hex(b.as_bytes()),
            hex(c.as_bytes())
        );
        re.case(args, || conv::runtime_error_case(k, &a, &b, &c, x, y, z));
    };
    for k in 0..27u8 {
        error(rng, k);
    }
    for _ in 0..count {
        let v = draw::u64_(rng, edges);
        vf.case(format!("{v}"), || conv::vec_u64_from(v));
        let w = rng.random_range(1..=u16::MAX);
        wi.case(format!("{w}"), || conv::widen(w));
        let k = rng.random_range(0..27u8);
        error(rng, k);
        let (x, y) = (draw::u16_(rng), draw::u16_(rng));
        cl.case(format!("{x} {y}"), || conv::clones(x, y));
        let p = page(rng);
        vp.case(hex(&p), || paged::validate_physical_page_(&p));
        let _ = writeln!(tp.text, "{}", tip::case(rng));
        let _ = writeln!(io.text, "{}", iob::case(rng));
    }
    vec![vf, wi, rd, re, cl, vp, tp, io]
}
