//! The crash states of a snapshot: the disks a crash at that point may leave.
//!
//! The docs bound what survives. `Blob`: "a write not covered by a completed [Blob::sync] may be
//! torn: any subset of its bytes may be durable". `Blob::sync` covers what completed before the
//! call. Nothing is said of a resize across a crash, so an unsynced resize may stop at any length
//! between the old one and its target. `Storage::open` and `Storage::remove` are durable on Ok.
//! A request in flight may take effect in part. This file draws a finite menu from those states:
//!
//! ```text
//!  per blob, over its mutations m1..mn (logged, then in flight; SYNC writes that completed land)
//!  all / none             every mutation lands whole / none lands
//!  in order, stopped      m1..mi land whole, m(i+1) lands a prefix of j bytes (every j) or a
//!                         resize stops at every length on its way, the rest land nothing
//!  whole subsets          every subset of whole mutations (n <= 6), else all but one, only one
//!  torn                   three random byte subsets of each write, the others whole
//!  other blobs            all completed mutations land, or only what a sync covered
//!  open / remove          an open in flight creates its blob or not, a remove takes effect or not
//! ```
//!
//! That is the classic menu ([Shapes::Classic]). [Shapes::Shaped] adds, for every unsynced write
//! m(i+1) after m1..mi landed whole, the tears a device that writes sectors out of order leaves:
//!
//! ```text
//!  all but a prefix       every byte but the first j (every j)
//!  one aligned block      only the bytes of one block of B bytes, or all but them, block by
//!                         block (B = 8, and 512 and 4096 where the write crosses a block)
//! ```
//!
//! Each tear of one write is recorded ([Tear]: the blob and the offsets that landed). A second
//! crash on the same blob may land the complement ([Shapes::Complement]): of each unsynced write
//! of that blob, exactly the bytes the first tear did not land. Two such crashes can assemble the
//! whole image of an earlier write that no open ever returned:
//!
//! ```text
//!  crash 1   write X = [v][x1 x2 .. crc(X)]     lands all but its first 8 bytes
//!  open      the copy fails validation, the store opens the last commit
//!  crash 2   write Y = [v][y1 y2 .. crc(Y)]     lands only its first 8 bytes (the complement)
//!  disk      [v][x1 x2 .. crc(X)] = X           X verifies, a commit the first open dropped
//! ```
//!
//! The menu is a function of the snapshot's shape and a seed, so two snapshots of the same shape
//! give their disks in the same order (the adversary of `crc.rs` pairs them).

use super::{
    Disk,
    probe::{InFlight, Key, Mut, Snap, apply},
};
use commonware_utils::TestRng;
use rand::RngExt as _;
use std::collections::BTreeMap;

/// The block sizes of the aligned-block tears.
const BLOCKS: [u64; 3] = [8, 512, 4096];

/// How much of one mutation lands.
#[derive(Clone, Debug)]
enum Cut {
    All,
    None,
    /// The first bytes of a write.
    Prefix(usize),
    /// The length a resize stops at.
    Reach(u64),
    /// The bytes of a write that land.
    Mask(Vec<bool>),
}

/// A torn write in a crash disk: its blob, and the ranges of blob offsets whose bytes landed.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Tear {
    pub(crate) key: Key,
    pub(crate) landed: Vec<(u64, u64)>,
}

/// Which disks a menu holds.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Shapes<'a> {
    /// The classic menu.
    Classic,
    /// The classic menu, then the shaped tears of every unsynced write.
    Shaped,
    /// Only the complements of an earlier tear, on the unsynced writes of its blob.
    Complement(&'a Tear),
}

/// One disk of a menu: its label, and the tear of one write that made it, if any.
#[derive(Clone, Debug)]
pub(crate) struct Crash {
    pub(crate) label: String,
    pub(crate) disk: Disk,
    pub(crate) tear: Option<Tear>,
}

/// Apply a cut of one mutation, as Mutation.crash of the Lean model does: a torn write lands the
/// selected bytes, extends the blob to its last landed byte, and zero-fills a gap.
fn apply_cut(c: &mut Vec<u8>, m: &Mut, cut: &Cut) {
    match (cut, m) {
        (Cut::All, _) => apply(c, m),
        (Cut::None, _) => {}
        (Cut::Prefix(j), Mut::Write { off, bytes, .. }) => {
            let j = (*j).min(bytes.len());
            apply(
                c,
                &Mut::Write {
                    off: *off,
                    bytes: bytes[..j].to_vec(),
                    sync: false,
                },
            );
        }
        (Cut::Reach(r), Mut::Resize(_)) => c.resize(*r as usize, 0),
        (Cut::Mask(mask), Mut::Write { off, bytes, .. }) => {
            let off = *off as usize;
            if let Some(last) = mask.iter().rposition(|k| *k) {
                if c.len() < off + last + 1 {
                    c.resize(off + last + 1, 0);
                }
                for (i, b) in bytes.iter().enumerate() {
                    if mask.get(i).copied().unwrap_or(false) {
                        c[off + i] = *b;
                    }
                }
            }
        }
        _ => {}
    }
}

/// The mutations of one file a crash may cut, oldest first, each with whether it must land.
fn muts(snap: &Snap, f: usize) -> Vec<(Mut, bool)> {
    let file = &snap.shadow.files[f];
    let mut out: Vec<(Mut, bool)> = file
        .log
        .iter()
        .map(|(_, m)| (m.clone(), matches!(m, Mut::Write { sync: true, .. })))
        .collect();
    for (_, m) in &file.pending {
        out.push((unpinned(m), false));
    }
    match &snap.inflight {
        InFlight::Write { file, off, bytes } if *file == f => out.push((
            Mut::Write {
                off: *off,
                bytes: bytes.clone(),
                sync: false,
            },
            false,
        )),
        InFlight::Resize { file, len } if *file == f => out.push((Mut::Resize(*len), false)),
        _ => {}
    }
    out
}

/// A mutation in flight lands like an unsynced one, whatever its options.
fn unpinned(m: &Mut) -> Mut {
    match m {
        Mut::Write { off, bytes, .. } => Mut::Write {
            off: *off,
            bytes: bytes.clone(),
            sync: false,
        },
        Mut::Resize(l) => Mut::Resize(*l),
    }
}

/// The bytes of a file after cutting each of its mutations.
fn landed(durable: &[u8], ms: &[(Mut, bool)], cuts: &[Cut]) -> Vec<u8> {
    let mut c = durable.to_vec();
    for ((m, pinned), cut) in ms.iter().zip(cuts) {
        apply_cut(&mut c, m, if *pinned { &Cut::All } else { cut });
    }
    c
}

/// The ranges of blob offsets a mask of a write at `off` lands.
fn ranges(off: u64, mask: &[bool]) -> Vec<(u64, u64)> {
    let mut out: Vec<(u64, u64)> = Vec::new();
    for (i, on) in mask.iter().enumerate() {
        if !on {
            continue;
        }
        let x = off + i as u64;
        match out.last_mut() {
            Some((_, end)) if *end == x => *end = x + 1,
            _ => out.push((x, x + 1)),
        }
    }
    out
}

/// One entry of the menu of a file: a label, the bytes, and the offsets a torn write landed.
type Entry = (String, Vec<u8>, Option<Vec<(u64, u64)>>);

/// The cuts that land mutation `i` by `cut` after m1..mi whole, the rest nothing.
fn in_order(n: usize, i: usize, cut: Cut) -> Vec<Cut> {
    let mut cuts = vec![Cut::None; n];
    for c in cuts.iter_mut().take(i) {
        *c = Cut::All;
    }
    cuts[i] = cut;
    cuts
}

/// The classic menu of one file.
fn classic(durable: &[u8], ms: &[(Mut, bool)], rng: &mut TestRng) -> Vec<Entry> {
    let n = ms.len();
    let mut out = Vec::new();
    out.push((
        "all".to_string(),
        landed(durable, ms, &vec![Cut::All; n]),
        None,
    ));
    out.push((
        "none".to_string(),
        landed(durable, ms, &vec![Cut::None; n]),
        None,
    ));
    for i in 0..n {
        match &ms[i].0 {
            Mut::Write { off, bytes, .. } => {
                for j in 1..bytes.len() {
                    out.push((
                        format!("m{i} write {off}+{} lands {j} bytes", bytes.len()),
                        landed(durable, ms, &in_order(n, i, Cut::Prefix(j))),
                        Some(vec![(*off, *off + j as u64)]),
                    ));
                }
            }
            Mut::Resize(len) => {
                let before = in_order(n, i, Cut::None);
                let cur = landed(durable, &ms[..i], &before[..i]).len() as u64;
                let (lo, hi) = (cur.min(*len), cur.max(*len));
                for r in lo + 1..hi {
                    out.push((
                        format!("m{i} resize {cur}->{len} stops at {r}"),
                        landed(durable, ms, &in_order(n, i, Cut::Reach(r))),
                        None,
                    ));
                }
            }
        }
    }
    let masks: Vec<u64> = if n <= 6 {
        (0..1u64 << n).collect()
    } else {
        let all = (1u64 << n.min(63)) - 1;
        (0..n).flat_map(|k| [all & !(1 << k), 1 << k]).collect()
    };
    for mask in masks {
        let cuts: Vec<Cut> = (0..n)
            .map(|k| {
                if mask >> k & 1 == 1 {
                    Cut::All
                } else {
                    Cut::None
                }
            })
            .collect();
        out.push((
            format!("whole subset {mask:b}"),
            landed(durable, ms, &cuts),
            None,
        ));
    }
    for i in 0..n {
        if let Mut::Write { off, bytes, .. } = &ms[i].0 {
            for t in 0..3 {
                let mask: Vec<bool> = (0..bytes.len()).map(|_| rng.random_bool(0.5)).collect();
                let tear = ranges(*off, &mask);
                let mut cuts = vec![Cut::All; n];
                cuts[i] = Cut::Mask(mask);
                out.push((
                    format!("m{i} write {off}+{} torn #{t}", bytes.len()),
                    landed(durable, ms, &cuts),
                    Some(tear),
                ));
            }
        }
    }
    out
}

/// The shaped tears of one file: of each unsynced write after the earlier mutations landed
/// whole, all but a prefix, and only one aligned block or all but it.
fn shaped(durable: &[u8], ms: &[(Mut, bool)]) -> Vec<Entry> {
    let n = ms.len();
    let mut out = Vec::new();
    for i in 0..n {
        let (Mut::Write { off, bytes, .. }, false) = (&ms[i].0, ms[i].1) else {
            continue;
        };
        let len = bytes.len();
        if len < 2 {
            continue;
        }
        let mut tear = |label: String, mask: Vec<bool>| {
            let landed_at = ranges(*off, &mask);
            out.push((
                format!("m{i} write {off}+{len} {label}"),
                landed(durable, ms, &in_order(n, i, Cut::Mask(mask))),
                Some(landed_at),
            ));
        };
        for j in 1..len {
            tear(
                format!("lands all but its first {j} bytes"),
                (0..len).map(|x| x >= j).collect(),
            );
        }
        let end = *off + len as u64;
        for b in BLOCKS {
            let (first, last) = (*off / b, (end - 1) / b);
            if first == last {
                continue;
            }
            for k in first..=last {
                let inside = |x: usize| (*off + x as u64) / b == k;
                tear(
                    format!("lands only its {b}-byte block {k}"),
                    (0..len).map(inside).collect(),
                );
                tear(
                    format!("lands all but its {b}-byte block {k}"),
                    (0..len).map(|x| !inside(x)).collect(),
                );
            }
        }
    }
    out
}

/// The complements of `tear` on one file: of each unsynced write, the bytes at offsets the
/// tear did not land, after m1..mi landed whole and the rest nothing, with the rest whole, or
/// with the rest lost (an unsynced reset before it undone).
fn complement(durable: &[u8], ms: &[(Mut, bool)], tear: &Tear) -> Vec<Entry> {
    let n = ms.len();
    let mut out: Vec<Entry> = Vec::new();
    for i in 0..n {
        let (Mut::Write { off, bytes, .. }, false) = (&ms[i].0, ms[i].1) else {
            continue;
        };
        let len = bytes.len();
        let mask: Vec<bool> = (0..len as u64)
            .map(|x| {
                !tear
                    .landed
                    .iter()
                    .any(|(a, b)| (*a..*b).contains(&(off + x)))
            })
            .collect();
        if mask.iter().all(|x| *x) || mask.iter().all(|x| !*x) {
            continue;
        }
        let landed_at = ranges(*off, &mask);
        let mut whole = vec![Cut::All; n];
        whole[i] = Cut::Mask(mask.clone());
        let mut alone = vec![Cut::None; n];
        alone[i] = Cut::Mask(mask.clone());
        for (how, cuts) in [
            ("", in_order(n, i, Cut::Mask(mask))),
            (", the others whole", whole),
            (", the others lost", alone),
        ] {
            let disk = landed(durable, ms, &cuts);
            if out.iter().any(|e| e.1 == disk) {
                continue;
            }
            out.push((
                format!("m{i} write {off}+{len} lands the complement of the first tear{how}"),
                disk,
                Some(landed_at.clone()),
            ));
        }
    }
    out
}

/// The disks a crash at the snapshot may leave, each with a label of its cut: the classic menu.
/// The order and the labels depend only on the shape of the snapshot and on `seed`.
pub(crate) fn crash_disks(snap: &Snap, seed: u64) -> Vec<(String, Disk)> {
    crash_menu(snap, seed, Shapes::Classic)
        .into_iter()
        .map(|c| (c.label, c.disk))
        .collect()
}

/// The disks a crash at the snapshot may leave, with the tears `shapes` selects.
pub(crate) fn crash_menu(snap: &Snap, seed: u64, shapes: Shapes<'_>) -> Vec<Crash> {
    let mut rng = TestRng::new(seed);
    let sh = &snap.shadow;
    let linked: Vec<(Key, usize)> = sh.names.iter().map(|(k, f)| (k.clone(), *f)).collect();
    let all: BTreeMap<_, _> = linked
        .iter()
        .map(|(k, f)| {
            let ms = muts(snap, *f);
            let cuts = vec![Cut::All; ms.len()];
            (k.clone(), landed(&sh.files[*f].durable, &ms, &cuts))
        })
        .collect();
    let none: BTreeMap<_, _> = linked
        .iter()
        .map(|(k, f)| {
            let ms = muts(snap, *f);
            let cuts = vec![Cut::None; ms.len()];
            (k.clone(), landed(&sh.files[*f].durable, &ms, &cuts))
        })
        .collect();
    let mut bases: Vec<(String, Disk)> = vec![
        (
            "others all".to_string(),
            Disk {
                blobs: all,
                parts: sh.parts.clone(),
            },
        ),
        (
            "others synced".to_string(),
            Disk {
                blobs: none,
                parts: sh.parts.clone(),
            },
        ),
    ];
    // An open or a remove in flight may take effect.
    match &snap.inflight {
        InFlight::Open(key) if !sh.names.contains_key(key) => {
            let extra: Vec<(String, Disk)> = bases
                .iter()
                .map(|(l, d)| {
                    let mut d = d.clone();
                    d.blobs.insert(key.clone(), Vec::new());
                    d.parts.insert(key.0.clone());
                    (format!("{l}, open created"), d)
                })
                .collect();
            bases.extend(extra);
        }
        InFlight::Remove(p, name) => {
            let extra: Vec<(String, Disk)> = bases
                .iter()
                .map(|(l, d)| {
                    let mut d = d.clone();
                    match name {
                        Some(n) => {
                            d.blobs.remove(&(p.clone(), n.clone()));
                        }
                        None => {
                            d.blobs.retain(|k, _| &k.0 != p);
                            d.parts.remove(p);
                        }
                    }
                    (format!("{l}, remove applied"), d)
                })
                .collect();
            bases.extend(extra);
        }
        _ => {}
    }
    let mut out: Vec<Crash> = match shapes {
        Shapes::Complement(_) => Vec::new(),
        _ => bases
            .iter()
            .map(|(label, disk)| Crash {
                label: label.clone(),
                disk: disk.clone(),
                tear: None,
            })
            .collect(),
    };
    for (key, f) in &linked {
        let ms = muts(snap, *f);
        if ms.iter().all(|(_, pinned)| *pinned) {
            continue;
        }
        let durable = &sh.files[*f].durable;
        let entries = match shapes {
            Shapes::Classic => classic(durable, &ms, &mut rng),
            Shapes::Shaped => {
                let mut v = classic(durable, &ms, &mut rng);
                v.extend(shaped(durable, &ms));
                v
            }
            Shapes::Complement(t) if &t.key == key => complement(durable, &ms, t),
            Shapes::Complement(_) => continue,
        };
        for (label, bytes, tear) in entries {
            for (bl, base) in &bases {
                let mut d = base.clone();
                d.blobs.insert(key.clone(), bytes.clone());
                out.push(Crash {
                    label: format!("{} {}: {label}; {bl}", key.0, show_name(&key.1)),
                    disk: d,
                    tear: tear.as_ref().map(|landed| Tear {
                        key: key.clone(),
                        landed: landed.clone(),
                    }),
                });
            }
        }
    }
    out
}

/// A blob name as text when it is printable, else as hex.
pub(crate) fn show_name(n: &[u8]) -> String {
    match std::str::from_utf8(n) {
        Ok(s) if s.chars().all(|c| c.is_ascii_graphic()) => s.to_string(),
        _ => crate::hex(n),
    }
}
