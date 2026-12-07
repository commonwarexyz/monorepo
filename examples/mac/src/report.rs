//! Per-block validator reports, settlement status, and fast-path decisions.

use bytes::{Buf as _, BufMut};
use commonware_codec::{Buf, EncodeSize, Error, MaxEncodeSize, Read, Write, varint::UInt};
use commonware_utils::{Faults, N5f1};

/// A validator's yes/no verdict on each transaction of a block.
///
/// ```text
/// header = (len << 1) | form_bit      (varint u64)
///   form_bit == 0 : Rejected(len delta-coded u32 gaps)   empty report is 1 byte [0x00]
///   form_bit == 1 : Bitmap(len bits, MSB-first, zero-padded to byte boundary)
/// ```
///
/// [`Report::new`] picks the shorter encoding. Decoders bound entries by
/// [`Report::MAX_ENTRIES`] and reject any encoding longer than [`Report::MAX_ENCODE_SIZE`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Report(Form);

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Form {
    /// Rejected transaction positions in strictly increasing order.
    Rejected(Vec<u32>),
    /// Bit `j` (MSB-first) is 1 iff transaction `j` is approved. Trailing bits are zero.
    Bitmap { len: usize, bits: Vec<u8> },
}

impl Report {
    /// Maximum number of transactions in one block that a report can cover.
    ///
    /// Chosen so each consensus round amortizes fixed per-view latency at high throughput while
    /// keeping single-block p2p messages, per-validator columns, shard rings, and retention
    /// windows within bounded validator memory at `n = 50`.
    ///
    /// This single cap bounds report, block, column, and p2p message sizes (binary MiB = 2^20 B):
    /// - Worst-case [`Report`]: `3 + 262_144 / 8 = 32,771` bytes (32.00 KiB).
    /// - At `n = 50` and the cap: worst-case transaction payload is `24.75 MiB` (25,952,256 B),
    ///   each notarization is `1.72 MiB` (1,804,150 B), the largest compact [`crate::types::Block`]
    ///   is `26.47 MiB` (27,758,509 B), and the largest p2p message is a marshal backfill response
    ///   carrying a block plus two notarizations at `28.19 MiB` (29,562,677 B).
    /// - Typical compact block with 4,000 active senders: ~10 MiB (~40 B/tx).
    /// - In-memory footprint per in-flight block: `22.00 MiB` (23,068,672 B) for the transaction
    ///   vector. The coded path also retains 16 commitment records and 16 buffered shards per peer
    ///   (`1.56 MiB` max shard data at `k = 17`, `24.92 MiB` per peer, `1.19 GiB` across 49 peers)
    ///   in `shards::Engine`, 8 proposed blocks of pre-encoded columns in
    ///   [`crate::application::BuiltColumns`] (`287.52 MiB` at 23-bit tags, `312.52 MiB` at 25-bit
    ///   tags), and 16 blocks of transaction digests in [`crate::application::BlockDigests`]
    ///   (`8.00 MiB` per block, `128.00 MiB` total).
    pub const MAX_ENTRIES: usize = 262_144;

    /// Clamps a configured per-block transaction limit to [`Self::MAX_ENTRIES`].
    pub const fn clamp_entries(max_transactions: usize) -> usize {
        if max_transactions > Self::MAX_ENTRIES {
            Self::MAX_ENTRIES
        } else {
            max_transactions
        }
    }

    /// Returns the empty report (approves every transaction).
    pub const fn empty() -> Self {
        Self(Form::Rejected(Vec::new()))
    }

    /// Returns whether this report is [`Report::empty`].
    pub const fn is_empty(&self) -> bool {
        matches!(&self.0, Form::Rejected(rejected) if rejected.is_empty())
    }

    /// Encodes `verdicts` (`true` for yes, `false` for no) in the shorter of the two forms.
    ///
    /// # Panics
    ///
    /// Panics if `verdicts.len() > Self::MAX_ENTRIES`.
    pub fn new(verdicts: &[bool]) -> Self {
        assert!(verdicts.len() <= Self::MAX_ENTRIES, "too many entries");
        let rejected = Self(Form::Rejected(
            verdicts
                .iter()
                .enumerate()
                .filter(|(_, approved)| !**approved)
                .map(|(position, _)| position as u32)
                .collect(),
        ));
        let bitmap_size =
            UInt(((verdicts.len() as u64) << 1) | 1).encode_size() + verdicts.len().div_ceil(8);
        if rejected.encode_size() <= bitmap_size {
            return rejected;
        }

        let mut bits = vec![0u8; verdicts.len().div_ceil(8)];
        for (position, _) in verdicts
            .iter()
            .enumerate()
            .filter(|(_, approved)| **approved)
        {
            bits[position / 8] |= 0x80 >> (position % 8);
        }
        Self(Form::Bitmap {
            len: verdicts.len(),
            bits,
        })
    }

    /// Expands this report for a block with `entries` transactions.
    ///
    /// Returns `None` if the report does not fit (bitmap length differs from `entries`, or a
    /// rejected position is `>= entries`). Callers treat `None` as all-no.
    pub fn verdicts(&self, entries: usize) -> Option<Vec<bool>> {
        match &self.0 {
            Form::Rejected(rejected) => {
                if rejected
                    .last()
                    .is_some_and(|last| *last as usize >= entries)
                {
                    return None;
                }
                let mut verdicts = vec![true; entries];
                for &position in rejected {
                    verdicts[position as usize] = false;
                }
                Some(verdicts)
            }
            Form::Bitmap { len, bits } => (*len == entries).then(|| {
                (0..entries)
                    .map(|position| bits[position / 8] & (0x80 >> (position % 8)) != 0)
                    .collect()
            }),
        }
    }
}

impl Write for Report {
    fn write(&self, buf: &mut impl BufMut) {
        match &self.0 {
            Form::Rejected(rejected) => {
                UInt((rejected.len() as u64) << 1).write(buf);
                let mut next = 0u32;
                for &position in rejected {
                    UInt(position - next).write(buf);
                    next = position + 1;
                }
            }
            Form::Bitmap { len, bits } => {
                UInt(((*len as u64) << 1) | 1).write(buf);
                buf.put_slice(bits);
            }
        }
    }
}

impl EncodeSize for Report {
    fn encode_size(&self) -> usize {
        match &self.0 {
            Form::Rejected(rejected) => {
                let mut size = UInt((rejected.len() as u64) << 1).encode_size();
                let mut next = 0u32;
                for &position in rejected {
                    size += UInt(position - next).encode_size();
                    next = position + 1;
                }
                size
            }
            Form::Bitmap { len, bits } => UInt(((*len as u64) << 1) | 1).encode_size() + bits.len(),
        }
    }
}

const fn varint_u64_len(mut v: u64) -> usize {
    let mut len = 1usize;
    while v >= 0x80 {
        v >>= 7;
        len += 1;
    }
    len
}

impl MaxEncodeSize for Report {
    // Largest bitmap encoding: varint header for (MAX_ENTRIES << 1) | 1 plus
    // MAX_ENTRIES.div_ceil(8) bitmap bytes.
    const MAX_ENCODE_SIZE: usize =
        varint_u64_len(((Self::MAX_ENTRIES as u64) << 1) | 1) + Self::MAX_ENTRIES.div_ceil(8);
}

impl Read for Report {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, Error> {
        let start = buf.remaining();
        let header = UInt::<u64>::read_cfg(buf, &())?.0;
        let len = usize::try_from(header >> 1)
            .ok()
            .filter(|len| *len <= Self::MAX_ENTRIES)
            .ok_or(Error::Invalid("Report", "too many entries"))?;

        if header & 1 == 0 {
            // Each delta varint takes at least 1 byte, so reject oversized counts before allocating.
            let consumed = start - buf.remaining();
            if len > Self::MAX_ENCODE_SIZE.saturating_sub(consumed) {
                return Err(Error::Invalid(
                    "Report",
                    "rejected encoding exceeds max size",
                ));
            }
            let mut rejected = Vec::with_capacity(len.min(buf.remaining()));
            let mut next = 0u64;
            for _ in 0..len {
                let gap = UInt::<u32>::read_cfg(buf, &())?.0;
                if start - buf.remaining() > Self::MAX_ENCODE_SIZE {
                    return Err(Error::Invalid(
                        "Report",
                        "rejected encoding exceeds max size",
                    ));
                }
                let position = next + u64::from(gap);
                if position >= Self::MAX_ENTRIES as u64 {
                    return Err(Error::Invalid("Report", "position out of range"));
                }
                rejected.push(position as u32);
                next = position + 1;
            }
            return Ok(Self(Form::Rejected(rejected)));
        }

        let bytes = len.div_ceil(8);
        if buf.remaining() < bytes {
            return Err(Error::EndOfBuffer);
        }
        let mut bits = vec![0u8; bytes];
        buf.copy_to_slice(&mut bits);
        if len % 8 != 0 && bits[bytes - 1] & (0xffu8 >> (len % 8)) != 0 {
            return Err(Error::Invalid("Report", "non-zero padding"));
        }
        Ok(Self(Form::Bitmap { len, bits }))
    }
}

enum StatusAccum {
    AllYes,
    Uniform(bool),
    PerEntry {
        base_yes: i128,
        threshold: i128,
        adjustments: Vec<i64>,
    },
}

fn accumulate_status<'a>(
    reports: impl IntoIterator<Item = &'a Report>,
    n: u32,
    entries: usize,
) -> StatusAccum {
    let threshold = 2 * u64::from(N5f1::max_faults(n)) + 1;
    let mut base_yes = 0u64;
    let mut empty_yes = 0u64;
    let mut adjustments: Option<Vec<i64>> = None;

    for report in reports {
        match &report.0 {
            Form::Rejected(rejected) if rejected.is_empty() => {
                base_yes += 1;
                empty_yes += 1;
                if empty_yes >= threshold {
                    return StatusAccum::AllYes;
                }
            }
            Form::Rejected(rejected) => {
                if rejected
                    .last()
                    .is_some_and(|last| *last as usize >= entries)
                {
                    continue;
                }
                base_yes += 1;
                let adj = adjustments.get_or_insert_with(|| vec![0i64; entries]);
                for &position in rejected {
                    adj[position as usize] -= 1;
                }
            }
            Form::Bitmap { len, bits } => {
                if *len != entries {
                    continue;
                }
                let adj = adjustments.get_or_insert_with(|| vec![0i64; entries]);
                for (position, slot) in adj.iter_mut().enumerate() {
                    *slot += i64::from(bits[position / 8] & (0x80 >> (position % 8)) != 0);
                }
            }
        }
    }

    adjustments.map_or(StatusAccum::Uniform(base_yes >= threshold), |adjustments| {
        StatusAccum::PerEntry {
            base_yes: i128::from(base_yes),
            threshold: i128::from(threshold),
            adjustments,
        }
    })
}

/// Computes the settlement status of each entry from a block's notarization reports.
///
/// Entry `j` is `true` iff at least `2f + 1` reports say yes, where `f = N5f1::max_faults(n)`.
/// A report that does not fit `entries` counts as all-no.
///
/// # Panics
///
/// Panics if `n == 0`.
pub fn status<'a>(
    reports: impl IntoIterator<Item = &'a Report>,
    n: u32,
    entries: usize,
) -> Vec<bool> {
    match accumulate_status(reports, n, entries) {
        StatusAccum::AllYes => vec![true; entries],
        StatusAccum::Uniform(ok) => vec![ok; entries],
        StatusAccum::PerEntry {
            base_yes,
            threshold,
            adjustments,
        } => adjustments
            .into_iter()
            .map(|delta| base_yes + i128::from(delta) >= threshold)
            .collect(),
    }
}

/// Returns `true` iff every entry in `0..entries` reaches `2f + 1` yes under [`status`].
pub(crate) fn all_yes<'a>(
    reports: impl IntoIterator<Item = &'a Report>,
    n: u32,
    entries: usize,
) -> bool {
    if entries == 0 {
        return true;
    }
    match accumulate_status(reports, n, entries) {
        StatusAccum::AllYes => true,
        StatusAccum::Uniform(ok) => ok,
        StatusAccum::PerEntry {
            base_yes,
            threshold,
            adjustments,
        } => adjustments
            .into_iter()
            .all(|delta| base_yes + i128::from(delta) >= threshold),
    }
}

/// Computes the fast-path decision from reports of distinct signers for a block.
///
/// Returns `Some(decision)` iff every entry has at least `n - f` agreeing reports (all yes or
/// all no), where `n - f = N5f1::quorum(n)`. A report that does not fit `entries` counts as
/// all-no.
///
/// # Panics
///
/// Panics if `n == 0` or if more than `n` reports are supplied (signers must be distinct).
pub fn fast_path<'a>(
    reports: impl IntoIterator<Item = &'a Report>,
    n: u32,
    entries: usize,
) -> Option<Vec<bool>> {
    let quorum = N5f1::quorum(n);
    let mut total = 0u32;
    let mut yes = vec![0u32; entries];
    for report in reports {
        total = total.checked_add(1).expect("report count overflow");
        assert!(total <= n, "distinct signer reports cannot exceed n");
        if let Some(verdicts) = report.verdicts(entries) {
            for (count, approved) in yes.iter_mut().zip(verdicts) {
                *count += u32::from(approved);
            }
        }
    }
    let mut decision = Vec::with_capacity(entries);
    for count in yes {
        if count >= quorum {
            decision.push(true);
        } else if total - count >= quorum {
            decision.push(false);
        } else {
            return None;
        }
    }
    Some(decision)
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{Copying, DecodeExt, Encode};
    use commonware_utils::test_rng;
    use rand::{RngExt as _, seq::SliceRandom as _};

    fn assert_roundtrip(report: &Report) {
        let encoded = report.encode();
        assert_eq!(encoded.len(), report.encode_size());
        assert!(encoded.len() <= Report::MAX_ENCODE_SIZE);
        let decoded = Report::decode(encoded.clone()).unwrap();
        assert_eq!(&decoded, report);
        assert_eq!(decoded.encode(), encoded);
    }

    #[test]
    fn report_encodings_and_bounds() {
        // MAX_ENCODE_SIZE matches the largest bitmap encoding exactly.
        let max_bitmap_header = UInt(((Report::MAX_ENTRIES as u64) << 1) | 1).encode_size();
        assert_eq!(
            Report::MAX_ENCODE_SIZE,
            max_bitmap_header + Report::MAX_ENTRIES.div_ceil(8)
        );

        // Empty and all-yes reports use the 1-byte rejected form.
        let empty = Report::empty();
        assert!(empty.is_empty());
        assert_eq!(empty.encode().as_ref(), &[0]);
        assert_eq!(Report::new(&[]), empty);
        assert_eq!(Report::new(&[true; 100]), empty);
        assert_eq!(Report::new(&[true; Report::MAX_ENTRIES]), empty);
        assert_roundtrip(&empty);

        // Few rejections choose the shorter rejected-positions form.
        let mut sparse = vec![true; 1000];
        for pos in [0, 1, 250, 999] {
            sparse[pos] = false;
        }
        let report = Report::new(&sparse);
        assert!(matches!(&report.0, Form::Rejected(r) if r == &[0, 1, 250, 999]));
        assert!(report.encode_size() < 2 + 1000usize.div_ceil(8));
        assert_eq!(report.verdicts(1000), Some(sparse));
        assert_roundtrip(&report);

        // Many rejections choose the shorter bitmap form.
        let dense: Vec<bool> = (0..1001).map(|i| i % 3 == 0).collect();
        let report = Report::new(&dense);
        assert!(matches!(&report.0, Form::Bitmap { len: 1001, .. }));
        assert_eq!(report.verdicts(1001), Some(dense));
        assert_roundtrip(&report);

        // Worst-case size at MAX_ENTRIES hits MAX_ENCODE_SIZE exactly and never exceeds it.
        let all_no = Report::new(&[false; Report::MAX_ENTRIES]);
        assert_eq!(all_no.encode().len(), Report::MAX_ENCODE_SIZE);
        assert_roundtrip(&all_no);

        // Randomized sizes up to MAX_ENTRIES always fit MAX_ENCODE_SIZE and choose the shorter form.
        let mut rng = test_rng();
        for len in [1, 7, 8, 9, 64, 513, 2048, Report::MAX_ENTRIES] {
            for p_reject in [0.0, 0.01, 0.1, 0.5, 1.0] {
                let verdicts: Vec<bool> =
                    (0..len).map(|_| rng.random::<f64>() >= p_reject).collect();
                let report = Report::new(&verdicts);
                assert_roundtrip(&report);
                assert_eq!(report.verdicts(len), Some(verdicts));
            }
        }
    }

    #[test]
    fn report_decode_rejects_malformed_and_preserves_canonical_bytes() {
        // Oversized rejected-positions encoding (> MAX_ENCODE_SIZE bytes) is refused.
        let mut oversized = Vec::new();
        let count = Report::MAX_ENCODE_SIZE;
        UInt((count as u64) << 1).write(&mut oversized);
        oversized.resize(oversized.len() + count, 0u8);
        assert!(Report::decode(Copying(&oversized)).is_err());

        // Rejected-positions encoding whose count and final position are in range,
        // but multi-byte gaps push total size to MAX_ENCODE_SIZE + 1.
        let n_gaps = Report::MAX_ENCODE_SIZE - 200;
        let mut wide_over = Vec::new();
        UInt((n_gaps as u64) << 1).write(&mut wide_over);
        let two_byte_over = Report::MAX_ENCODE_SIZE + 1 - wide_over.len() - n_gaps;
        let one_byte_over = n_gaps - two_byte_over;
        for _ in 0..one_byte_over {
            UInt(0u32).write(&mut wide_over);
        }
        for _ in 0..two_byte_over {
            UInt(128u32).write(&mut wide_over);
        }
        assert_eq!(wide_over.len(), Report::MAX_ENCODE_SIZE + 1);
        assert!(Report::decode(Copying(&wide_over)).is_err());

        // One fewer 2-byte gap lands at exactly MAX_ENCODE_SIZE and round trips.
        let mut wide_exact = Vec::new();
        UInt((n_gaps as u64) << 1).write(&mut wide_exact);
        for _ in 0..(one_byte_over + 1) {
            UInt(0u32).write(&mut wide_exact);
        }
        for _ in 0..(two_byte_over - 1) {
            UInt(128u32).write(&mut wide_exact);
        }
        assert_eq!(wide_exact.len(), Report::MAX_ENCODE_SIZE);
        let decoded = Report::decode(Copying(&wide_exact)).unwrap();
        assert_eq!(decoded.encode().as_ref(), &wide_exact[..]);

        // More than MAX_ENTRIES in bitmap or rejected header is refused.
        let mut too_many_bitmap = Vec::new();
        UInt((((Report::MAX_ENTRIES + 1) as u64) << 1) | 1).write(&mut too_many_bitmap);
        too_many_bitmap.resize(
            too_many_bitmap.len() + (Report::MAX_ENTRIES + 1).div_ceil(8),
            0,
        );
        assert!(Report::decode(Copying(&too_many_bitmap)).is_err());

        // Rejected position >= MAX_ENTRIES is refused.
        let mut oob = Vec::new();
        UInt(1u64 << 1).write(&mut oob);
        UInt(Report::MAX_ENTRIES as u32).write(&mut oob);
        assert!(Report::decode(Copying(&oob)).is_err());

        // Non-zero bitmap padding is refused.
        let mut bad_pad = Vec::new();
        UInt((5u64 << 1) | 1).write(&mut bad_pad);
        bad_pad.push(0b1111_1001);
        assert!(Report::decode(Copying(&bad_pad)).is_err());

        // Every truncated prefix of both forms fails to decode.
        for sample in [
            Report::new(&[false, true, false, true, false]),
            Report::new(&[false; 32]),
        ] {
            let encoded = sample.encode();
            for cut in 0..encoded.len() {
                assert!(Report::decode(Copying(&encoded[..cut])).is_err());
            }
        }

        // Decode then encode is the identity on accepted inputs (including non-minimal valid forms).
        let mut empty_bitmap = Vec::new();
        UInt(1u64).write(&mut empty_bitmap);
        let decoded = Report::decode(Copying(&empty_bitmap)).unwrap();
        assert_eq!(decoded.encode().as_ref(), &empty_bitmap[..]);

        let mut single_bitmap = Vec::new();
        UInt((1u64 << 1) | 1).write(&mut single_bitmap);
        single_bitmap.push(0x80);
        let decoded = Report::decode(Copying(&single_bitmap)).unwrap();
        assert_eq!(decoded.encode().as_ref(), &single_bitmap[..]);
    }

    #[test]
    fn status_and_fast_path_thresholds_and_mismatched_reports() {
        for n in [6u32, 11, 16] {
            let f = N5f1::max_faults(n);
            let threshold = (2 * f + 1) as usize;
            let quorum = N5f1::quorum(n) as usize;
            let yes = Report::new(&[true, false]);
            let no = Report::new(&[false, false]);
            // A report with wrong bitmap length (3 != 2) counts as all-no.
            let wrong_bitmap = Report::new(&[false, false, false]);
            // A report rejecting position 2 (>= 2) counts as all-no.
            let oob_rejected = Report::new(&[true, true, false]);

            // Status: exactly 2f+1 approves, 2f rejects.
            let mut reps: Vec<&Report> = vec![&yes; threshold];
            reps.extend(vec![&no; quorum - threshold]);
            assert_eq!(status(reps, n, 2), vec![true, false]);

            let mut below: Vec<&Report> = vec![&yes; threshold - 1];
            below.push(&wrong_bitmap);
            below.push(&oob_rejected);
            assert_eq!(status(below, n, 2), vec![false, false]);

            // Fast path: n-f agreeing yes -> Some([true, false]), one below -> None.
            let all_yes_first: Vec<&Report> = vec![&yes; quorum];
            assert_eq!(fast_path(all_yes_first, n, 2), Some(vec![true, false]));

            let mut mixed_yes: Vec<&Report> = vec![&yes; quorum - 1];
            mixed_yes.push(&no);
            assert_eq!(fast_path(mixed_yes, n, 2), None);

            // Fast path no-side boundary: quorum - 1 no plus 1 yes must not decide.
            let mut mixed_no: Vec<&Report> = vec![&no; quorum - 1];
            mixed_no.push(&yes);
            assert_eq!(fast_path(mixed_no, n, 2), None);

            // Mismatched reports count as all-no in fast_path too.
            let mut mismatch_no: Vec<&Report> = vec![&no; quorum - 2];
            mismatch_no.push(&wrong_bitmap);
            mismatch_no.push(&oob_rejected);
            assert_eq!(fast_path(mismatch_no, n, 2), Some(vec![false, false]));
        }
    }

    #[test]
    fn lemma_6_fast_path_agrees_with_every_quorum_subset() {
        let mut rng = test_rng();
        for n in [6u32, 11, 16, 21] {
            let q = N5f1::quorum(n) as usize;
            let entries = 12usize;
            for _ in 0..40 {
                // Build n reports, sometimes forcing agreement on entries, sometimes random.
                let mut reports = Vec::with_capacity(n as usize);
                for _ in 0..n {
                    let verdicts: Vec<bool> = (0..entries).map(|_| rng.random::<bool>()).collect();
                    reports.push(Report::new(&verdicts));
                }
                // Force entry 0 to have >= n-f yes and entry 1 to have >= n-f no.
                let mut indices: Vec<usize> = (0..n as usize).collect();
                indices.shuffle(&mut rng);
                let mut yes_flags = vec![false; n as usize];
                for &idx in &indices[..q] {
                    yes_flags[idx] = true;
                }
                indices.shuffle(&mut rng);
                let mut no_flags = vec![false; n as usize];
                for &idx in &indices[..q] {
                    no_flags[idx] = true;
                }
                for i in 0..n as usize {
                    let mut v = reports[i].verdicts(entries).unwrap();
                    v[0] = yes_flags[i];
                    v[1] = !no_flags[i];
                    reports[i] = Report::new(&v);
                }

                // Count yes/no per entry across all n reports.
                let mut yes_counts = vec![0usize; entries];
                for r in &reports {
                    for (c, &v) in yes_counts.iter_mut().zip(&r.verdicts(entries).unwrap()) {
                        *c += usize::from(v);
                    }
                }

                let f = N5f1::max_faults(n) as usize;

                // Whenever >= n-f agree on entry j in V, even if f of those agreeing signers
                // equivocate to !expected in R alongside all signers outside the agreeing set,
                // R still decides expected under status.
                for j in 0..entries {
                    let agreed = if yes_counts[j] >= q {
                        Some(true)
                    } else if n as usize - yes_counts[j] >= q {
                        Some(false)
                    } else {
                        None
                    };
                    if let Some(expected) = agreed {
                        let mut agreeing = Vec::new();
                        let mut outside = Vec::new();
                        for (idx, r) in reports.iter().enumerate() {
                            if r.verdicts(entries).unwrap()[j] == expected {
                                agreeing.push(idx);
                            } else {
                                outside.push(idx);
                            }
                        }
                        let opp_report = Report::new(&vec![!expected; entries]);
                        // Build worst-case R: every outside signer (reporting !expected), f
                        // Byzantine equivocators from agreeing (reporting !expected), and enough
                        // remaining agreeing signers to reach quorum q.
                        let mut r_reports: Vec<Report> = Vec::with_capacity(q);
                        for _ in 0..outside.len() {
                            r_reports.push(opp_report.clone());
                        }
                        for _ in 0..f {
                            r_reports.push(opp_report.clone());
                        }
                        let honest_needed = q - outside.len() - f;
                        for &idx in &agreeing[f..f + honest_needed] {
                            r_reports.push(reports[idx].clone());
                        }
                        let st = status(r_reports.iter(), n, entries);
                        assert_eq!(
                            st[j], expected,
                            "Lemma 6 equivocation failed at n={n}, entry={j}"
                        );

                        // Also check random subsets of size q with f equivocators in R.
                        for _ in 0..8 {
                            agreeing.shuffle(&mut rng);
                            let equiv = &agreeing[..f];
                            let mut alt = reports.clone();
                            for &idx in equiv {
                                let mut v = alt[idx].verdicts(entries).unwrap();
                                v[j] = !expected;
                                alt[idx] = Report::new(&v);
                            }
                            indices.shuffle(&mut rng);
                            let subset: Vec<&Report> =
                                indices[..q].iter().map(|&idx| &alt[idx]).collect();
                            assert_eq!(status(subset, n, entries)[j], expected);
                        }
                    }
                }

                // If fast_path decides a set V (including when f signers in V equivocate in R),
                // every worst-case equivocated R of size q has status(R) == decided.
                if let Some(decided) = fast_path(reports.iter(), n, entries) {
                    let mut r_reports = Vec::with_capacity(q);
                    let opp: Vec<bool> = decided.iter().map(|&b| !b).collect();
                    let opp_report = Report::new(&opp);
                    for _ in 0..f {
                        r_reports.push(opp_report.clone());
                    }
                    for r in &reports[f..q] {
                        r_reports.push(r.clone());
                    }
                    assert_eq!(status(r_reports.iter(), n, entries), decided);
                }
            }
        }
    }

    #[test]
    fn status_fast_path_matches_verdicts_expansion_on_random_inputs() {
        fn reference_status<'a>(
            reports: impl IntoIterator<Item = &'a Report>,
            n: u32,
            entries: usize,
        ) -> Vec<bool> {
            let threshold = 2 * N5f1::max_faults(n) + 1;
            let mut approvals = vec![0u32; entries];
            for report in reports {
                let Some(verdicts) = report.verdicts(entries) else {
                    continue;
                };
                for (count, approved) in approvals.iter_mut().zip(verdicts) {
                    *count += u32::from(approved);
                }
            }
            approvals
                .into_iter()
                .map(|count| count >= threshold)
                .collect()
        }

        let mut rng = test_rng();
        for n in [6u32, 11, 50] {
            for entries in [0usize, 1, 7, 64, 257] {
                for _ in 0..25 {
                    let count = rng.random_range(0..=n as usize);
                    let mut reps = Vec::with_capacity(count);
                    for _ in 0..count {
                        let kind = rng.random_range(0..5u8);
                        let rep = match kind {
                            0 | 1 => Report::empty(),
                            2 => {
                                let v: Vec<bool> = (0..entries)
                                    .map(|_| rng.random_range(0..10u8) != 0)
                                    .collect();
                                Report::new(&v)
                            }
                            3 => {
                                let v: Vec<bool> = (0..entries).map(|_| rng.random()).collect();
                                Report::new(&v)
                            }
                            _ => {
                                // Mismatched length / out-of-range report.
                                let wrong_len = entries + rng.random_range(1..=4);
                                let mut v = vec![true; wrong_len];
                                v[wrong_len - 1] = false;
                                Report::new(&v)
                            }
                        };
                        reps.push(rep);
                    }
                    let expected = reference_status(reps.iter(), n, entries);
                    assert_eq!(
                        status(reps.iter(), n, entries),
                        expected,
                        "status mismatch for n={n}, entries={entries}"
                    );
                    assert_eq!(
                        all_yes(reps.iter(), n, entries),
                        expected.iter().all(|&ok| ok),
                        "all_yes mismatch for n={n}, entries={entries}"
                    );
                }
            }
        }

        // Large committee sizes near u32::MAX compute thresholds without u32 or i32 overflow.
        let empty = Report::empty();
        assert_eq!(status([&empty], u32::MAX, 4), vec![false; 4]);
        assert!(!all_yes([&empty], u32::MAX, 4));
        assert!(all_yes([&empty], u32::MAX, 0));
    }
}
