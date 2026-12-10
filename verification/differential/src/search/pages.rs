//! The page format of the paged writer, cut from `runtime/src/utils/buffer/paged/mod.rs` by
//! `build.rs`: which slot of a physical page's CRC record validates the page.

/// The production items of the page format.
#[allow(dead_code, unused_imports, clippy::all)]
mod cut {
    use commonware_codec::{
        Buf, Copying, EncodeFixed, FixedSize, Read as CodecRead, ReadExt, Write,
    };
    use commonware_cryptography::{Crc32, crc32};
    use commonware_runtime::{Buf as RawBuf, BufMut, Error, IoBuf, IoBufMut};
    use std::num::NonZeroU16;
    use tracing::{debug, error};

    include!(concat!(env!("OUT_DIR"), "/paged.rs"));

    /// The bytes of a CRC record.
    pub(crate) const RECORD: u64 = CHECKSUM_SIZE;

    const fn index(s: Slot) -> u8 {
        match s {
            Slot::First => 0,
            Slot::Second => 1,
        }
    }

    /// Each slot of a physical page whose length and CRC match the page's bytes, with its index,
    /// length and CRC.
    pub(crate) fn valid_slots(page: &[u8]) -> Vec<(u8, u16, u32)> {
        if (page.len() as u64) < CHECKSUM_SIZE {
            return Vec::new();
        }
        let start = page.len() - CHECKSUM_SIZE as usize;
        let Ok(record) = Checksum::read(&mut Copying(&page[start..])) else {
            return Vec::new();
        };
        [Slot::First, Slot::Second]
            .into_iter()
            .filter_map(|s| record.validate_slot(s, page, start))
            .map(|c| (index(c.slot), c.len, c.crc))
            .collect()
    }

    /// The slot a reader of the page takes, with its index, length and CRC: None when the page
    /// fails validation.
    pub(crate) fn validated(page: &[u8]) -> Option<(u8, u16, u32)> {
        Checksum::validate_page(page).map(|c| (index(c.slot), c.len, c.crc))
    }

    /// A physical page of logical size `ps` holding `data`, zero padded, its first slot the
    /// checksum of `data`.
    #[cfg(test)]
    pub(crate) fn page(data: &[u8], ps: usize) -> Vec<u8> {
        let mut out = data.to_vec();
        out.resize(ps, 0);
        let len = u16::try_from(data.len()).expect("page length");
        out.extend_from_slice(&Checksum::new(len, Crc32::checksum(data)).to_bytes());
        out
    }
}

#[cfg(test)]
pub(crate) use cut::page;
pub(crate) use cut::{RECORD, valid_slots, validated};
