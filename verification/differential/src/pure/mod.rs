//! Production functions compiled into the test crate, and the cases that compare them with
//! their extracted Lean definitions.
//!
//! `build.rs` copies the private items out of the production files unchanged. The modules here
//! give them the names they import, so they compile as they do in their own crates.

mod barrier;
mod cases;
mod codec;
mod conv;
mod draw;
pub(crate) mod errors;
mod forward;
mod iob;
mod raw;
mod tip;

pub use cases::write_cases;
pub use forward::write_forward_cases;
pub use raw::write_raw_cases;

/// The tokens of a journal result whose value is a `u64`.
fn res_u64(r: Result<u64, commonware_storage::journal::Error>) -> String {
    match r {
        Ok(v) => format!("ok {v}"),
        Err(e) => format!("err {}", errors::journal(&e)),
    }
}

/// `runtime/src/utils/buffer/paged/mod.rs`: page arithmetic and the CRC record.
#[allow(dead_code, unused_imports, clippy::all)]
mod paged {
    use commonware_codec::{
        Buf, Copying, EncodeFixed, FixedSize, Read as CodecRead, ReadExt, Write,
    };
    use commonware_cryptography::{Crc32, crc32};
    use commonware_runtime::{Buf as RawBuf, BufMut, Error, IoBuf, IoBufMut};
    use std::num::NonZeroU16;
    use tracing::{debug, error};

    include!(concat!(env!("OUT_DIR"), "/paged.rs"));

    /// The slot with index 0 or 1.
    const fn slot_of(i: u8) -> Slot {
        if i == 0 { Slot::First } else { Slot::Second }
    }

    /// The index of a slot.
    const fn slot_index(s: Slot) -> u8 {
        match s {
            Slot::First => 0,
            Slot::Second => 1,
        }
    }

    /// A CRC record from its four fields.
    const fn record(r: (u16, u32, u16, u32)) -> Checksum {
        Checksum {
            len1: r.0,
            crc1: r.1,
            len2: r.2,
            crc2: r.3,
        }
    }

    /// The tokens of an optional active checksum.
    fn active(a: Option<ActiveChecksum>) -> String {
        a.map_or("none".into(), |a| {
            format!("some {} {} {}", slot_index(a.slot), a.len, a.crc)
        })
    }

    pub(super) fn page_size_(x: u32) -> String {
        format!("ok {}", page_size(x).get())
    }

    pub(super) fn physical_page_(page: u64, size: u64) -> String {
        match physical_page(page, size) {
            Ok((start, len)) => format!("ok {start} {len}"),
            Err(e) => format!("err {}", super::errors::runtime(&e)),
        }
    }

    pub(super) fn slot_offset(i: u8) -> String {
        format!("ok {}", slot_of(i).offset())
    }

    pub(super) fn slot_other(i: u8) -> String {
        format!("ok {}", slot_index(slot_of(i).other()))
    }

    pub(super) fn active_new(i: u8, len: u16, crc: u32) -> String {
        active(Some(ActiveChecksum::new(slot_of(i), len, crc)))
    }

    pub(super) fn record_new(len: u16, crc: u32) -> String {
        let c = Checksum::new(len, crc);
        format!("ok {} {} {} {}", c.len1, c.crc1, c.len2, c.crc2)
    }

    pub(super) fn authoritative(r: (u16, u32, u16, u32)) -> String {
        format!("ok {}", slot_index(record(r).authoritative()))
    }

    pub(super) fn get_slot(r: (u16, u32, u16, u32), i: u8) -> String {
        let (len, crc) = record(r).get_slot(slot_of(i));
        format!("ok {len} {crc}")
    }

    pub(super) fn to_bytes(r: (u16, u32, u16, u32)) -> String {
        format!("ok {}", crate::hex(&record(r).to_bytes()))
    }

    pub(super) fn slot_bytes(len: u16, crc: u32) -> String {
        format!("ok {}", crate::hex(&Checksum::slot_bytes(len, crc)))
    }

    pub(super) fn slot_len_bytes(len: u16) -> String {
        format!("ok {}", crate::hex(&Checksum::slot_len_bytes(len)))
    }

    /// `Write::write` into a zeroed slice of `n` bytes.
    pub(super) fn write(r: (u16, u32, u16, u32), n: usize) -> String {
        let mut bytes = vec![0u8; n];
        let mut buf = bytes.as_mut_slice();
        record(r).write(&mut buf);
        format!("ok {}", crate::hex(&bytes))
    }

    /// `Read::read_cfg` from the given bytes, with the number of bytes left.
    pub(super) fn read(bytes: &[u8]) -> String {
        let mut buf = Copying(bytes);
        match Checksum::read(&mut buf) {
            Ok(c) => format!(
                "ok {} {} {} {} {}",
                c.len1,
                c.crc1,
                c.len2,
                c.crc2,
                RawBuf::remaining(&buf)
            ),
            Err(e) => format!("err {}", super::errors::codec(&e)),
        }
    }

    pub(super) fn validate_slot(
        r: (u16, u32, u16, u32),
        i: u8,
        buf: &[u8],
        start: usize,
    ) -> String {
        active(record(r).validate_slot(slot_of(i), buf, start))
    }

    pub(super) fn other_slot_is_inert(buf: &[u8], i: u8, len: u16, crc: u32) -> String {
        let a = ActiveChecksum::new(slot_of(i), len, crc);
        format!("ok {}", Checksum::other_slot_is_inert(buf, &a))
    }

    pub(super) fn validate_page(buf: &[u8]) -> String {
        active(Checksum::validate_page(buf))
    }

    pub(super) fn crc(bytes: &[u8]) -> String {
        format!("ok {}", Crc32::checksum(bytes))
    }

    /// `validate_physical_page` of a buffer holding the bytes: the logical bytes and the
    /// validated checksum, or the error.
    pub(super) fn validate_physical_page_(bytes: &[u8]) -> String {
        let mut page = IoBufMut::with_capacity(bytes.len());
        page.put_slice(bytes);
        match validate_physical_page(page) {
            Ok((buf, a)) => format!(
                "ok {} {} {} {}",
                crate::hex(buf.as_ref()),
                slot_index(a.slot),
                a.len,
                a.crc
            ),
            Err(e) => format!("err {}", super::errors::runtime(&e)),
        }
    }
}

/// `storage/src/journal/contiguous/mod.rs` and `fixed.rs`: position arithmetic and the
/// pruning boundary recovered on open.
#[allow(dead_code, unused_imports, clippy::all)]
pub(super) mod view {
    //! The tail and cursor of `runtime/src/utils/buffer/paged/view.rs` and its
    //! `View::copy_tail_overlap`, cut by build.rs. `Buffer` and `View` stand in for the
    //! types those items name: a buffer of chunks and the two tail fields of a view.

    use crate::hex;
    use bytes::buf::UninitSlice;
    use std::panic::{self, AssertUnwindSafe};

    pub(super) struct Buffer {
        prefix: Vec<Vec<u8>>,
        tail: Vec<u8>,
    }

    impl Buffer {
        const fn parts(&self) -> (&Vec<Vec<u8>>, &[u8]) {
            (&self.prefix, self.tail.as_slice())
        }

        fn len(&self) -> usize {
            self.prefix.iter().map(Vec::len).sum::<usize>() + self.tail.len()
        }
    }

    pub(super) struct View<'a> {
        tail_offset: u64,
        tail: Tail<'a>,
    }

    include!(concat!(env!("OUT_DIR"), "/view.rs"));
    include!(concat!(env!("OUT_DIR"), "/view_overlap.rs"));

    /// `Cursor::copy_into` from `position` over the chunks, into a destination of `len`
    /// bytes 0xee: the destination and the cursor position after it, or `panic`.
    pub(super) fn cursor_copy_into(
        chunks: &[Vec<u8>],
        position: usize,
        offset: usize,
        len: usize,
    ) -> String {
        let mut dst = vec![0xee; len];
        let mut cursor = Cursor {
            chunks: chunks.iter().map(Vec::as_slice),
            chunk: &[],
            position,
        };
        match panic::catch_unwind(AssertUnwindSafe(|| {
            cursor.copy_into(offset, UninitSlice::new(&mut dst))
        })) {
            Ok(()) => format!("ok {} {}", hex(&dst), cursor.position),
            Err(_) => "panic".into(),
        }
    }

    /// `View::copy_tail_overlap` over a sealed tail at `tail_offset`, into a buffer of `len`
    /// bytes 0xee: the prefix length and the buffer, or `panic`.
    pub(super) fn copy_tail_overlap(
        tail_offset: u64,
        tail: &[u8],
        offset: u64,
        len: usize,
    ) -> String {
        let mut buf = vec![0xee; len];
        let view = View {
            tail_offset,
            tail: Tail::Sealed(tail),
        };
        match panic::catch_unwind(AssertUnwindSafe(|| {
            view.copy_tail_overlap(UninitSlice::new(&mut buf), offset)
        })) {
            Ok(prefix) => format!("ok {prefix} {}", hex(&buf)),
            Err(_) => "panic".into(),
        }
    }
}

/// `runtime/src/utils/buffer/paged/read.rs`: the replay buffer and its `bytes::Buf` impl, cut
/// by build.rs.
#[allow(dead_code, unused_imports, clippy::all)]
pub(super) mod replay {
    use crate::hex;
    use bytes::{BufMut, Bytes, BytesMut, TryGetError};
    use std::{
        collections::VecDeque,
        ops::Range,
        panic::{self, AssertUnwindSafe},
    };

    include!(concat!(env!("OUT_DIR"), "/replay.rs"));
    include!(concat!(env!("OUT_DIR"), "/replay_buf.rs"));

    /// A replay buffer over `bufs`, each its bytes, page count and last page length, at
    /// `current_page` and `offset_in_page` with `remaining` bytes, then `try_copy_to_slice`
    /// into `len` bytes 0xee: the destination and the state after, the error, or `panic`.
    pub(super) fn try_copy_to_slice(
        physical_page_size: usize,
        page_size: usize,
        bufs: &[(Vec<u8>, usize, usize)],
        current_page: usize,
        offset_in_page: usize,
        remaining: usize,
        len: usize,
    ) -> String {
        let buffers = bufs
            .iter()
            .map(|(b, num_pages, last_page_len)| BufferState {
                buffer: Bytes::from(b.clone()),
                num_pages: *num_pages,
                last_page_len: *last_page_len,
            })
            .collect();
        let mut r = ReplayBuf {
            physical_page_size,
            page_size,
            buffers,
            current_page,
            offset_in_page,
            remaining,
        };
        let mut dst = vec![0xee; len];
        match panic::catch_unwind(AssertUnwindSafe(|| {
            bytes::Buf::try_copy_to_slice(&mut r, &mut dst)
        })) {
            Ok(Ok(())) => format!(
                "ok {} {} {} {} {}",
                hex(&dst),
                r.buffers.len(),
                r.current_page,
                r.offset_in_page,
                r.remaining
            ),
            Ok(Err(e)) => format!("err {} {}", e.requested, e.available),
            Err(_) => "panic".into(),
        }
    }
    /// One operation of a push script: push a buffer of the given bytes, page count and last
    /// page length with a logical byte count, set the offset in the current page, or clear.
    pub(super) enum PushOp {
        Push(Vec<u8>, usize, usize, usize),
        Offset(usize),
        Clear,
    }

    /// `ReplayBuf::new`, then the operations, then `Buf::remaining`: the state after each
    /// operation, or `panic`.
    pub(super) fn push_script(
        physical_page_size: usize,
        page_size: usize,
        ops: &[PushOp],
    ) -> String {
        let mut r = ReplayBuf::new(physical_page_size, page_size);
        let mut out = String::from("ok");
        for op in ops {
            let done = panic::catch_unwind(AssertUnwindSafe(|| match op {
                PushOp::Push(b, n, l, logical) => r.push(
                    BufferState {
                        buffer: Bytes::from(b.clone()),
                        num_pages: *n,
                        last_page_len: *l,
                    },
                    *logical,
                ),
                PushOp::Offset(o) => r.offset_in_page = *o,
                PushOp::Clear => r.clear(),
            }));
            if done.is_err() {
                return "panic".into();
            }
            out.push_str(&format!(
                " {} {} {} {}",
                r.buffers.len(),
                r.current_page,
                r.offset_in_page,
                r.remaining
            ));
        }
        out.push_str(&format!(" {}", bytes::Buf::remaining(&r)));
        out
    }
}

mod contiguous {
    use commonware_storage::journal::Error;

    include!(concat!(env!("OUT_DIR"), "/contiguous.rs"));

    pub(super) fn position_to_blob_(position: u64, items_per_blob: u64) -> String {
        format!("ok {}", position_to_blob(position, items_per_blob))
    }

    pub(super) fn blob_first_position_(blob: u64, items_per_blob: u64) -> String {
        super::res_u64(blob_first_position(blob, items_per_blob))
    }

    pub(super) mod fixed {
        use commonware_codec::FixedSize;
        use commonware_storage::journal::Error;
        use core::{marker::PhantomData, num::NonZeroUsize};
        use tracing::warn;

        include!(concat!(env!("OUT_DIR"), "/fixed.rs"));

        /// Stands in for the journal's `Inner`. The copied associated items use only `A::SIZE`.
        pub(crate) struct Inner<E, A>(PhantomData<(E, A)>);

        include!(concat!(env!("OUT_DIR"), "/inner.rs"));

        pub(crate) fn first_in_blob_(boundary: u64, blob: u64, items_per_blob: u64) -> String {
            super::super::res_u64(first_in_blob(boundary, blob, items_per_blob))
        }

        /// `Inner::items_to_bytes` for items of `A`.
        pub(crate) fn items_to_bytes<A: FixedSize>(items: u64) -> String {
            super::super::res_u64(Inner::<(), A>::items_to_bytes(items))
        }

        /// `Inner::recover_pruning_boundary`, which does not depend on the type parameters.
        pub(crate) fn recover_pruning_boundary(
            hint: Option<u64>,
            oldest: Option<u64>,
            items_per_blob: u64,
        ) -> String {
            super::super::res_u64(Inner::<(), u64>::recover_pruning_boundary(
                hint,
                oldest,
                items_per_blob,
            ))
        }

        /// `Inner::CHUNK_SIZE_U64` for items of `A`.
        pub(crate) const fn chunk_size<A: FixedSize>() -> u64 {
            Inner::<(), A>::CHUNK_SIZE_U64
        }
    }
}
