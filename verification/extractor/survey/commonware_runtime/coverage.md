<!-- Provenance: extractor 0.0.1, rustc 1.102.0-nightly (3ef0c22cd 2026-11-11), targets-survey.toml sip128 f7c4563b8cff3a606f1c21b392af3e23 -->
## commonware_runtime

### runtime/src/iobuf/buf.rs

extracted 53, opaque 0, erased 0, not selected 28, blocked 4

| line | function | status | detail |
| --- | --- | --- | --- |
| 65 | Debug::fmt | blocked | runtime/src/iobuf/buf.rs:66:9: 66:32: a value of type std::fmt::DebugStruct<'_, '_> keeps a mutable borrow, and no hand model says what it leaves in the borrowed place (an instance of Commonware.Std.Lends for core.fmt.builders.DebugStruct) |
| 72 | Clone::clone | extracted |  |
| 84 | Drop::drop | extracted |  |
| 108 | IoBuf::retain | extracted |  |
| 137 | IoBuf::promote | extracted |  |
| 150 | IoBuf::copy_from_slice | extracted |  |
| 155 | IoBuf::from_static | not selected |  |
| 169 | IoBuf::len | extracted |  |
| 175 | IoBuf::is_empty | extracted |  |
| 181 | IoBuf::as_ptr | not selected |  |
| 195 | IoBuf::slice | extracted |  |
| 228 | IoBuf::split_to | extracted |  |
| 265 | IoBuf::try_into_mut | extracted |  |
| 327 | AsRef_Slice::as_ref | extracted |  |
| 335 | Default::default | extracted |  |
| 345 | PartialEq_commonware_runtime_iobuf_buf_IoBuf::eq | not selected |  |
| 354 | PartialEq_Slice::eq | not selected |  |
| 361 | PartialEq_RefSlice::eq | not selected |  |
| 368 | PartialEq_Array::eq | not selected |  |
| 375 | PartialEq_RefArray::eq | not selected |  |
| 384 | Buf::take_owned | blocked | runtime/src/iobuf/buf.rs:385:9: 385:37: OwnedBytes::claim of iobuf::buf::IoBuf as T: the answer depends on a type parameter, and Lean has no type identity to decide it |
| 391 | OwnedBytes::from_bytes | not selected |  |
| 398 | Buf::remaining | extracted |  |
| 403 | Buf::chunk | extracted |  |
| 408 | Buf::advance | extracted |  |
| 421 | Buf::copy_to_slice | extracted |  |
| 428 | Buf::try_copy_to_slice | extracted |  |
| 453 | Buf::copy_to_bytes | extracted |  |
| 487 | From_alloc_vec_Vec::from | not selected |  |
| 499 | From_bytes_bytes_Bytes::from | not selected |  |
| 515 | From_bytes_bytes_mut_BytesMut::from | not selected |  |
| 523 | From_commonware_runtime_iobuf_buf_IoBufMut::from | not selected |  |
| 531 | From_RefArray::from | not selected |  |
| 539 | From_RefSlice::from | not selected |  |
| 548 | From_commonware_runtime_iobuf_buf_IoBuf::from | not selected |  |
| 562 | From_commonware_runtime_iobuf_buf_IoBuf::from | extracted |  |
| 596 | Write::write | not selected |  |
| 602 | Write::write_bufs | not selected |  |
| 610 | EncodeSize::encode_size | not selected |  |
| 615 | EncodeSize::encode_inline_size | not selected |  |
| 624 | Read::read_cfg | not selected |  |
| 687 | Debug::fmt | blocked | runtime/src/iobuf/buf.rs:688:9: 688:35: a value of type std::fmt::DebugStruct<'_, '_> keeps a mutable borrow, and no hand model says what it leaves in the borrowed place (an instance of Commonware.Std.Lends for core.fmt.builders.DebugStruct) |
| 697 | Drop::drop | extracted |  |
| 705 | Default::default | extracted |  |
| 719 | IoBufMut::with_capacity | extracted |  |
| 731 | IoBufMut::with_alignment | extracted |  |
| 744 | IoBufMut::try_with_alignment | extracted |  |
| 769 | IoBufMut::zeroed_with_alignment | extracted |  |
| 788 | IoBufMut::zeroed | extracted |  |
| 805 | IoBufMut::set_len | extracted |  |
| 816 | IoBufMut::len | extracted |  |
| 822 | IoBufMut::is_empty | extracted |  |
| 835 | IoBufMut::freeze | extracted |  |
| 857 | IoBufMut::capacity | extracted |  |
| 863 | IoBufMut::as_mut_ptr | extracted |  |
| 871 | IoBufMut::truncate | extracted |  |
| 877 | IoBufMut::clear | extracted |  |
| 884 | AsRef_Slice::as_ref | extracted |  |
| 896 | AsMut_Slice::as_mut | extracted |  |
| 908 | PartialEq_Slice::eq | not selected |  |
| 915 | PartialEq_RefSlice::eq | not selected |  |
| 922 | PartialEq_Array::eq | not selected |  |
| 929 | PartialEq_RefArray::eq | not selected |  |
| 940 | Buf::remaining | extracted |  |
| 945 | Buf::chunk | extracted |  |
| 950 | Buf::advance | extracted |  |
| 965 | Buf::copy_to_slice | extracted |  |
| 972 | Buf::try_copy_to_slice | extracted |  |
| 1000 | Buf::copy_to_bytes | extracted |  |
| 1020 | BufMut::remaining_mut | extracted |  |
| 1025 | BufMut::advance_mut | extracted |  |
| 1034 | BufMut::chunk_mut | extracted |  |
| 1044 | BufMut::put_slice | extracted |  |
| 1057 | BufMut::put_bytes | extracted |  |
| 1070 | BufMut::put | extracted |  |
| 1101 | From_RefSlice::from | extracted |  |
| 1110 | From_Array::from | not selected |  |
| 1117 | From_RefArray::from | not selected |  |
| 1129 | From_alloc_vec_Vec::from | not selected |  |
| 1150 | From_bytes_bytes_mut_BytesMut::from | blocked | runtime/src/iobuf/buf.rs:1151:24: 1151:40: no row for BytesMut method capacity: BytesMut is modelled by its bytes and capacity for with_capacity, extend_from_slice and freeze only |
| 1168 | From_bytes_bytes_Bytes::from | not selected |  |
| 1176 | From_commonware_runtime_iobuf_buf_IoBuf::from | extracted |  |
| 1190 | buf::panic_split_to | extracted |  |
| 1198 | buf::panic_try_get | extracted |  |
| 1206 | buf::resolve_range | extracted |  |

### runtime/src/iobuf/bufs.rs

extracted 38, opaque 0, erased 0, not selected 34, blocked 17

| line | function | status | detail |
| --- | --- | --- | --- |
| 17 | Debug::fmt | blocked | runtime/src/iobuf/buf.rs:66:9: 66:32: a value of type std::fmt::DebugStruct<'_, '_> keeps a mutable borrow, and no hand model says what it leaves in the borrowed place (an instance of Commonware.Std.Lends for core.fmt.builders.DebugStruct) |
| 28 | Debug::fmt | blocked | runtime/src/iobuf/buf.rs:66:9: 66:32: a value of type std::fmt::DebugStruct<'_, '_> keeps a mutable borrow, and no hand model says what it leaves in the borrowed place (an instance of Commonware.Std.Lends for core.fmt.builders.DebugStruct) |
| 47 | Clone::clone | not selected |  |
| 58 | Default::default | extracted |  |
| 69 | IoBufs::from_chunks_iter | extracted |  |
| 113 | IoBufs::canonicalize | extracted |  |
| 132 | IoBufs::as_single | not selected |  |
| 144 | IoBufs::try_into_single | not selected |  |
| 153 | IoBufs::len | extracted |  |
| 159 | IoBufs::chunk_count | extracted |  |
| 178 | IoBufs::chunk_at | not selected |  |
| 188 | IoBufs::iter | extracted |  |
| 202 | IoBufs::is_empty | extracted |  |
| 214 | IoBufs::is_single | not selected |  |
| 220 | IoBufs::for_each_chunk | extracted |  |
| 258 | IoBufs::prepend | not selected |  |
| 285 | IoBufs::append | extracted |  |
| 320 | IoBufs::split_to | blocked | runtime/src/iobuf/bufs.rs:443:49: 443:68: a destructor Rust runs that the model would skip: alloc::collections::vec_deque::VecDeque::drain discards elements of iobuf::buf::IoBuf, whose drop runs code, and its model runs no destructor |
| 457 | IoBufs::from_chunk_deque | not selected |  |
| 469 | IoBufs::from_exact_chunks | not selected |  |
| 486 | IoBufs::split_front | blocked | runtime/src/iobuf/bufs.rs:489:82: 489:87: conflicting mutable borrow: predecessors disagree on the borrowed place |
| 505 | IoBufs::remove_front | not selected |  |
| 521 | IoBufs::take_spanning | blocked | runtime/src/iobuf/bufs.rs:524:12: 524:38: OwnedBytes::claim of iobuf::buf::IoBuf as T: the answer depends on a type parameter, and Lean has no type identity to decide it |
| 538 | IoBufs::coalesce | extracted |  |
| 559 | Buf::take_owned | blocked | runtime/src/iobuf/bufs.rs:561:20: 561:34: OwnedBytes::claim of iobuf::buf::IoBuf as T: the answer depends on a type parameter, and Lean has no type identity to decide it |
| 569 | Buf::has_remaining | extracted |  |
| 574 | Buf::remaining | extracted |  |
| 590 | Buf::chunk | extracted |  |
| 625 | Buf::chunks_vectored | extracted |  |
| 650 | Buf::advance | extracted |  |
| 670 | Buf::copy_to_bytes | extracted |  |
| 694 | From_commonware_runtime_iobuf_buf_IoBuf::from | extracted |  |
| 703 | From_commonware_runtime_iobuf_buf_IoBufMut::from | extracted |  |
| 712 | From_bytes_bytes_Bytes::from | not selected |  |
| 719 | From_bytes_bytes_mut_BytesMut::from | not selected |  |
| 726 | From_alloc_vec_Vec_U8_Global::from | not selected |  |
| 733 | From_alloc_vec_Vec_IoBuf_Global::from | not selected |  |
| 740 | From_Array::from | not selected |  |
| 747 | FromIterator_commonware_runtime_iobuf_buf_IoBuf::from_iter | not selected |  |
| 754 | From_RefArray::from | not selected |  |
| 761 | From_RefSlice::from | not selected |  |
| 790 | Debug::fmt | blocked | runtime/src/iobuf/buf.rs:688:9: 688:35: a value of type std::fmt::DebugStruct<'_, '_> keeps a mutable borrow, and no hand model says what it leaves in the borrowed place (an instance of Commonware.Std.Lends for core.fmt.builders.DebugStruct) |
| 803 | Debug::fmt | blocked | runtime/src/iobuf/buf.rs:688:9: 688:35: a value of type std::fmt::DebugStruct<'_, '_> keeps a mutable borrow, and no hand model says what it leaves in the borrowed place (an instance of Commonware.Std.Lends for core.fmt.builders.DebugStruct) |
| 816 | Default::default | extracted |  |
| 828 | IoBufsMut::from_chunks_iter | extracted |  |
| 876 | IoBufsMut::from_writable_chunks_iter | extracted |  |
| 886 | IoBufsMut::canonicalize | extracted |  |
| 897 | IoBufsMut::for_each_chunk_mut | extracted |  |
| 921 | IoBufsMut::as_single | not selected |  |
| 931 | IoBufsMut::as_single_mut | not selected |  |
| 942 | IoBufsMut::try_into_single | not selected |  |
| 951 | IoBufsMut::len | extracted |  |
| 957 | IoBufsMut::is_empty | extracted |  |
| 970 | IoBufsMut::is_single | not selected |  |
| 978 | IoBufsMut::freeze | extracted |  |
| 995 | IoBufsMut::coalesce | extracted |  |
| 1008 | IoBufsMut::capacity | extracted |  |
| 1038 | IoBufsMut::set_len | extracted |  |
| 1060 | IoBufsMut::copy_from_slice | extracted |  |
| 1087 | From_commonware_runtime_iobuf_bufs_IoBufsMut::from | not selected |  |
| 1094 | Buf::has_remaining | extracted |  |
| 1099 | Buf::remaining | extracted |  |
| 1115 | Buf::chunk | extracted |  |
| 1150 | Buf::chunks_vectored | extracted |  |
| 1175 | Buf::advance | extracted |  |
| 1195 | Buf::copy_to_bytes | extracted |  |
| 1226 | BufMut::remaining_mut | not selected |  |
| 1242 | BufMut::advance_mut | blocked | runtime/src/iobuf/bufs.rs:1258:43: 1258:63: a call result that keeps mutable borrows alive must hold one reference into one argument |
| 1270 | BufMut::chunk_mut | blocked | runtime/src/iobuf/bufs.rs:1295:24: 1295:27: a value that keeps a mutable borrow is used in a way the extractor does not follow |
| 1307 | From_commonware_runtime_iobuf_buf_IoBufMut::from | extracted |  |
| 1318 | From_alloc_vec_Vec_U8_Global::from | not selected |  |
| 1329 | From_bytes_bytes_mut_BytesMut::from | blocked | runtime/src/iobuf/buf.rs:1151:24: 1151:40: no row for BytesMut method capacity: BytesMut is modelled by its bytes and capacity for with_capacity, extend_from_slice and freeze only |
| 1338 | From_alloc_vec_Vec_IoBufMut_Global::from | not selected |  |
| 1345 | From_Array_IoBufMut::from | not selected |  |
| 1352 | FromIterator_commonware_runtime_iobuf_buf_IoBufMut::from_iter | not selected |  |
| 1359 | From_Array_U8::from | not selected |  |
| 1370 | bufs::copy_to_bytes_small_chunks | blocked | runtime/src/iobuf/bufs.rs:1392:37: 1392:40: a value that keeps a mutable borrow is used in a way the extractor does not follow |
| 1406 | bufs::copy_to_bytes_chunked | blocked | runtime/src/iobuf/bufs.rs:1425:12: 1425:17: a value that keeps a mutable borrow is used in a way the extractor does not follow |
| 1457 | bufs::advance_chunked_front | blocked | runtime/src/iobuf/bufs.rs:1460:21: 1460:26: a value that keeps a mutable borrow is used in a way the extractor does not follow |
| 1480 | bufs::advance_small_chunks | blocked | runtime/src/iobuf/bufs.rs:1488:21: 1488:26: a value that keeps a mutable borrow is used in a way the extractor does not follow |
| 1516 | bufs::advance_mut_in_chunks | blocked | runtime/src/iobuf/bufs.rs:1522:21: 1522:36: bytes::buf::buf_mut::BufMut::chunk_mut at B, a buffer that the caller of this body chooses: a Vec, a BytesMut or a &mut [u8] there is a value, which has no region in memory to lend (raw_bytes.rs value_region) |
| 1544 | bufs::fill_vectored_from_chunks | extracted |  |
| 1605 | Builder::new | not selected |  |
| 1614 | Builder::finish | not selected |  |
| 1645 | BufMut::remaining_mut | not selected |  |
| 1650 | BufMut::advance_mut | not selected |  |
| 1658 | BufMut::chunk_mut | not selected |  |
| 1664 | BufsMut::push | blocked | runtime/src/iobuf/bufs.rs:1665:21: 1665:40: OwnedBytes::claim of impl Into<Bytes> + 'static as iobuf::buf::IoBuf: the answer depends on a type parameter, and Lean has no type identity to decide it |
| 1684 | EncodeExt::encode_iobufs | not selected |  |

### runtime/src/iobuf/mod.rs

extracted 1, opaque 0, erased 0, not selected 0, blocked 0

| line | function | status | detail |
| --- | --- | --- | --- |
| 91 | iobuf::panic_advance | extracted |  |

### runtime/src/iobuf/owner.rs

extracted 49, opaque 0, erased 0, not selected 5, blocked 1

| line | function | status | detail |
| --- | --- | --- | --- |
| 185 | Debug::fmt | not selected |  |
| 193 | Eq::assert_fields_are_eq | not selected |  |
| 203 | Format::bits | not selected |  |
| 208 | Format::tail_shift | extracted |  |
| 213 | Format::size_shift | extracted |  |
| 218 | Format::tail_mask | extracted |  |
| 224 | Format::tail_field | extracted |  |
| 235 | Format::pack | extracted |  |
| 250 | Format::with_tail | extracted |  |
| 259 | Format::unpack | extracted |  |
| 310 | Debug::fmt | not selected |  |
| 317 | Descriptor::new | extracted |  |
| 326 | Descriptor::fields | extracted |  |
| 332 | Descriptor::layout | extracted |  |
| 341 | Descriptor::tail | extracted |  |
| 348 | Descriptor::with_tail | extracted |  |
| 357 | Descriptor::without_tail | extracted |  |
| 369 | Descriptor::base | extracted |  |
| 386 | Descriptor::into_record_inline | extracted |  |
| 409 | Descriptor::into_record | extracted |  |
| 420 | Descriptor::release | extracted |  |
| 429 | From_commonware_runtime_iobuf_owner_Descriptor::from | extracted |  |
| 438 | owner::native_record | extracted |  |
| 465 | AsRef_Slice::as_ref | extracted |  |
| 473 | Drop::drop | extracted |  |
| 493 | OwnerCell::new | extracted |  |
| 499 | OwnerCell::empty | extracted |  |
| 508 | OwnerCell::load | extracted |  |
| 514 | OwnerCell::get | extracted |  |
| 526 | OwnerCell::set | extracted |  |
| 546 | OwnerCell::promote | extracted |  |
| 593 | OwnerCell::retain_mut | extracted |  |
| 645 | Debug::fmt | blocked | runtime/src/iobuf/owner.rs:647:25: 647:36: std::fmt::Debug of *mut iobuf::owner::Record: rustc chose <*mut T as std::fmt::Debug>, which no hand model has an instance of: a declared instance would leave its fmt uninterpreted, where Rust runs it (a panic message, unwrap, expect, format!) (exact.rs fmt_model) |
| 690 | Owner::empty | extracted |  |
| 696 | Owner::is_empty | extracted |  |
| 703 | Owner::descriptor | extracted |  |
| 711 | Owner::native | extracted |  |
| 723 | Owner::allocate | extracted |  |
| 749 | Owner::adopt_vec | not selected |  |
| 776 | Owner::frozen | extracted |  |
| 797 | Owner::release_view | extracted |  |
| 820 | Owner::drop_view | extracted |  |
| 837 | Owner::into_bytes | extracted |  |
| 857 | Owner::release_unique | extracted |  |
| 868 | Owner::new | extracted |  |
| 874 | Owner::with_refs | extracted |  |
| 895 | Owner::record | extracted |  |
| 910 | Owner::refs | extracted |  |
| 923 | Owner::storage | extracted |  |
| 941 | Owner::clone_shared | extracted |  |
| 991 | Owner::drop_unless_unique | extracted |  |
| 1030 | Owner::drop_shared_race_final | extracted |  |
| 1049 | Owner::release_record | extracted |  |
| 1097 | Owner::discard | extracted |  |
| 1122 | Owner::is_unique | extracted |  |

### runtime/src/lib.rs

extracted 0, opaque 3, erased 0, not selected 28, blocked 4

| line | function | status | detail |
| --- | --- | --- | --- |
| 89 | PartialOrd_commonware_runtime_BlobLayout::partial_cmp | not selected |  |
| 143 | PartialOrd_commonware_runtime_BlobVersion::partial_cmp | not selected |  |
| 149 | BlobVersion::new | not selected |  |
| 154 | BlobVersion::get | not selected |  |
| 160 | Display::fmt | not selected |  |
| 166 | Debug::fmt | not selected |  |
| 175 | Clone::clone | not selected |  |
| 242 | From_core_io_error_Error::from | not selected |  |
| 265 | Default::default | not selected |  |
| 581 | Clock::timeout | blocked | runtime/src/lib.rs:593:25: 593:45: call of Clock::sleep through the class of its trait, which has no field for it: runtime/src/lib.rs:556:9: 556:102: impl futures::Future<Output = ()> + std::marker::Send + 'static is the future of a trait method, which the translation writes as a computation that owes nothing once its poll panicked, and <iouring::runtime::Context as Clock>::sleep (runtime/src/iouring/runtime.rs:960:5: 960:93) returns a future of type iouring::sleep::Sleep, a data type whose drop runs code: Rust drops that future as its poll left it |
| 756 | Storage::open | opaque | storage interface |
| 875 | PartialEq_commonware_runtime_ReadOptions::eq | not selected |  |
| 890 | ReadOptions::contains | not selected |  |
| 896 | ReadOptions::without | not selected |  |
| 904 | BitOr_commonware_runtime_ReadOptions::bitor | not selected |  |
| 910 | BitOrAssign_commonware_runtime_ReadOptions::bitor_assign | not selected |  |
| 919 | PartialEq_commonware_runtime_WriteOptions::eq | not selected |  |
| 938 | WriteOptions::contains | not selected |  |
| 944 | WriteOptions::without | not selected |  |
| 952 | BitOr_commonware_runtime_WriteOptions::bitor | not selected |  |
| 958 | BitOrAssign_commonware_runtime_WriteOptions::bitor_assign | not selected |  |
| 1076 | Blob::read_many | opaque | storage interface |
| 1091 | Blob::start_read_many | opaque | storage interface. Does not extract: runtime/src/lib.rs:1216:5: 1220:32: mir_built was already stolen |
| 1140 | Blob::read_at_buf | not selected |  |
| 1150 | Blob::read_at | not selected |  |
| 1159 | Blob::read_many | not selected |  |
| 1167 | Blob::start_read_many | not selected |  |
| 1175 | Blob::write_at | not selected |  |
| 1184 | Blob::resize | not selected |  |
| 1188 | Blob::sync | not selected |  |
| 1192 | Blob::start_sync | not selected |  |
| 1199 | commonware_runtime::read_each | not selected |  |
| 1216 | commonware_runtime::read_many_now | blocked | runtime/src/lib.rs:1216:5: 1220:32: mir_built was already stolen |
| 1225 | commonware_runtime::collect_reads | blocked | runtime/src/lib.rs:1225:5: 1227:70: mir_built was already stolen |
| 1241 | commonware_runtime::join_reads | blocked | runtime/src/lib.rs:1245:9: 1251:11: a utils::handle::Handle<std::vec::Vec<iobuf::bufs::IoBufsMut>> is made from a future that is not a ticket ({async block@runtime/src/lib.rs:1245:29: 1245:39}): its copies would each run the future (tickets in targets.toml) |

### runtime/src/utils/abort.rs

extracted 1, opaque 0, erased 0, not selected 6, blocked 2

| line | function | status | detail |
| --- | --- | --- | --- |
| 151 | Clone::clone | not selected |  |
| 164 | PartialEq_commonware_runtime_utils_abort_Aborted::eq | not selected |  |
| 169 | AbortHandle::new_pair | not selected |  |
| 191 | AbortHandle::abort | extracted |  |
| 222 | Abortable::new | not selected |  |
| 237 | Abortable::task | not selected |  |
| 247 | Abortable::is_aborted | not selected |  |
| 264 | Abortable::register | blocked | runtime/src/utils/abort.rs:268:24: 268:36: core::task::wake::Waker::data takes or returns a raw pointer, a NonNull or a Layout and has no row |
| 289 | Future::poll | blocked | runtime/src/utils/abort.rs:292:29: 292:53: call of unsafe function core::pin::Pin_RefT::get_unchecked_mut of another crate, which has no row |

### runtime/src/utils/buffer/mod.rs

extracted 3, opaque 0, erased 0, not selected 5, blocked 2

| line | function | status | detail |
| --- | --- | --- | --- |
| 19 | Clone::clone | not selected |  |
| 24 | Completion::handle | not selected |  |
| 29 | Completion::wait | extracted |  |
| 35 | From_commonware_runtime_utils_handle_Handle::from | blocked | runtime/src/utils/buffer/mod.rs:36:14: 36:28: utils::handle::Handle<()>, a future that is a data type, is given to futures::FutureExt::boxed as its future Self, which its model awaits through an Awaitable instance that the type has not: await it in an async block, which is a computation |
| 64 | SyncState::is_clean | extracted |  |
| 69 | SyncState::wait_for_pending | extracted |  |
| 79 | SyncState::write_at | not selected |  |
| 109 | SyncState::resize | not selected |  |
| 117 | SyncState::sync | not selected |  |
| 128 | SyncState::start_sync | blocked | runtime/src/utils/buffer/mod.rs:36:14: 36:28: utils::handle::Handle<()>, a future that is a data type, is given to futures::FutureExt::boxed as its future Self, which its model awaits through an Awaitable instance that the type has not: await it in an async block, which is a computation |

### runtime/src/utils/buffer/paged/cache.rs

extracted 23, opaque 6, erased 0, not selected 0, blocked 18

| line | function | status | detail |
| --- | --- | --- | --- |
| 81 | PageFetchGuard::new | extracted |  |
| 90 | PageFetchGuard::disarm | extracted |  |
| 97 | PageFetchGuard::wait | blocked | runtime/src/utils/buffer/paged/cache.rs:98:40: 98:45: unsupported definition of a mutable reference |
| 105 | Drop::drop | blocked | runtime/src/utils/buffer/paged/cache.rs:117:44: 117:78: a value of type std::collections::hash_map::Entry<'_, (u64, u64), utils::buffer::paged::cache::PageFetchEntry> keeps a mutable borrow, and no hand model says what it leaves in the borrowed place (an instance of Commonware.Std.Lends for std.collections.hash.map.Entry) |
| 186 | Batch::new | blocked | <rust>/library/alloc/src/macros.rs:60:52: 60:84: alloc::boxed::Box_Global::new_uninit takes or returns a raw pointer, a NonNull or a Layout and has no row |
| 205 | Batch::read | blocked | <rust>/library/core/src/pin.rs:2190:18: 2190:71: call of unsafe function core::pin::pin_new_unchecked_in_helper of another crate, which has no row |
| 241 | Batch::publish | opaque | blocked: the value under this lock or atomic cannot live in a cell of the world, which holds first-order data only: field cache of commonware_runtime::utils::buffer::paged::cache::Cache: commonware_utils::cach. It extracts now |
| 272 | Batch::fail | blocked | <cargo>/tracing-0.1.44/src/macros.rs:2854:68: 2854:98: erased call tracing::field::debug takes a value that is not inert: a value of type &&Error holds state that can change behind a shared reference (a value of type alloc::rcs::arc::ArcInner<std::io::Error>) |
| 293 | Drop::drop | extracted |  |
| 307 | Default::default | extracted |  |
| 316 | BatchRegistry::find_unpublished | opaque | blocked: Weak::upgrade of an Arc over Batch, which does not count here (arcs.rs): Batch goes under counted_arcs with the memory switch arc. It extracts now |
| 334 | BatchRegistry::retire_on_drop | extracted |  |
| 343 | BatchRegistry::register | blocked | runtime/src/utils/buffer/paged/cache.rs:344:9: 345:34: a value of type std::collections::hash_map::Entry<'_, u64, std::vec::Vec<(std::sync::Weak<utils::buffer::paged::cache::Batch>, commonware_utils::futures::WeakShared<std::pin::Pin<std::boxed::Box<dyn futures::Future<Output = std::result::Result<(), Error>> + std::marker::Send>>>)>> keeps a mutable borrow, and no hand model says what it leaves in the borrowed place (an instance of Commonware.Std.Lends for std.collections.hash.map.Entry) |
| 351 | BatchRegistry::unregister_retired | blocked | runtime/src/utils/buffer/paged/cache.rs:360:45: 360:59: Weak::as_ptr of an Arc over utils::buffer::paged::cache::Batch that counts its references has no row (Std/Arc.lean) |
| 392 | Subscription::starting | extracted |  |
| 403 | Subscription::joining | extracted |  |
| 420 | Subscription::select | blocked | runtime/src/utils/buffer/paged/cache.rs:431:29: 431:47: Vec::capacity of a vector that this body does not hold by value in a local (a read through a reference, of a field or of a closure capture): another read of the same vector can follow, and each read draws a new answer where Rust's agree |
| 440 | Subscription::take | extracted |  |
| 452 | Drop::drop | extracted |  |
| 462 | Stream::poll_next | blocked | runtime/src/utils/buffer/paged/cache.rs:477:39: 477:80: the task context of a poll is used other than by passing it to another poll: the model has no waker |
| 512 | PageSource::wait | blocked | runtime/src/utils/buffer/paged/cache.rs:516:56: 516:61: an awaited value keeps a mutable borrow inside its type: its effect on the borrowed place is not modelled |
| 541 | BatchRead::starting | blocked | runtime/src/utils/buffer/paged/cache.rs:541:5: 547:6: mutable reference inside a value: &mut [(u64, usize, &mut [u8])] |
| 550 | BatchRead::joining | blocked | runtime/src/utils/buffer/paged/cache.rs:553:21: 553:31: call result std::vec::Vec<&mut [(u64, usize, &mut [u8])]> holds a mutable reference that borrows no argument |
| 560 | BatchRead::select | blocked | runtime/src/utils/buffer/paged/cache.rs:560:5: 563:6: mutable reference inside a value: &mut [u8] |
| 567 | BatchRead::complete | blocked | runtime/src/utils/buffer/paged/cache.rs:568:68: 568:73: an awaited value keeps a mutable borrow inside its type: its effect on the borrowed place is not modelled |
| 579 | cache::copy_page | blocked | runtime/src/utils/buffer/paged/cache.rs:580:31: 580:37: a callee that could replace a mutable reference inside a wrapped value receives one: the bound core::iter::traits::collect::IntoIterator of its type parameter Self reaches impls that could |
| 629 | Clone::clone | extracted |  |
| 661 | CacheRef::new | opaque | blocked: the value under this lock or atomic cannot live in a cell of the world, which holds first-order data only: field cache of commonware_runtime::utils::buffer::paged::cache::Cache: commonware_utils::cach. It extracts now |
| 683 | CacheRef::page_size | extracted |  |
| 688 | CacheRef::next_id | extracted |  |
| 694 | CacheRef::offset_to_page | extracted |  |
| 700 | CacheRef::read_cached | opaque | generated by the run of targets.toml. This run imports no extracted crate, so the page cache has no Cell instance here |
| 726 | CacheRef::read_cached_many | blocked | runtime/src/utils/buffer/paged/cache.rs:763:25: 763:59: UninitSlice::new of a slice that is not a whole &mut [u8] parameter or capture: its end has no place to write the bytes back to |
| 784 | CacheRef::read_after_miss | opaque | blocked: conflicting mutable borrow: predecessors disagree on the borrowed place. It extracts now |
| 824 | CacheRef::read_after_misses | blocked | runtime/src/utils/buffer/paged/cache.rs:824:5: 929:6: mutable reference inside a value: &mut [u8] |
| 934 | CacheRef::read_after_page_fault | blocked | runtime/src/utils/buffer/paged/cache.rs:965:19: 965:42: a value of type std::collections::hash_map::Entry<'_, (u64, u64), utils::buffer::paged::cache::PageFetchEntry> keeps a mutable borrow, and no hand model says what it leaves in the borrowed place (an instance of Commonware.Std.Lends for std.collections.hash.map.Entry) |
| 1036 | CacheRef::cache | extracted |  |
| 1042 | CacheRef::cache_pages | opaque | generated by the run of targets.toml. This run imports no extracted crate, so the page cache has no Cell instance here |
| 1075 | Cache::new | extracted |  |
| 1091 | Cache::offset_to_page | extracted |  |
| 1098 | Cache::locate | extracted |  |
| 1111 | Cache::read_at | extracted |  |
| 1125 | Cache::cache | extracted |  |
| 1146 | Cache::hint_index | extracted |  |
| 1155 | Cache::get_page | extracted |  |
| 1174 | cache::fetch_cacheable_page | extracted |  |
| 1188 | cache::cacheable_page | extracted |  |

### runtime/src/utils/buffer/paged/mod.rs

extracted 18, opaque 0, erased 0, not selected 3, blocked 0

| line | function | status | detail |
| --- | --- | --- | --- |
| 90 | paged::page_size | extracted |  |
| 197 | paged::validate_read_ranges | not selected |  |
| 231 | paged::physical_page | extracted |  |
| 243 | paged::validate_physical_page | extracted |  |
| 251 | paged::get_page_with_checksum_from_blob | extracted |  |
| 263 | PartialEq_commonware_runtime_utils_buffer_paged_Slot::eq | not selected |  |
| 271 | Slot::offset | extracted |  |
| 279 | Slot::other | extracted |  |
| 288 | PartialEq_commonware_runtime_utils_buffer_paged_ActiveChecksum::eq | not selected |  |
| 296 | ActiveChecksum::new | extracted |  |
| 315 | Checksum::new | extracted |  |
| 325 | Checksum::authoritative | extracted |  |
| 335 | Checksum::validate_page | extracted |  |
| 370 | Checksum::validate_slot | extracted |  |
| 400 | Checksum::other_slot_is_inert | extracted |  |
| 412 | Checksum::get_slot | extracted |  |
| 420 | Checksum::to_bytes | extracted |  |
| 428 | Checksum::slot_bytes | extracted |  |
| 443 | Checksum::slot_len_bytes | extracted |  |
| 452 | Write::write | extracted |  |
| 463 | Read::read_cfg | extracted |  |

### runtime/src/utils/buffer/paged/read.rs

extracted 29, opaque 3, erased 0, not selected 0, blocked 0

| line | function | status | detail |
| --- | --- | --- | --- |
| 42 | Inflight::end | extracted |  |
| 47 | Inflight::wait | extracted |  |
| 106 | PageReader::new | extracted |  |
| 153 | PageReader::seek_to_page | extracted |  |
| 167 | PageReader::top_up | extracted |  |
| 181 | PageReader::start_batch | opaque | blocked: calls Blob through the impl for Arc<B>, which this run does not count: Lean writes Arc<B> as B, so no instance can stand for that impl apart from the impls at B. It extracts now |
| 209 | PageReader::blob_size | extracted |  |
| 214 | PageReader::physical_page_size | extracted |  |
| 219 | PageReader::page_size | extracted |  |
| 230 | PageReader::read_batch | extracted |  |
| 256 | PageReader::fill | extracted |  |
| 356 | ReplayBuf::new | extracted |  |
| 368 | ReplayBuf::clear | extracted |  |
| 376 | ReplayBuf::push | extracted |  |
| 389 | ReplayBuf::page_len | extracted |  |
| 399 | ReplayBuf::chunk_range | extracted |  |
| 413 | Buf::copy_to_bytes | opaque | blocked: a trait method that calls a provided method of its own impl, so its instance would need itself. It extracts now |
| 432 | Buf::remaining | extracted |  |
| 437 | Buf::try_copy_to_slice | opaque | blocked: self.chunk() on &mut self calls the blanket impl Buf for &mut T with a shared borrow of the mutable reference. It extracts now |
| 465 | Buf::chunk | extracted |  |
| 470 | Buf::advance | extracted |  |
| 520 | Replay::new | extracted |  |
| 531 | Replay::blob_size | extracted |  |
| 540 | Replay::is_exhausted | extracted |  |
| 554 | Replay::ensure | extracted |  |
| 570 | Replay::seek_to | extracted |  |
| 582 | Replay::seek_to_range | extracted |  |
| 604 | Buf::copy_to_bytes | extracted |  |
| 608 | Buf::remaining | extracted |  |
| 613 | Buf::try_copy_to_slice | extracted |  |
| 617 | Buf::chunk | extracted |  |
| 621 | Buf::advance | extracted |  |

### runtime/src/utils/buffer/paged/sealed.rs

extracted 14, opaque 0, erased 0, not selected 0, blocked 0

| line | function | status | detail |
| --- | --- | --- | --- |
| 31 | Clone::clone | extracted |  |
| 61 | Sealed::new | extracted |  |
| 80 | Sealed::size | extracted |  |
| 86 | Sealed::partial_offset | extracted |  |
| 96 | Sealed::view | extracted |  |
| 114 | Sealed::read_at | extracted |  |
| 121 | Sealed::try_read_sync_into | extracted |  |
| 126 | Sealed::read_into | extracted |  |
| 140 | Sealed::read_up_to | extracted |  |
| 156 | Sealed::read_many_into | extracted |  |
| 175 | Sealed::read_ranges_into | extracted |  |
| 185 | Sealed::try_read_many_sync_into | extracted |  |
| 196 | Sealed::try_read_ranges_sync_into | extracted |  |
| 212 | Sealed::replay | extracted |  |

### runtime/src/utils/buffer/paged/tip.rs

extracted 15, opaque 0, erased 0, not selected 0, blocked 0

| line | function | status | detail |
| --- | --- | --- | --- |
| 27 | Buffer::from | extracted |  |
| 52 | Buffer::size | extracted |  |
| 59 | Buffer::len | extracted |  |
| 64 | Buffer::is_empty | extracted |  |
| 69 | Buffer::parts | extracted |  |
| 75 | Buffer::partial | extracted |  |
| 84 | Buffer::append | extracted |  |
| 108 | Buffer::try_append | extracted |  |
| 121 | Buffer::try_append_value | extracted |  |
| 159 | Buffer::drain_full_pages | extracted |  |
| 205 | Buffer::replace | extracted |  |
| 219 | Buffer::allocate_page | extracted |  |
| 228 | Buffer::tail_spare | extracted |  |
| 233 | Buffer::allocate_growth | extracted |  |
| 259 | Buffer::retire_tail | extracted |  |

### runtime/src/utils/buffer/paged/view.rs

extracted 14, opaque 0, erased 0, not selected 0, blocked 5

| line | function | status | detail |
| --- | --- | --- | --- |
| 16 | Clone::clone | extracted |  |
| 26 | Tail::copy_into | extracted |  |
| 43 | Tail::cursor | extracted |  |
| 79 | Cursor::copy_into | extracted |  |
| 122 | Clone::clone | extracted |  |
| 132 | View::checked_end | extracted |  |
| 143 | View::copy_tail_overlap | extracted |  |
| 154 | View::try_read_sync_into | extracted |  |
| 181 | View::read_into | extracted |  |
| 187 | View::fill | extracted |  |
| 226 | View::read_at | extracted |  |
| 246 | View::read_up_to | extracted |  |
| 276 | View::read_many_into | extracted |  |
| 296 | View::read_ranges_into | extracted |  |
| 306 | View::read_into_slots | blocked | runtime/src/utils/buffer/paged/view.rs:320:50: 320:67: a mutable reference is taken to a local that stands for a borrow |
| 339 | View::try_read_many_sync_into | blocked | runtime/src/utils/buffer/paged/view.rs:354:12: 354:24: a value that keeps a mutable borrow is used in a way the extractor does not follow |
| 365 | View::try_read_ranges_sync_into | blocked | runtime/src/utils/buffer/paged/view.rs:375:12: 375:24: a value that keeps a mutable borrow is used in a way the extractor does not follow |
| 394 | view::split_read_ranges | blocked | runtime/src/utils/buffer/paged/view.rs:415:35: 415:57: UninitSlice::new of a slice that is not a whole &mut [u8] parameter or capture: its end has no place to write the bytes back to |
| 431 | view::map_misses | blocked | runtime/src/utils/buffer/paged/view.rs:437:24: 437:30: call result std::vec::IntoIter<(&mut [u8], u64)> holds a mutable reference that borrows no argument |

### runtime/src/utils/buffer/paged/writer.rs

extracted 33, opaque 9, erased 0, not selected 0, blocked 2

| line | function | status | detail |
| --- | --- | --- | --- |
| 78 | writer::adjusted_capacity | extracted |  |
| 98 | writer::too_big_for_buffer | extracted |  |
| 176 | Writer_Recovering::open | opaque | blocked: calls Blob through the impl for Arc<B>, which this run does not count: Lean writes Arc<B> as B, so no instance can stand for that impl apart from the impls at B. It extracts now |
| 254 | Writer_Recovering::sync_shrunk_page | opaque | blocked: calls Blob through the impl for Arc<B>, which this run does not count: Lean writes Arc<B> as B, so no instance can stand for that impl apart from the impls at B. It extracts now |
| 326 | Writer_Recovering::shrink | opaque | blocked: calls Blob through the impl for Arc<B>, which this run does not count: Lean writes Arc<B> as B, so no instance can stand for that impl apart from the impls at B. It extracts now |
| 381 | Writer_Recovering::shrink_to_partial | opaque | blocked: calls Blob through the impl for Arc<B>, which this run does not count: Lean writes Arc<B> as B, so no instance can stand for that impl apart from the impls at B. It extracts now |
| 434 | Writer_Recovering::truncate | extracted |  |
| 446 | From_commonware_runtime_utils_buffer_paged_writer_Writer::from | extracted |  |
| 465 | Writer_Append::new | extracted |  |
| 494 | Writer_Append::read_last_valid_page | extracted |  |
| 557 | Writer_Append::snapshot | extracted |  |
| 569 | Writer_Append::try_snapshot | extracted |  |
| 577 | Writer_Append::read_page | extracted |  |
| 595 | Writer_Append::read_range | extracted |  |
| 641 | Writer_Append::read_tail | extracted |  |
| 692 | Writer_Append::sealed_handle | extracted |  |
| 721 | Writer_Append::seal | blocked | runtime/src/utils/buffer/mod.rs:36:14: 36:28: utils::handle::Handle<()>, a future that is a data type, is given to futures::FutureExt::boxed as its future Self, which its model awaits through an Awaitable instance that the type has not: await it in an async block, which is a computation |
| 735 | Writer::append | extracted |  |
| 760 | Writer::try_append | extracted |  |
| 773 | Writer::try_append_value | extracted |  |
| 782 | Writer::append_owned | opaque | blocked: calls Blob through the impl for Arc<B>, which this run does not count: Lean writes Arc<B> as B, so no instance can stand for that impl apart from the impls at B. It extracts now |
| 871 | Writer::partial_page_dirty | extracted |  |
| 881 | Writer::has_flush_work | extracted |  |
| 908 | Writer::flush_internal | opaque | blocked: calls Blob through the impl for Arc<B>, which this run does not count: Lean writes Arc<B> as B, so no instance can stand for that impl apart from the impls at B. It extracts now |
| 1007 | Writer::size | extracted |  |
| 1012 | Writer::needs_sync | extracted |  |
| 1017 | Writer::view | extracted |  |
| 1031 | Writer::try_read_sync_into | extracted |  |
| 1037 | Writer::read_at | extracted |  |
| 1051 | Writer::read_up_to | extracted |  |
| 1067 | Writer::read_many_into | extracted |  |
| 1086 | Writer::read_ranges_into | extracted |  |
| 1096 | Writer::try_read_many_sync_into | extracted |  |
| 1107 | Writer::try_read_ranges_sync_into | extracted |  |
| 1112 | Writer::read_into | extracted |  |
| 1134 | Writer::to_physical_pages | extracted |  |
| 1183 | Writer::append_full_pages | opaque | blocked: a bound fixes an associated type of a class that has methods (impl Iterator<Item = &IoBuf>). It extracts now |
| 1229 | Writer::build_crc_record | extracted |  |
| 1271 | Writer::replay | extracted |  |
| 1305 | Writer::sync | opaque | blocked: calls Blob through the impl for Arc<B>, which this run does not count: Lean writes Arc<B> as B, so no instance can stand for that impl apart from the impls at B. It extracts now |
| 1327 | Writer::start_sync | blocked | runtime/src/utils/buffer/mod.rs:36:14: 36:28: utils::handle::Handle<()>, a future that is a data type, is given to futures::FutureExt::boxed as its future Self, which its model awaits through an Awaitable instance that the type has not: await it in an async block, which is a computation |
| 1349 | Writer::recoverable_prefix_len | extracted |  |
| 1364 | Writer::recoverable_prefix_len_at_most | opaque | blocked: calls Blob through the impl for Arc<B>, which this run does not count: Lean writes Arc<B> as B, so no instance can stand for that impl apart from the impls at B. It extracts now |
| 1430 | Writer::wait_for_sync | extracted |  |

### runtime/src/utils/handle.rs

extracted 14, opaque 3, erased 0, not selected 0, blocked 16

| line | function | status | detail |
| --- | --- | --- | --- |
| 67 | HandleGroup::abort | extracted |  |
| 78 | Drop::drop | extracted |  |
| 92 | Drop::drop | extracted |  |
| 111 | FactoryGuard::new | extracted |  |
| 119 | FactoryGuard::disarm | extracted |  |
| 125 | Drop::drop | extracted |  |
| 151 | Future::poll | blocked | runtime/src/utils/handle.rs:156:37: 156:62: core::pin::Pin::as_mut of a pinned value inside another value: only a pinned local is followed |
| 184 | FutureCell::new | blocked | runtime/src/utils/handle.rs:185:18: 185:41: type core::cell::UnsafeCell has state that can change behind a shared reference (core::cell::UnsafeCell): list a type of this chain under cells when its Lean model does not copy that state |
| 199 | Future::poll | blocked | runtime/src/utils/handle.rs:203:35: 203:82: call of unsafe function core::pin::Pin_RefT::map_unchecked_mut of another crate, which has no row |
| 218 | Handle::init | blocked | runtime/src/utils/handle.rs:275:13: 281:14: a utils::handle::Handle<T> is made from a future that is not a ticket (utils::abort::Abortable<utils::handle::Completion<T>>): its copies would each run the future (tickets in targets.toml) |
| 286 | Handle::from_receiver | blocked | runtime/src/utils/handle.rs:288:9: 293:10: a utils::handle::Handle<T> is made from a future that is not a ticket (utils::abort::Abortable<utils::handle::Completion<T>>): its copies would each run the future (tickets in targets.toml) |
| 297 | Handle::from_future | blocked | runtime/src/utils/handle.rs:302:9: 310:10: a utils::handle::Handle<T> is made from a future that is not a ticket (utils::abort::Abortable<utils::handle::Completion<T>>): its copies would each run the future (tickets in targets.toml) |
| 314 | Handle::ready | blocked | runtime/src/utils/handle.rs:317:9: 317:38: a utils::handle::Handle<T> is made from a future that is not a ticket (tokio::sync::oneshot::Receiver<std::result::Result<T, Error>>): its copies would each run the future (tickets in targets.toml) |
| 346 | Handle::select | blocked | runtime/src/utils/handle.rs:364:13: 371:15: a closure that captures a value whose destructor can run code is given to futures::future::poll_fn, whose model cannot run its destructor when it drops it |
| 377 | Handle::closed | blocked | runtime/src/utils/handle.rs:385:9: 385:38: a utils::handle::Handle<T> is made from a future that is not a ticket (tokio::sync::oneshot::Receiver<std::result::Result<T, Error>>): its copies would each run the future (tickets in targets.toml) |
| 389 | Handle::abort | extracted |  |
| 422 | Handle::abort_on_drop | extracted |  |
| 438 | AbortOnDrop::abort | blocked | runtime/src/utils/handle.rs:440:31: 440:36: unsupported definition of a mutable reference |
| 444 | AbortOnDrop::join | blocked | runtime/src/utils/handle.rs:447:23: 447:28: unsupported definition of a mutable reference |
| 467 | AbortOnDrop_Result::join_all | blocked | runtime/src/utils/handle.rs:478:45: 478:50: unsupported definition of a mutable reference |
| 503 | Drop::drop | extracted |  |
| 514 | Future::poll | blocked | runtime/src/utils/abort.rs:292:29: 292:53: call of unsafe function core::pin::Pin_RefT::get_unchecked_mut of another crate, which has no row |
| 527 | Clone::clone | extracted |  |
| 536 | MetricHandle::new | extracted |  |
| 549 | MetricHandle::finish | extracted |  |
| 561 | Clone::clone | opaque | blocked: trait object dyn std::any::Any + std::marker::Send is not erased and not a future. It extracts now |
| 569 | Panicker::new | blocked | runtime/src/utils/handle.rs:570:34: 570:52: the value tokio::sync::oneshot::channel keeps cannot live in a cell of the world, which holds first-order data only: dyn std::any::Any + std::marker::Send is not first-order data |
| 581 | Panicker::catch | opaque | blocked: holds a panic payload (dyn Any). It extracts now |
| 586 | Panicker::notify | blocked | runtime/src/utils/handle.rs:597:26: 597:44: the value under this lock or atomic cannot live in a cell of the world, which holds first-order data only: tokio::sync::oneshot::Sender has no Commonware.Cell instance |
| 614 | Panicked::interrupt | blocked | runtime/src/utils/handle.rs:622:15: 622:37: a callee that could replace a mutable reference inside a wrapped value receives one: the bound core::future::future::Future of its type parameter A reaches impls that could |
| 645 | Panicked::try_take | opaque | blocked: trait object dyn std::any::Any + std::marker::Send is not erased and not a future. It extracts now |
| 658 | Aborter::new | extracted |  |
| 663 | Aborter::abort | extracted |  |

### runtime/src/utils/supervision.rs

extracted 0, opaque 13, erased 0, not selected 0, blocked 1

| line | function | status | detail |
| --- | --- | --- | --- |
| 30 | Default::default | opaque | task supervision tree: a recursive type behind locks |
| 40 | Children::push | opaque | task supervision tree: a recursive type behind locks. Does not extract: runtime/src/utils/supervision.rs:42:38: 42:57: Weak::strong_count of an Arc over utils::supervision::Tree that counts its references has no row (Std/Arc.lean) |
| 49 | Children::mark_stale | opaque | task supervision tree: a recursive type behind locks |
| 54 | Children::drain | opaque | task supervision tree: a recursive type behind locks |
| 66 | TreeInner::new | opaque | task supervision tree: a recursive type behind locks |
| 77 | TreeInner::child | opaque | task supervision tree: a recursive type behind locks |
| 81 | TreeInner::register | opaque | task supervision tree: a recursive type behind locks |
| 91 | TreeInner::abort | opaque | task supervision tree: a recursive type behind locks |
| 105 | Tree::root | opaque | task supervision tree: a recursive type behind locks. Does not extract: runtime/src/utils/supervision.rs:107:21: 107:37: the value under this lock or atomic cannot live in a cell of the world, which holds first-order data only: commonware_runtime::utils::supervision::Tree has no Commonware.Cell instance |
| 113 | Tree::child | opaque | task supervision tree: a recursive type behind locks. Does not extract: runtime/src/utils/supervision.rs:114:32: 114:51: the value under this lock or atomic cannot live in a cell of the world, which holds first-order data only: commonware_runtime::utils::supervision::TreeInner has no Commonware.Cell instance |
| 133 | Tree::register | opaque | task supervision tree: a recursive type behind locks. Does not extract: runtime/src/utils/supervision.rs:135:29: 135:46: the value under this lock or atomic cannot live in a cell of the world, which holds first-order data only: commonware_runtime::utils::supervision::TreeInner has no Commonware.Cell instance |
| 146 | Tree::abort | blocked | <rust>/library/alloc/src/macros.rs:60:52: 60:84: alloc::boxed::Box_Global::new_uninit takes or returns a raw pointer, a NonNull or a Layout and has no row |
| 176 | Tree::drop_ancestry | opaque | task supervision tree: a recursive type behind locks. Does not extract: runtime/src/utils/supervision.rs:182:16: 182:40: Arc::strong_count of an Arc over utils::supervision::Tree that counts its references has no row (Std/Arc.lean) |
| 208 | Drop::drop | opaque | task supervision tree: a recursive type behind locks. Does not extract: runtime/src/utils/supervision.rs:209:31: 209:52: the value under this lock or atomic cannot live in a cell of the world, which holds first-order data only: commonware_runtime::utils::supervision::Tree has no Commonware.Cell instance |
