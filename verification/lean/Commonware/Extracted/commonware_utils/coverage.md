<!-- Provenance: extractor 0.0.1, rustc 1.102.0-nightly (3ef0c22cd 2026-11-11), targets.toml sip128 5dc9a3a32ca32597a1d59f6e3bb9ab2b -->
## commonware_utils

### utils/src/cache.rs

extracted 39, opaque 0, erased 0, not selected 16, blocked 2

| line | function | status | detail |
| --- | --- | --- | --- |
| 115 | Cache::new | extracted |  |
| 137 | Cache::capacity | not selected |  |
| 143 | Cache::len | not selected |  |
| 149 | Cache::is_empty | not selected |  |
| 155 | Cache::contains | not selected |  |
| 163 | Cache::peek | not selected |  |
| 173 | Cache::get | extracted |  |
| 191 | Cache::get_at | extracted |  |
| 203 | Cache::get_mut | not selected |  |
| 215 | Cache::put | not selected |  |
| 232 | Cache::get_or_insert_with | not selected |  |
| 250 | Cache::try_get_or_insert_with | not selected |  |
| 279 | Cache::get_or_insert_mut | extracted |  |
| 295 | Cache::remove | not selected |  |
| 318 | Cache::retain | blocked | utils/src/cache.rs:328:22: 341:10: a closure captures more than one mutable reference |
| 346 | Cache::clear | not selected |  |
| 357 | Cache::find_slot | extracted |  |
| 362 | Cache::find_slot_hashed | extracted |  |
| 371 | Cache::index_slot | extracted |  |
| 381 | Cache::insert | extracted |  |
| 448 | Cache::admission | extracted |  |
| 463 | Cache::plan | extracted |  |
| 495 | Cache::unlink_resident | extracted |  |
| 516 | Cache::prefill | extracted |  |
| 536 | Debug::fmt | blocked | utils/src/cache.rs:537:9: 537:32: a value of type std::fmt::DebugStruct<'_, '_> keeps a mutable borrow, and no hand model says what it leaves in the borrowed place (an instance of Commonware.Std.Lends for core.fmt.builders.DebugStruct) |
| 563 | cache::linked | extracted |  |
| 568 | PartialEq_commonware_utils_cache_Location::eq | extracted |  |
| 579 | Location::pack | extracted |  |
| 590 | Clone::clone | extracted |  |
| 602 | ResidentSlot::has_location | extracted |  |
| 607 | ResidentSlot::location | extracted |  |
| 616 | ResidentSlot::admitted_at | extracted |  |
| 622 | Default::default | extracted |  |
| 632 | PartialEq_commonware_utils_cache_Admission::eq | not selected |  |
| 641 | Clone::clone | not selected |  |
| 661 | InsertionPlan::victim | extracted |  |
| 676 | Default::default | extracted |  |
| 682 | SlotState::new | extracted |  |
| 695 | SlotState::record_hit | extracted |  |
| 704 | SlotState::record_hit_mut | extracted |  |
| 713 | SlotState::earned_promotion | extracted |  |
| 719 | SlotState::take_reference | extracted |  |
| 729 | SlotState::reset | extracted |  |
| 754 | SmallQueue::new | extracted |  |
| 768 | SmallQueue::push | extracted |  |
| 810 | SmallQueue::unlink | extracted |  |
| 836 | SmallQueue::clear | not selected |  |
| 860 | MainRing::new | extracted |  |
| 870 | MainRing::select | extracted |  |
| 885 | MainRing::push | extracted |  |
| 918 | MainRing::unlink | extracted |  |
| 940 | MainRing::clear | not selected |  |
| 984 | GhostQueue::new | extracted |  |
| 997 | GhostQueue::push | extracted |  |
| 1066 | GhostQueue::discard | extracted |  |
| 1091 | GhostQueue::unlink | extracted |  |
| 1115 | GhostQueue::clear | not selected |  |

### utils/src/futures/try_join_all.rs

extracted 5, opaque 0, erased 0, not selected 1, blocked 0

| line | function | status | detail |
| --- | --- | --- | --- |
| 22 | PinnedDrop::drop | not selected |  |
| 35 | Future::poll | extracted |  |
| 57 | Iterator::next | extracted |  |
| 64 | Iterator::size_hint | extracted |  |
| 87 | Future::poll | extracted |  |
| 131 | try_join_all::try_join_all | extracted |  |

### utils/src/lib.rs

extracted 2, opaque 0, erased 0, not selected 18, blocked 2

| line | function | status | detail |
| --- | --- | --- | --- |
| 30 | Widen_U128::widen | not selected |  |
| 45 | Widen_Usize::widen | extracted |  |
| 53 | Widen_U64::widen | extracted |  |
| 105 | Hash::hash | not selected |  |
| 111 | Participant::new | not selected |  |
| 120 | Participant::from_usize | not selected |  |
| 125 | Participant::get | not selected |  |
| 131 | From_commonware_utils_Participant::from | not selected |  |
| 137 | Display::fmt | not selected |  |
| 145 | Read::read_cfg | not selected |  |
| 152 | Write::write | not selected |  |
| 158 | EncodeSize::encode_size | not selected |  |
| 179 | TryCollect::try_collect | blocked | local trait commonware_utils.TryFromIterator: class extraction is not implemented, list it under opaque |
| 190 | commonware_utils::union | not selected |  |
| 200 | commonware_utils::union_unique | blocked | utils/src/lib.rs:207:9: 207:41: drops from rustc: a panic that unwinds out of bytes::buf::buf_mut::BufMut::put_slice drops a value of type bytes::BytesMut that the call borrows by &mut: Rust drops it as the callee left it, and the model has its value from before the call, and it is a method of a trait whose impl rustc does not resolve to a function of this crate that takes them as its lent, and whose class field takes no lent (LENT_METHODS) |
| 218 | commonware_utils::modulo | not selected |  |
| 234 | commonware_utils::max | not selected |  |
| 239 | Hash::hash | not selected |  |
| 244 | NonZeroDuration::new | not selected |  |
| 253 | NonZeroDuration::new_panic | not selected |  |
| 258 | NonZeroDuration::get | not selected |  |
| 264 | From_commonware_utils_NonZeroDuration::from | not selected |  |

### utils/src/sequence/vec_u64.rs

extracted 6, opaque 0, erased 0, not selected 2, blocked 0

| line | function | status | detail |
| --- | --- | --- | --- |
| 11 | Default::default | extracted |  |
| 16 | VecU64::new | not selected |  |
| 22 | From_U64::from | extracted |  |
| 28 | From_commonware_utils_sequence_vec_u64_VecU64::from | extracted |  |
| 34 | From_RefVecU64::from | not selected |  |
| 40 | Write::write | extracted |  |
| 48 | EncodeSize::encode_size | extracted |  |
| 57 | Read::read_cfg | extracted |  |

### utils/src/thread_local.rs

extracted 6, opaque 0, erased 0, not selected 0, blocked 0

| line | function | status | detail |
| --- | --- | --- | --- |
| 55 | TakeCleanup::disarm | extracted |  |
| 61 | Drop::drop | extracted |  |
| 95 | Cached::take | extracted |  |
| 133 | Deref::deref | extracted |  |
| 139 | DerefMut::deref_mut | extracted |  |
| 145 | Drop::drop | extracted |  |
