<!-- Provenance: extractor 0.0.1, rustc 1.102.0-nightly (3ef0c22cd 2026-11-11), targets.toml sip128 a3534c918db2788a0a5d3234c6440162 -->
## commonware_storage

### storage/src/journal/contiguous/blobs.rs

extracted 24, opaque 0, erased 0, not selected 33, blocked 5

| line | function | status | detail |
| --- | --- | --- | --- |
| 31 | Metrics::new | extracted |  |
| 49 | Partition::new | extracted |  |
| 64 | Partition::open | extracted |  |
| 71 | Partition::open_recovery | extracted |  |
| 80 | Partition::scan_names | extracted |  |
| 89 | Partition::indices | extracted |  |
| 103 | Partition::open_many | not selected |  |
| 122 | Partition::open_all | not selected |  |
| 128 | Partition::open_bounded | not selected |  |
| 149 | Partition::remove | extracted |  |
| 157 | Partition::remove_all | extracted |  |
| 171 | Partition::select | extracted |  |
| 220 | Writable::recover | extracted |  |
| 282 | Writable::oldest_blob_index | extracted |  |
| 287 | Writable::tail_blob_index | extracted |  |
| 293 | Writable::try_append_value | extracted |  |
| 299 | Writable::try_append | extracted |  |
| 304 | Writable::append_owned | extracted |  |
| 311 | Writable::reader | not selected |  |
| 320 | Writable::snapshot | extracted |  |
| 343 | Writable::seal_tail | extracted |  |
| 366 | Writable::prune_target | extracted |  |
| 388 | Writable::prune | extracted |  |
| 413 | Writable::clear | extracted |  |
| 431 | Writable::drain_tail_predecessor_sync | extracted |  |
| 440 | Writable::start_sync | extracted |  |
| 463 | Writable::wait_for_sync | extracted |  |
| 471 | Writable::destroy | extracted |  |
| 503 | SealedBlobs::as_slice | not selected |  |
| 521 | Clone::clone | not selected |  |
| 531 | Blob::size | not selected |  |
| 539 | Blob::try_read_sync_into | not selected |  |
| 547 | Blob::read_at | not selected |  |
| 555 | Blob::read_up_to | not selected |  |
| 579 | Blob::replay_range | not selected |  |
| 599 | Blob::read_many_into | blocked | storage/src/journal/contiguous/blobs.rs:607:87: 607:92: drops from rustc: the awaited future borrows by &mut a place that a drop of this body reads while it waits, and is not the future of a coroutine (a hand-written future, a model of a dependency), so it cannot take those drops (lent) |
| 612 | Blob::read_ranges_into | blocked | storage/src/journal/contiguous/blobs.rs:619:77: 619:82: drops from rustc: the awaited future borrows by &mut a place that a drop of this body reads while it waits, and is not the future of a coroutine (a hand-written future, a model of a dependency), so it cannot take those drops (lent) |
| 625 | Blob::try_read_many_sync_into | not selected |  |
| 638 | Blob::try_read_ranges_sync_into | not selected |  |
| 651 | FrameReader::read_up_to | not selected |  |
| 662 | FrameReader::read_at | not selected |  |
| 686 | Replay::read | not selected |  |
| 695 | Replay::read_length | not selected |  |
| 703 | Replay::decode | blocked | storage/src/journal/contiguous/blobs.rs:713:42: 713:93: a value that wraps mutable references is used up by a call, which could keep the references: only a model that gives the value back as it is at its drop may take it (raw_bytes.rs uses_up_wrapped) |
| 718 | Replay::paged | not selected |  |
| 725 | Replay::view | not selected |  |
| 739 | Replay::is_exhausted | not selected |  |
| 747 | Replay::ensure | blocked | storage/src/journal/contiguous/blobs.rs:749:63: 749:68: drops from rustc: the awaited future borrows by &mut a place that a drop of this body reads while it waits, and is not the future of a coroutine (a hand-written future, a model of a dependency), so it cannot take those drops (lent) |
| 756 | Buf::copy_to_bytes | not selected |  |
| 763 | Buf::remaining | not selected |  |
| 770 | Buf::chunk | not selected |  |
| 777 | Buf::advance | not selected |  |
| 803 | ViewReplay::new | not selected |  |
| 819 | ViewReplay::is_exhausted | not selected |  |
| 824 | ViewReplay::ensure | blocked | storage/src/journal/contiguous/blobs.rs:825:15: 825:19: a mutable reference is used as a value here |
| 860 | Buf::take_owned | not selected |  |
| 866 | Buf::copy_to_bytes | not selected |  |
| 870 | Buf::remaining | not selected |  |
| 874 | Buf::chunk | not selected |  |
| 878 | Buf::advance | not selected |  |
| 885 | Blobs::tail_blob_index | not selected |  |
| 890 | Blobs::get | not selected |  |

### storage/src/journal/contiguous/checkpoint.rs

extracted 13, opaque 0, erased 0, not selected 0, blocked 0

| line | function | status | detail |
| --- | --- | --- | --- |
| 53 | Checkpoint::open | extracted |  |
| 66 | Checkpoint::get | extracted |  |
| 71 | Checkpoint::watermark | extracted |  |
| 76 | Checkpoint::boundary_hint | extracted |  |
| 81 | Checkpoint::clear_target | extracted |  |
| 86 | Checkpoint::persist | extracted |  |
| 114 | Checkpoint::start_watermark_sync | extracted |  |
| 129 | Checkpoint::wait_for_sync | extracted |  |
| 136 | Checkpoint::lower_watermark | extracted |  |
| 143 | Checkpoint::stage_clear | extracted |  |
| 151 | Checkpoint::finish_clear | extracted |  |
| 161 | Checkpoint::sync | extracted |  |
| 167 | Checkpoint::destroy | extracted |  |

### storage/src/journal/contiguous/fixed.rs

extracted 56, opaque 0, erased 0, not selected 33, blocked 16

| line | function | status | detail |
| --- | --- | --- | --- |
| 183 | fixed::first_in_blob | extracted |  |
| 194 | fixed::replay_stream | blocked | local trait commonware_storage.journal.contiguous.BatchDecoder: class extraction is not implemented, list it under opaque |
| 271 | BatchDecoder::next | blocked | storage/src/journal/contiguous/fixed.rs:303:25: 303:50: Vec::with_capacity of A: a type parameter decides its size, which only a function or a method of an inherent impl, or a closure or async body made in one, takes as a binder for its callers to bind, and the model takes the size of the element from the Lean type |
| 355 | Clone::clone | not selected |  |
| 438 | Recovery::open | extracted |  |
| 603 | Recovery::complete_clear | extracted |  |
| 645 | Recovery::open_cleared | extracted |  |
| 667 | Recovery::init_cleared | extracted |  |
| 687 | Recovery::span | not selected |  |
| 708 | Recovery::size | not selected |  |
| 713 | Recovery::pruning_boundary | not selected |  |
| 718 | Recovery::recovery_watermark | not selected |  |
| 723 | Recovery::item | not selected |  |
| 748 | Recovery::append | blocked | storage/src/journal/contiguous/fixed.rs:754:24: 757:75: a value that holds a mutable reference is passed to a call |
| 784 | Recovery::truncate | extracted |  |
| 791 | Recovery::repair_to | extracted |  |
| 856 | Recovery::sync_pending | extracted |  |
| 868 | Recovery::sync | extracted |  |
| 883 | Recovery::prune | not selected |  |
| 916 | Recovery::clear_to_size | not selected |  |
| 922 | Recovery::clear_to_size_cleared | extracted |  |
| 961 | Recovery::publish | extracted |  |
| 1000 | Inner::items_to_bytes | extracted |  |
| 1007 | Inner::from_blobs | extracted |  |
| 1030 | Inner::init | extracted |  |
| 1043 | Inner::recover_bounds | extracted |  |
| 1089 | Inner::recover_pruning_boundary | extracted |  |
| 1137 | Inner::classify_fill | extracted |  |
| 1164 | Inner::recover_by_walking_lengths | extracted |  |
| 1207 | Inner::init_at_size | extracted |  |
| 1224 | Inner::start_data_sync | extracted |  |
| 1235 | Inner::start_watermark_sync | extracted |  |
| 1246 | Inner::start_sync | extracted |  |
| 1263 | Inner::commit | extracted |  |
| 1275 | Inner::sync | extracted |  |
| 1295 | Inner::snapshot | extracted |  |
| 1311 | Inner::reader | not selected |  |
| 1323 | Inner::size | extracted |  |
| 1328 | Inner::append | extracted |  |
| 1343 | Inner::append_many | extracted |  |
| 1353 | Inner::append_many_inner | extracted |  |
| 1362 | Inner::prepare_append | extracted |  |
| 1387 | Inner::append_prepared | extracted |  |
| 1397 | Inner::write_encoded | extracted |  |
| 1444 | Inner::advance_tail | extracted |  |
| 1453 | Inner::finish_append | extracted |  |
| 1463 | Inner::pruning_boundary | extracted |  |
| 1468 | Inner::prune | extracted |  |
| 1505 | Inner::wait_for_sync | extracted |  |
| 1512 | Inner::destroy | extracted |  |
| 1518 | Inner::destroy_cleared | extracted |  |
| 1547 | Inner::clear_to_size | extracted |  |
| 1592 | Inner::stage_clear_intent | extracted |  |
| 1627 | Debug::fmt | blocked | storage/src/journal/contiguous/fixed.rs:1628:9: 1628:34: a value of type std::fmt::DebugStruct<'_, '_> keeps a mutable borrow, and no hand model says what it leaves in the borrowed place (an instance of Commonware.Std.Lends for core.fmt.builders.DebugStruct) |
| 1641 | Journal::init | extracted |  |
| 1654 | Journal::init_at_most | extracted |  |
| 1667 | Journal::init_at_size | extracted |  |
| 1674 | Journal::clear_to_size | not selected |  |
| 1680 | Journal::wait_for_sync | not selected |  |
| 1689 | Journal::commit | extracted |  |
| 1715 | Journal::start_sync | extracted |  |
| 1725 | Journal::sync | extracted |  |
| 1739 | Journal::snapshot | extracted |  |
| 1747 | Journal::size | extracted |  |
| 1756 | Journal::append | extracted |  |
| 1765 | Journal::append_many | extracted |  |
| 1775 | Journal::prepare_append | extracted |  |
| 1783 | Journal::append_prepared | extracted |  |
| 1793 | Journal::pruning_boundary | extracted |  |
| 1806 | Journal::prune | extracted |  |
| 1819 | Journal::destroy | extracted |  |
| 1835 | Reader::validate_readable | not selected |  |
| 1847 | Reader::locate_group | not selected |  |
| 1868 | Reader::read_many_inner | blocked | storage/src/journal/contiguous/fixed.rs:1906:37: 1906:86: a call result that keeps mutable borrows alive must hold one reference into one argument |
| 1934 | Reader::locate | not selected |  |
| 1948 | Reader::read_miss | not selected |  |
| 1961 | Reader::probe_items | blocked | storage/src/journal/contiguous/fixed.rs:2009:20: 2009:33: a value of type std::option::Option<&usize> keeps a mutable borrow, and no hand model says what it leaves in the borrowed place (an instance of Commonware.Std.Lends for core.option.Option) |
| 2030 | Contiguous::bounds | not selected |  |
| 2034 | Contiguous::read | blocked | storage/src/journal/mod.rs:81:1: 81:73: type core::cell::RefCell has state that can change behind a shared reference (core::cell::RefCell > core::cell::Cell): list a type of this chain under cells when its Lean model does not copy that state |
| 2044 | Contiguous::read_many | blocked | storage/src/journal/contiguous/fixed.rs:1906:37: 1906:86: a call result that keeps mutable borrows alive must hold one reference into one argument |
| 2053 | Contiguous::try_read_sync | blocked | storage/src/journal/mod.rs:81:1: 81:73: type core::cell::RefCell has state that can change behind a shared reference (core::cell::RefCell > core::cell::Cell): list a type of this chain under cells when its Lean model does not copy that state |
| 2063 | Contiguous::try_read_many_sync | blocked | storage/src/journal/contiguous/fixed.rs:2009:20: 2009:33: a value of type std::option::Option<&usize> keeps a mutable borrow, and no hand model says what it leaves in the borrowed place (an instance of Commonware.Std.Lends for core.option.Option) |
| 2067 | Contiguous::replay | blocked | local trait commonware_storage.journal.contiguous.BatchDecoder: class extraction is not implemented, list it under opaque |
| 2087 | Contiguous::bounds | not selected |  |
| 2091 | Contiguous::read | blocked | storage/src/journal/mod.rs:81:1: 81:73: type core::cell::RefCell has state that can change behind a shared reference (core::cell::RefCell > core::cell::Cell): list a type of this chain under cells when its Lean model does not copy that state |
| 2095 | Contiguous::read_many | blocked | storage/src/journal/mod.rs:81:1: 81:73: type core::cell::RefCell has state that can change behind a shared reference (core::cell::RefCell > core::cell::Cell): list a type of this chain under cells when its Lean model does not copy that state |
| 2099 | Contiguous::try_read_sync | blocked | storage/src/journal/mod.rs:81:1: 81:73: type core::cell::RefCell has state that can change behind a shared reference (core::cell::RefCell > core::cell::Cell): list a type of this chain under cells when its Lean model does not copy that state |
| 2103 | Contiguous::try_read_many_sync | blocked | storage/src/journal/contiguous/fixed.rs:2009:20: 2009:33: a value of type std::option::Option<&usize> keeps a mutable borrow, and no hand model says what it leaves in the borrowed place (an instance of Commonware.Std.Lends for core.option.Option) |
| 2107 | Contiguous::replay | blocked | local trait commonware_storage.journal.contiguous.BatchDecoder: class extraction is not implemented, list it under opaque |
| 2126 | Mutable::append | not selected |  |
| 2130 | Mutable::append_many | not selected |  |
| 2134 | Mutable::prune | not selected |  |
| 2138 | Mutable::prune_target | not selected |  |
| 2145 | Mutable::start_sync | not selected |  |
| 2149 | Mutable::commit | not selected |  |
| 2153 | Mutable::sync | not selected |  |
| 2157 | Mutable::destroy | not selected |  |
| 2166 | Snapshottable::snapshot | not selected |  |
| 2174 | BackingRecovery::bounds | not selected |  |
| 2178 | BackingRecovery::read | not selected |  |
| 2182 | BackingRecovery::reset | not selected |  |
| 2186 | BackingRecovery::finish | not selected |  |
| 2196 | Backing_E::recover | not selected |  |
| 2205 | Backing_E::clear | not selected |  |
| 2216 | Backing_E::span | not selected |  |

### storage/src/journal/contiguous/mod.rs

extracted 4, opaque 0, erased 0, not selected 5, blocked 3

| line | function | status | detail |
| --- | --- | --- | --- |
| 32 | contiguous::batch_count_to_blob_boundary | extracted |  |
| 52 | contiguous::position_to_blob | extracted |  |
| 57 | contiguous::blob_first_position | extracted |  |
| 63 | contiguous::blob_end_position | not selected |  |
| 89 | Decoded::failed | not selected |  |
| 124 | ReplayStreamState::next | blocked | storage/src/journal/contiguous/mod.rs:124:5: 124:77: mir_built was already stolen |
| 159 | contiguous::replay_stream_from_states | blocked | local trait commonware_storage.journal.contiguous.BatchDecoder: class extraction is not implemented, list it under opaque |
| 178 | Eq::assert_fields_are_eq | not selected |  |
| 191 | IntoIterator::into_iter | not selected |  |
| 272 | Many::len | extracted |  |
| 280 | Many::is_empty | not selected |  |
| 336 | Mutable::prune_target | blocked | local trait commonware_storage.journal.contiguous.Mutable: class extraction is not implemented, list it under opaque |

### storage/src/journal/durability.rs

extracted 6, opaque 0, erased 0, not selected 0, blocked 0

| line | function | status | detail |
| --- | --- | --- | --- |
| 17 | Barrier::new | extracted |  |
| 25 | Barrier::boundary | extracted |  |
| 31 | Barrier::observe | extracted |  |
| 50 | Barrier::settled | extracted |  |
| 55 | Barrier::mark_durable | extracted |  |
| 63 | Barrier::record | extracted |  |

### storage/src/journal/mod.rs

extracted 1, opaque 0, erased 0, not selected 0, blocked 1

| line | function | status | detail |
| --- | --- | --- | --- |
| 22 | From_commonware_storage_metadata_Error::from | extracted |  |
| 88 | journal::decode_sync | blocked | storage/src/journal/mod.rs:81:1: 81:73: type core::cell::RefCell has state that can change behind a shared reference (core::cell::RefCell > core::cell::Cell): list a type of this chain under cells when its Lean model does not copy that state |

### storage/src/metadata/mod.rs

extracted 1, opaque 0, erased 0, not selected 1, blocked 0

| line | function | status | detail |
| --- | --- | --- | --- |
| 75 | From_commonware_runtime_Error::from | extracted |  |
| 84 | Clone::clone | not selected |  |

### storage/src/metadata/storage.rs

extracted 35, opaque 0, erased 0, not selected 0, blocked 1

| line | function | status | detail |
| --- | --- | --- | --- |
| 25 | Info::new | extracted |  |
| 41 | Wrapper::new | extracted |  |
| 52 | Wrapper::empty | extracted |  |
| 99 | Inner::init | extracted |  |
| 158 | Inner::load | extracted |  |
| 233 | Inner::normalize | extracted |  |
| 247 | Inner::get | extracted |  |
| 252 | Inner::get_mut | extracted |  |
| 267 | Inner::clear | extracted |  |
| 277 | Inner::put | extracted |  |
| 296 | Inner::upsert | extracted |  |
| 312 | Inner::remove | extracted |  |
| 326 | Inner::keys | extracted |  |
| 331 | Inner::retain | extracted |  |
| 345 | Inner::wait_for_pending | extracted |  |
| 358 | Inner::sync | extracted |  |
| 365 | Inner::start_sync | extracted |  |
| 371 | Inner::write_next_version | extracted |  |
| 585 | Inner::record_pending | extracted |  |
| 596 | Inner::destroy | extracted |  |
| 629 | Debug::fmt | blocked | storage/src/metadata/storage.rs:630:9: 630:35: a value of type std::fmt::DebugStruct<'_, '_> keeps a mutable borrow, and no hand model says what it leaves in the borrowed place (an instance of Commonware.Std.Lends for core.fmt.builders.DebugStruct) |
| 638 | Metadata::init | extracted |  |
| 643 | Metadata::get | extracted |  |
| 648 | Metadata::get_mut | extracted |  |
| 654 | Metadata::clear | extracted |  |
| 663 | Metadata::put | extracted |  |
| 671 | Metadata::put_sync | extracted |  |
| 678 | Metadata::upsert | extracted |  |
| 686 | Metadata::upsert_sync | extracted |  |
| 696 | Metadata::remove | extracted |  |
| 701 | Metadata::keys | extracted |  |
| 706 | Metadata::retain | extracted |  |
| 711 | Metadata::sync | extracted |  |
| 723 | Metadata::start_sync | extracted |  |
| 730 | Metadata::wait_for_sync | extracted |  |
| 739 | Metadata::destroy | extracted |  |
