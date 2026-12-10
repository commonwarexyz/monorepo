<!-- Provenance: extractor 0.0.1, rustc 1.102.0-nightly (3ef0c22cd 2026-11-11), targets-survey.toml sip128 f7c4563b8cff3a606f1c21b392af3e23 -->
### commonware_runtime

| defined in | Lean name or instance | Rust item | status |
| --- | --- | --- | --- |
| commonware_runtime | commonware_runtime.Blob | trait Blob | generated class |
| commonware_runtime | commonware_runtime.Clock | trait Clock | generated class |
| commonware_runtime | commonware_runtime.Storage | trait Storage | generated class |
| commonware_runtime | commonware_runtime.iobuf.bufs.advance_chunked_front | fn iobuf::bufs::advance_chunked_front: for<'a> fn(&'a mut std::collections::VecDeque<B>, usize) | declared: no behaviour |
| commonware_runtime | commonware_runtime.iobuf.bufs.advance_small_chunks | fn iobuf::bufs::advance_small_chunks: for<'a> fn(&'a mut [B], usize) -> bool | declared: no behaviour |
| commonware_runtime | commonware_runtime.iobuf.bufs.copy_to_bytes_chunked | fn iobuf::bufs::copy_to_bytes_chunked: for<'a, 'b> fn(&'a mut std::collections::VecDeque<B>, usize, &'b str) -> (bytes::Bytes, bool) | declared: no behaviour |
| commonware_runtime | commonware_runtime.iobuf.bufs.copy_to_bytes_small_chunks | fn iobuf::bufs::copy_to_bytes_small_chunks: for<'a, 'b> fn(&'a mut [B; N], usize, &'b str) -> (bytes::Bytes, bool) | declared: no behaviour |
| commonware_runtime | commonware_runtime.utils.buffer.paged.cache.CacheRef.cache_pages | fn utils::buffer::paged::cache::CacheRef::cache_pages: for<'a> fn(&'a utils::buffer::paged::cache::CacheRef, u64, impl Iterator<Item = &'a [u8]>, u64) -> usize | declared: no behaviour |
| commonware_runtime | commonware_runtime.utils.buffer.paged.cache.CacheRef.read_after_miss | fn utils::buffer::paged::cache::CacheRef::read_after_miss: for<'a, 'b, 'c> fn(&'a utils::buffer::paged::cache::CacheRef, &'b std::sync::Arc<B>, u64, &'c mut bytes::buf::UninitSlice, u64) -> impl futures::Future<Output = std::result::Result<(), Error>> | declared: no behaviour |
| commonware_runtime | commonware_runtime.utils.buffer.paged.cache.CacheRef.read_cached | fn utils::buffer::paged::cache::CacheRef::read_cached: for<'a, 'b> fn(&'a utils::buffer::paged::cache::CacheRef, u64, &'b mut bytes::buf::UninitSlice, u64) -> usize | declared: no behaviour |
| commonware_runtime | commonware_runtime.utils.buffer.paged.read.PageReader.start_batch | fn utils::buffer::paged::read::PageReader::<B>::start_batch: for<'a> fn(&'a utils::buffer::paged::read::PageReader<B>, u64) -> impl futures::Future<Output = std::result::Result<std::option::Option<utils::buffer::paged::read::Inflight>, Error>> | declared: no behaviour |
| commonware_runtime | commonware_runtime.utils.buffer.paged.view.View.read_into_slots | fn utils::buffer::paged::view::View::<'_, B>::read_into_slots: for<'a, 'b> fn(&'a utils::buffer::paged::view::View<'_, B>, &'b mut [u8], impl ExactSizeIterator<Item = (u64, usize)> + Clone) -> impl futures::Future<Output = std::result::Result<usize, Error>> | declared: no behaviour |
| commonware_runtime | commonware_runtime.utils.buffer.paged.view.View.try_read_many_sync_into | fn utils::buffer::paged::view::View::<'_, B>::try_read_many_sync_into: for<'a, 'b, 'c> fn(&'a utils::buffer::paged::view::View<'_, B>, &'b mut [u8], &'c [u64], std::num::NonZero<usize>) -> std::vec::Vec<usize> | declared: no behaviour |
| commonware_runtime | commonware_runtime.utils.buffer.paged.view.View.try_read_ranges_sync_into | fn utils::buffer::paged::view::View::<'_, B>::try_read_ranges_sync_into: for<'a, 'b, 'c> fn(&'a utils::buffer::paged::view::View<'_, B>, &'b mut [u8], &'c [(u64, usize)]) -> std::vec::Vec<usize> | declared: no behaviour |
| commonware_runtime | commonware_runtime.utils.buffer.paged.writer.Writer.append_full_pages | fn utils::buffer::paged::writer::Writer::<B, Phase>::append_full_pages: for<'a, 'b, 'c> fn(&'a utils::buffer::paged::writer::Writer<B, Phase>, impl Iterator<Item = &'a IoBuf> + Clone, std::option::Option<&'b utils::buffer::paged::ActiveChecksum>, &'c mut iobuf::bufs::IoBufs) | declared: no behaviour |
| commonware_runtime | commonware_runtime.utils.buffer.paged.writer.Writer.append_owned | fn utils::buffer::paged::writer::Writer::<B, Phase>::append_owned: fn(utils::buffer::paged::writer::Writer<B, Phase>, iobuf::buf::IoBuf) -> impl futures::Future<Output = std::result::Result<(utils::buffer::paged::writer::Writer<B, Phase>, u64), Error>> | declared: no behaviour |
| commonware_runtime | commonware_runtime.utils.buffer.paged.writer.Writer.flush_internal | fn utils::buffer::paged::writer::Writer::<B, Phase>::flush_internal: for<'a> fn(&'a mut utils::buffer::paged::writer::Writer<B, Phase>, bool, bool) -> impl futures::Future<Output = std::result::Result<bool, Error>> | declared: no behaviour |
| commonware_runtime | commonware_runtime.utils.buffer.paged.writer.Writer.recoverable_prefix_len_at_most | fn utils::buffer::paged::writer::Writer::<B, Phase>::recoverable_prefix_len_at_most: for<'a> fn(&'a utils::buffer::paged::writer::Writer<B, Phase>, u64, u64, std::num::NonZero<usize>, ReadOptions) -> impl futures::Future<Output = std::result::Result<u64, Error>> | declared: no behaviour |
| commonware_runtime | commonware_runtime.utils.buffer.paged.writer.Writer.sync | fn utils::buffer::paged::writer::Writer::<B, Phase>::sync: fn(utils::buffer::paged::writer::Writer<B, Phase>) -> impl futures::Future<Output = std::result::Result<utils::buffer::paged::writer::Writer<B, Phase>, Error>> | declared: no behaviour |
| commonware_runtime | commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.shrink | fn utils::buffer::paged::writer::Writer::<B, utils::buffer::paged::writer::Recovering>::shrink: fn(utils::buffer::paged::writer::Writer<B, utils::buffer::paged::writer::Recovering>, u64) -> impl futures::Future<Output = std::result::Result<utils::buffer::paged::writer::Writer<B, utils::buffer::paged::writer::Recovering>, Error>> | declared: no behaviour |
| commonware_runtime | commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.«open» | fn utils::buffer::paged::writer::Writer::<B, utils::buffer::paged::writer::Recovering>::open: fn(B, u64, usize, utils::buffer::paged::cache::CacheRef) -> impl futures::Future<Output = std::result::Result<utils::buffer::paged::writer::Writer<B, utils::buffer::paged::writer::Recovering>, Error>> | declared: no behaviour |
| commonware_runtime | commonware_runtime.utils.supervision.Tree | type utils::supervision::Tree | declared: no behaviour |
| commonware_runtime | commonware_runtime.utils.supervision.Tree.abort | fn utils::supervision::Tree::abort: for<'a> fn(&'a std::sync::Arc<utils::supervision::Tree>) | declared: no behaviour |
| commonware_utils | commonware_utils.sync.exclusive.Exclusive | type commonware_utils::sync::Exclusive | declared: no behaviour |

Items of other crates, by the crate that defines them. externals.txt names each one.

| crate | written directly | declared |
| --- | --- | --- |
| Commonware | 2 | 5 |
| ahash | 4 | 0 |
| alloc | 36 | 13 |
| bytes | 9 | 2 |
| core | 271 | 44 |
| futures_core | 3 | 0 |
| futures_util | 3 | 0 |
| lock_api | 10 | 0 |
| parking_lot | 0 | 5 |
| std | 0 | 1 |
| tokio | 1 | 0 |
