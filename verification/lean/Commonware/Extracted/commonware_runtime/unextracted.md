<!-- Provenance: extractor 0.0.1, rustc 1.102.0-nightly (3ef0c22cd 2026-11-11), targets.toml sip128 5dc9a3a32ca32597a1d59f6e3bb9ab2b -->
### commonware_runtime

| defined in | Lean name or instance | Rust item | status |
| --- | --- | --- | --- |
| commonware_runtime | commonware_runtime.Blob | trait Blob | generated class |
| commonware_runtime | commonware_runtime.Clock | trait Clock | generated class |
| commonware_runtime | commonware_runtime.Storage | trait Storage | generated class |
| commonware_runtime | commonware_runtime.Supervisor | trait Supervisor | generated class |
| commonware_runtime | commonware_runtime.utils.buffer.paged.cache.CacheRef.read_after_page_fault | fn utils::buffer::paged::cache::CacheRef::read_after_page_fault: for<'a, 'b, 'c> fn(&'a utils::buffer::paged::cache::CacheRef, &'b std::sync::Arc<B>, u64, &'c mut bytes::buf::UninitSlice, u64) -> impl futures::Future<Output = std::result::Result<usize, Error>> | declared: no behaviour |
| commonware_runtime | commonware_runtime.utils.buffer.paged.view.View.read_into_slots | fn utils::buffer::paged::view::View::<'_, B>::read_into_slots: for<'a, 'b> fn(&'a utils::buffer::paged::view::View<'_, B>, &'b mut [u8], impl ExactSizeIterator<Item = (u64, usize)> + Clone) -> impl futures::Future<Output = std::result::Result<usize, Error>> | declared: no behaviour |
| commonware_runtime | commonware_runtime.utils.buffer.paged.view.View.try_read_many_sync_into | fn utils::buffer::paged::view::View::<'_, B>::try_read_many_sync_into: for<'a, 'b, 'c> fn(&'a utils::buffer::paged::view::View<'_, B>, &'b mut [u8], &'c [u64], std::num::NonZero<usize>) -> std::vec::Vec<usize> | declared: no behaviour |
| commonware_runtime | commonware_runtime.utils.buffer.paged.view.View.try_read_ranges_sync_into | fn utils::buffer::paged::view::View::<'_, B>::try_read_ranges_sync_into: for<'a, 'b, 'c> fn(&'a utils::buffer::paged::view::View<'_, B>, &'b mut [u8], &'c [(u64, usize)]) -> std::vec::Vec<usize> | declared: no behaviour |
| commonware_runtime | commonware_runtime.utils.handle.Handle | type utils::handle::Handle | written directly: Std/Handle.lean |
| commonware_runtime | commonware_runtime.utils.handle.Handle.await | helper: await of a future that is a data type | written directly: Std/Handle.lean |
| commonware_runtime | commonware_runtime.utils.handle.Handle.drop | helper: the drop of a value whose type has a drop model | written directly: Std/HandleDrop.lean |
| commonware_runtime | commonware_runtime.utils.handle.Handle.from_future | fn utils::handle::Handle::<T>::from_future: fn(F) -> utils::handle::Handle<T> | written directly: Std/Handle.lean |
| commonware_runtime | commonware_runtime.utils.handle.Handle.ready | fn utils::handle::Handle::<T>::ready: fn(std::result::Result<T, Error>) -> utils::handle::Handle<T> | written directly: Std/Handle.lean |
| commonware_runtime | instance <utils::handle::Handle<()> as futures::Future> | impl <utils::handle::Handle<T> as futures::Future> | declared: associated types only, methods are separate declarations |

Items of other crates, by the crate that defines them. externals.txt names each one.

| crate | written directly | declared |
| --- | --- | --- |
| Commonware | 3 | 5 |
| ahash | 4 | 0 |
| alloc | 40 | 11 |
| bytes | 11 | 3 |
| core | 307 | 57 |
| futures_util | 3 | 2 |
| lock_api | 18 | 0 |
| parking_lot | 0 | 3 |
| std | 0 | 1 |
