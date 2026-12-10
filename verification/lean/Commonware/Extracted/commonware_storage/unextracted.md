<!-- Provenance: extractor 0.0.1, rustc 1.102.0-nightly (3ef0c22cd 2026-11-11), targets.toml sip128 a3534c918db2788a0a5d3234c6440162 -->
### commonware_storage

| defined in | Lean name or instance | Rust item | status |
| --- | --- | --- | --- |
| commonware_runtime | commonware_runtime.utils.handle.Handle | type commonware_runtime::Handle | written directly: Std/Handle.lean |
| commonware_runtime | commonware_runtime.utils.handle.Handle.await | helper: await of a future that is a data type | written directly: Std/Handle.lean |
| commonware_runtime | commonware_runtime.utils.handle.Handle.drop | helper: the drop of a value whose type has a drop model | written directly: Std/HandleDrop.lean |
| commonware_runtime | commonware_runtime.utils.handle.Handle.from_future | fn commonware_runtime::Handle::<T>::from_future: fn(F) -> commonware_runtime::Handle<T> | written directly: Std/Handle.lean |
| commonware_runtime | commonware_runtime.utils.handle.Handle.ready | fn commonware_runtime::Handle::<T>::ready: fn(std::result::Result<T, commonware_runtime::Error>) -> commonware_runtime::Handle<T> | written directly: Std/Handle.lean |
| commonware_runtime | instance <commonware_runtime::Handle<()> as futures::Future> | impl <commonware_runtime::Handle<T> as futures::Future> | declared: associated types only, methods are separate declarations |

Items of other crates, by the crate that defines them. externals.txt names each one.

| crate | written directly | declared |
| --- | --- | --- |
| Commonware | 1 | 3 |
| alloc | 69 | 5 |
| bytes | 3 | 1 |
| core | 265 | 39 |
| futures_util | 7 | 1 |
| std | 7 | 1 |
