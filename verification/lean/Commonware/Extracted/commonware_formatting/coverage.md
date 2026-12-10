<!-- Provenance: extractor 0.0.1, rustc 1.102.0-nightly (3ef0c22cd 2026-11-11), targets.toml sip128 a3534c918db2788a0a5d3234c6440162 -->
## commonware_formatting

### formatting/src/lib.rs

extracted 1, opaque 0, erased 0, not selected 1, blocked 4

| line | function | status | detail |
| --- | --- | --- | --- |
| 21 | commonware_formatting::hex | extracted |  |
| 27 | commonware_formatting::from_hex | blocked | formatting/src/lib.rs:29:27: 29:50: unsupported constant of type char |
| 57 | From_T::from | not selected |  |
| 63 | Display::fmt | blocked | formatting/src/lib.rs:86:30: 86:65: call of unsafe function core::str::converts::from_utf8_unchecked, which is not listed under unsafe_models |
| 69 | Debug::fmt | blocked | formatting/src/lib.rs:86:30: 86:65: call of unsafe function core::str::converts::from_utf8_unchecked, which is not listed under unsafe_models |
| 78 | commonware_formatting::write_hex | blocked | formatting/src/lib.rs:86:30: 86:65: call of unsafe function core::str::converts::from_utf8_unchecked, which is not listed under unsafe_models |
