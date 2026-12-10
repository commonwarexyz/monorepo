<!-- Provenance: extractor 0.0.1, rustc 1.102.0-nightly (3ef0c22cd 2026-11-11), targets.toml sip128 5dc9a3a32ca32597a1d59f6e3bb9ab2b -->
## commonware_cryptography

### cryptography/src/crc32/mod.rs

extracted 1, opaque 0, erased 0, not selected 14, blocked 3

| line | function | status | detail |
| --- | --- | --- | --- |
| 51 | Debug::fmt | blocked | cryptography/src/crc32/mod.rs:53:5: 53:28: std::fmt::Debug of crc_fast::Digest: rustc chose <crc_fast::Digest as std::fmt::Debug>, which no hand model has an instance of: a declared instance would leave its fmt uninterpreted, where Rust runs it (a panic message, unwrap, expect, format!) (exact.rs fmt_model) |
| 57 | Default::default | not selected |  |
| 69 | Crc32::checksum | extracted |  |
| 74 | Crc32::resume | not selected |  |
| 86 | Hasher::hash | not selected |  |
| 94 | Hasher::hash_pair | not selected |  |
| 102 | Hasher::update | not selected |  |
| 107 | Hasher::finalize | not selected |  |
| 114 | From_RefDigest::from | not selected |  |
| 132 | Digest::as_u32 | not selected |  |
| 138 | Write::write | not selected |  |
| 146 | Read::read_cfg | not selected |  |
| 161 | From_U32::from | not selected |  |
| 167 | AsRef_Slice::as_ref | not selected |  |
| 174 | Deref::deref | not selected |  |
| 180 | Debug::fmt | blocked | cryptography/src/crc32/mod.rs:181:20: 181:22: std::fmt::Display of commonware_formatting::Hex<&[u8; 4]>: rustc chose <commonware_formatting::Hex<T> as std::fmt::Display>, which no hand model has an instance of: a declared instance would leave its fmt uninterpreted, where Rust runs it (a panic message, unwrap, expect, format!) (exact.rs fmt_model) |
| 186 | Display::fmt | not selected |  |
| 196 | Random::random | blocked | cryptography/src/crc32/mod.rs:198:9: 198:35: drops from rustc: a panic that unwinds out of rand_core::Rng::fill_bytes drops a value of type impl CryptoRng that the call borrows by &mut: Rust drops it as the callee left it, and the model has its value from before the call, and it is a method of a trait whose impl rustc does not resolve to a function of this crate that takes them as its lent, and whose class field takes no lent (LENT_METHODS) |
