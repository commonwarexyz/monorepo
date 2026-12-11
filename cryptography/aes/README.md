# commonware-cryptography-aes

[![Crates.io](https://img.shields.io/crates/v/commonware-cryptography-aes.svg)](https://crates.io/crates/commonware-cryptography-aes)
[![Docs.rs](https://docs.rs/commonware-cryptography-aes/badge.svg)](https://docs.rs/commonware-cryptography-aes)

Constant-time AES-128/192/256 (FIPS 197) and extended-block Rijndael-192/256 encryption.
AES-128/192/256 block encryption and tweaked AES-CTR batches are accelerated with 4-way VAES on
`x86v4c` via `commonware-simd`. Extended-block Rijndael-192/256 and all other targets run a
table-free bitsliced constant-time portable implementation.

## Status

`commonware-cryptography-aes` is **ALPHA** software and is not yet recommended for production use.
Developers should expect breaking changes and occasional instability.
