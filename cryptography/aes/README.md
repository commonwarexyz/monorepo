# commonware-cryptography-aes

[![Crates.io](https://img.shields.io/crates/v/commonware-cryptography-aes.svg)](https://crates.io/crates/commonware-cryptography-aes)
[![Docs.rs](https://docs.rs/commonware-cryptography-aes/badge.svg)](https://docs.rs/commonware-cryptography-aes)

Constant-time AES-128/192/256 (FIPS 197) and extended-block Rijndael-192/256 encryption.
AES key expansion, block encryption and tweaked CTR batches use VAES on `x86v4c` and
the Arm AES instructions on NEON and Armv9 through `commonware-simd`. Extended-block
Rijndael and the AES fallback use a table-free bitsliced implementation.

## Status

Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.
