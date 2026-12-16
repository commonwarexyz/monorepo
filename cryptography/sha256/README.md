# commonware-cryptography-sha256

[![Crates.io](https://img.shields.io/crates/v/commonware-cryptography-sha256.svg)](https://crates.io/crates/commonware-cryptography-sha256)
[![Docs.rs](https://docs.rs/commonware-cryptography-sha256/badge.svg)](https://docs.rs/commonware-cryptography-sha256)

Compress one SHA-256 block per independent state. The caller supplies the chaining
words and prepares each 64-byte block, including any padding and length field.
For hashing arbitrary messages, use `commonware_cryptography::Sha256`.

- `compress_many` processes one state per 32-bit SIMD lane. On x86v4c,
  `compress_many_x86_v4c` uses AVX-512 ternary logic for the same layout.
- `compress_neon` and `compress_sha_ni` interleave independent streams using Arm and
  x86 SHA-256 instructions. Each stream occupies two four-word state registers.

The crate supports `no_std` with default features disabled.

## Status

Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.
