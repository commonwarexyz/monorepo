# commonware-cryptography-keccak

[![Crates.io](https://img.shields.io/crates/v/commonware-cryptography-keccak.svg)](https://crates.io/crates/commonware-cryptography-keccak)
[![Docs.rs](https://docs.rs/commonware-cryptography-keccak/badge.svg)](https://docs.rs/commonware-cryptography-keccak)

The 24-round `Keccak-f[1600]` permutation and the SHAKE128, SHAKE256, SHA3-256 and SHA3-512
functions built on it (FIPS 202). The crate supports `no_std` with default features disabled.

Use `Shake` to absorb a message in parts and read any number of output bytes. The
`shake256` and `sha3_256` helpers hash the concatenation of their inputs. These functions
apply the domain suffix and padding. To hash on a selected SIMD backend, pass
`Sha3 { parts, output }` to `simd.execute`. A 32-byte output selects SHA3-256 and
a 64-byte output selects SHA3-512.

For schemes that assemble their own blocks, the raw permutation takes 25 words and
leaves padding and batching to the caller.

- `permute` operates on one state in scalar registers.
- `permute_many` operates on one state per 64-bit SIMD lane.
- `permute_hybrid` advances two Armv9 lanes and one scalar state together.

## Status

Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.
