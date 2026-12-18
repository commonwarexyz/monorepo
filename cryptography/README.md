# commonware-cryptography

[![Crates.io](https://img.shields.io/crates/v/commonware-cryptography.svg)](https://crates.io/crates/commonware-cryptography)
[![Docs.rs](https://docs.rs/commonware-cryptography/badge.svg)](https://docs.rs/commonware-cryptography)

Generate keys, sign arbitrary messages, and deterministically verify untrusted signatures.

## Choosing a hasher

Import `commonware_cryptography::Hasher` and select an implementation by crate.

| Hash | Commonware implementation |
| --- | --- |
| BLAKE3 | `commonware_cryptography_blake3::Blake3` |
| SHA-256 and SHA-512 | `commonware_cryptography_sha2::{Sha256, Sha512}` |
| Keccak-256 and SHA3-256 | `commonware_cryptography_keccak::{Keccak256, Sha3_256}` |
| CRC-32C | `commonware_cryptography_crc::Crc32` |

The existing `Blake3`, `Sha256`, `Sha512` and `Keccak256` types in this crate use the
same digest types as their standalone counterparts. Use CRC-32C only for error detection.

## Status

Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.