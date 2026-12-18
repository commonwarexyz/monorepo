# commonware-cryptography-keccak

[![Crates.io](https://img.shields.io/crates/v/commonware-cryptography-keccak.svg)](https://crates.io/crates/commonware-cryptography-keccak)
[![Docs.rs](https://docs.rs/commonware-cryptography-keccak/badge.svg)](https://docs.rs/commonware-cryptography-keccak)

Compute SHA3-256, SHA3-512, SHAKE128, and SHAKE256 (FIPS 202) or apply `Keccak-f[1600]` directly.

Import `commonware_cryptography_keccak::{Sha3_256, Keccak256}` for the
`commonware_cryptography::Hasher` interface. They use distinct domain suffixes and digest
types. The low-level `Hasher` can also return either digest without consuming its state.

## Status

Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.
