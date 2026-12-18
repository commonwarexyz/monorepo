# commonware-cryptography-keccak

[![Crates.io](https://img.shields.io/crates/v/commonware-cryptography-keccak.svg)](https://crates.io/crates/commonware-cryptography-keccak)
[![Docs.rs](https://docs.rs/commonware-cryptography-keccak/badge.svg)](https://docs.rs/commonware-cryptography-keccak)

Compute SHA3-256, SHA3-512, SHAKE128, and SHAKE256 (FIPS 202) or apply `Keccak-f[1600]` directly.

## Using the Commonware implementation

```rust
use commonware_cryptography_keccak::native::{Keccak256, Sha3_256};
use commonware_cryptography_traits::Hasher;

let first = Keccak256::hash(&[b"abc"]);
let second = Sha3_256::hash(&[b"abc"]);
```

The `native` module also contains the low-level Keccak-256 and SHA3-256 functions. The default `platform`
feature adds `Keccak256` at the crate root. Both implementations use the same digest type
for a given algorithm.

## Status

Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.
