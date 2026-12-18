# commonware-cryptography-blake3

[![Crates.io](https://img.shields.io/crates/v/commonware-cryptography-blake3.svg)](https://crates.io/crates/commonware-cryptography-blake3)
[![Docs.rs](https://docs.rs/commonware-cryptography-blake3/badge.svg)](https://docs.rs/commonware-cryptography-blake3)

Compute keyed and unkeyed BLAKE3 hashes, derive keys, and read variable-length output.

## Using the Commonware implementation

```rust
use commonware_cryptography_blake3::native::Blake3;
use commonware_cryptography_traits::Hasher;

let digest = Blake3::hash(&[b"abc"]);
```

The `native` module also contains the low-level BLAKE3 functions. The default `platform`
feature adds `Blake3` at the crate root. Both implementations use the same digest type
for a given algorithm.

## Status

Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.
