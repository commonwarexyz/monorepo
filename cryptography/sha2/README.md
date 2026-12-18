# commonware-cryptography-sha2

[![Crates.io](https://img.shields.io/crates/v/commonware-cryptography-sha2.svg)](https://crates.io/crates/commonware-cryptography-sha2)
[![Docs.rs](https://docs.rs/commonware-cryptography-sha2/badge.svg)](https://docs.rs/commonware-cryptography-sha2)

Compute SHA-256 and SHA-512 digests (FIPS 180-4) for buffers, streams, and batches of messages.

## Using the Commonware implementation

```rust
use commonware_cryptography_sha2::native::{Sha256, Sha512};
use commonware_cryptography_traits::Hasher;

let first = Sha256::hash(&[b"abc"]);
let second = Sha512::hash(&[b"abc"]);
```

The `native` module also contains the low-level SHA-256 and SHA-512 functions. The default `platform`
feature adds `Sha256` and `Sha512` at the crate root. Both implementations use the same digest type
for a given algorithm.

## Status

Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.
