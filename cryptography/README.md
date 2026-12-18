# commonware-cryptography

[![Crates.io](https://img.shields.io/crates/v/commonware-cryptography.svg)](https://crates.io/crates/commonware-cryptography)
[![Docs.rs](https://docs.rs/commonware-cryptography/badge.svg)](https://docs.rs/commonware-cryptography)

Use this crate for the shared traits and algorithms. A library that only needs a bound like
`H: Hasher` can depend on `commonware-cryptography-traits` alone. Code that needs a single
algorithm can use its crate directly.

## Choosing a hash implementation

```rust
use commonware_cryptography::{Hasher, Sha256, sha2::native};

let parts: &[&[u8]] = &[b"hello", b" world"];
let digest = Sha256::hash(parts);
assert_eq!(native::Sha256::hash(parts), digest);
```

| Algorithm | Platform type | Commonware type |
| --- | --- | --- |
| BLAKE3 | `Blake3` | `blake3::native::Blake3` |
| SHA-256 | `Sha256` | `sha2::native::Sha256` |
| SHA-512 | `Sha512` | `sha2::native::Sha512` |
| Keccak-256 | `Keccak256` | `keccak::native::Keccak256` |
| SHA3-256 | | `keccak::native::Sha3_256`, also exported as `Sha3_256` |

Each type uses the same implementation at every stability level that exposes it. Both backends
of an algorithm produce the same digest type. Keccak-256 and SHA3-256 use different domain
suffixes and distinct digest types.

The native types are ALPHA. The platform `Blake3` and `Sha256` types are BETA. The BLAKE3,
SHA-2 and Keccak crates enable `platform` by default. For a native-only build, disable default
features and enable `std` separately for runtime CPU detection. Another dependency can enable
`platform` again. This adds the platform types without redirecting calls on the native ones.

## Status

Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.
