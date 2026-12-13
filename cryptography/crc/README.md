# commonware-cryptography-crc

[![Crates.io](https://img.shields.io/crates/v/commonware-cryptography-crc.svg)](https://crates.io/crates/commonware-cryptography-crc)
[![Docs.rs](https://docs.rs/commonware-cryptography-crc/badge.svg)](https://docs.rs/commonware-cryptography-crc)

Compute CRC-32C (Castagnoli) checksums for accidental error detection.
The checksum starts at zero. Pass the last checksum to `extend` to continue a stream.

```rust
use commonware_cryptography_crc::{checksum, extend};

let prefix = checksum(b"1234");
assert_eq!(extend(prefix, b"56789"), 0xe306_9283);
```

Native backends combine independent CRC instruction streams with carry-less
multiplication on long inputs. Short inputs use CRC instructions directly.
The scalar backend uses a byte lookup table.

With `commonware-simd/std`, dispatch detects CPU features at runtime. When
the dependency graph leaves that feature disabled, dispatch uses the target
features enabled at compile time.
