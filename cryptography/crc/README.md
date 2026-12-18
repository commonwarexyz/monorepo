# commonware-cryptography-crc

[![Crates.io](https://img.shields.io/crates/v/commonware-cryptography-crc.svg)](https://crates.io/crates/commonware-cryptography-crc)
[![Docs.rs](https://docs.rs/commonware-cryptography-crc/badge.svg)](https://docs.rs/commonware-cryptography-crc)

Compute CRC-32C (Castagnoli) checksums for buffers and streams.

Use `checksum` and `extend` for raw checksums. Import `commonware_cryptography_crc::Crc32`
for the `commonware_cryptography::Hasher` interface. Its `Digest` stores four bytes in
big-endian order.

## Status

Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.
