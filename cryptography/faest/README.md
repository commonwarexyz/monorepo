# commonware-cryptography-faest

[![Crates.io](https://img.shields.io/crates/v/commonware-cryptography-faest.svg)](https://crates.io/crates/commonware-cryptography-faest)
[![Docs.rs](https://docs.rs/commonware-cryptography-faest/badge.svg)](https://docs.rs/commonware-cryptography-faest)

Post-quantum symmetric-key signatures implementing all 12 FAEST v3.0 (NIST Round 3) parameter sets,
accelerated on `x86v4c` (VAES and VPCLMULQDQ) via `commonware-cryptography-aes` and
`commonware-simd` with a constant-time bitsliced portable fallback on all other targets.

## Status

`commonware-cryptography-faest` is **ALPHA** software and is not yet recommended for production use.
Developers should expect breaking changes and occasional instability.
