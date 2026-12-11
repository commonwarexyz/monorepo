# commonware-cryptography-faest

[![Crates.io](https://img.shields.io/crates/v/commonware-cryptography-faest.svg)](https://crates.io/crates/commonware-cryptography-faest)
[![Docs.rs](https://docs.rs/commonware-cryptography-faest/badge.svg)](https://docs.rs/commonware-cryptography-faest)

Post-quantum signatures for all 12 FAEST v3.0 parameter sets. The implementation uses
`commonware-cryptography-aes` for tree expansion and `commonware-cryptography-keccak`
for SHAKE. On `x86v4c`, it uses VAES and carry-less multiplication, including packed
VPCLMULQDQ for four-word products. NEON and Armv9 use the Arm AES and PMULL instructions.
The portable paths use bitsliced AES and fixed-work field multiplication.

## Status

Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.
