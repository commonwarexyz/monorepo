# commonware-stream-wots-c

[![Crates.io](https://img.shields.io/crates/v/commonware-stream-wots-c.svg)](https://crates.io/crates/commonware-stream-wots-c)
[![Docs.rs](https://docs.rs/commonware-stream-wots-c/badge.svg)](https://docs.rs/commonware-stream-wots-c)

`WotsC` implements [`commonware_stream::Upgrader`](https://docs.rs/commonware-stream/latest/commonware_stream/trait.Upgrader.html).
The handshake authenticates both peers and establishes a fresh chain of WOTS+C keys in
each direction. The signatures protect message contents and order. **Payloads travel in
cleartext.**

When P2P sends a message to several peers, the streams share the original payload buffers.
Each connection signs its own records and can pack messages independently.

For signatures, key chains and consensus certificates, see
[commonware-cryptography-wots-c](../../cryptography/wots-c/README.md).

## Status

Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.
