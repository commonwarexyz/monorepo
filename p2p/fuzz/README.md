# commonware-p2p-fuzz

Fuzz targets for the `commonware-p2p` crate, built with `cargo-fuzz`.

| Target | What it runs |
|---|---|
| `types` | Codecs and conversions of the crate's address types. |
| `simulated` | The `simulated` network: channels, links, bandwidth limits and peer sets. |
| `lookup` | The authenticated `lookup` network, every peer in one runtime on `127.0.0.1`. |
| `discovery` | The authenticated `discovery` network, every peer in one runtime on `127.0.0.1`. |
| `lookup_hosts` | `lookup` with one simulated machine per peer and a fault plan. |
| `discovery_hosts` | `discovery` with one simulated machine per peer and a fault plan. |

## Host targets

`lookup_hosts` and `discovery_hosts` decode the same operations as `lookup` and `discovery`
(send, receive, register a peer set, block a peer). Each peer runs on its own host of the
deterministic runtime (`Runner::orchestrate`), with its own IP address, so connection limits
that apply per IP address apply per peer.

The last bytes of the input give a fault plan of up to six events: crash a machine, restart it
on the same or a new port, partition and heal two machines, take a machine offline and back,
fail or blackhole one direction of a link, and cap a machine's bandwidth. The empty input runs
with no fault. After the last operation, one heal lifts every fault and restarts every machine
that is down. Then the peers register peer sets in rounds that give every judged pair one
dialer: the other end accepts the dialer but never dials it, so the two ends cannot keep
refusing each other's attempts. `lookup` has one round, in which each peer dials the peers
numbered below it. `discovery` peers must agree on each set, so round `r` makes peer `r` the
only peer that is dialed: the peers numbered above it dial it at the address they learn from the
bootstrapper, also after it moved to a new port.

Two checks judge each run:

- `INTEGRITY`: every received message was accepted for its receiver by its sender, in order for
  each pair of peers. A message may be lost. A message that reached a peer before its sender
  crashed is still expected.
- `RECONNECT`: in each round, every pair judged in it delivers a fresh message in each direction
  within a bound derived from the peers' configuration. Every pair is judged except a pair in
  which one peer blocked the other and, in `discovery`, a pair with a peer that blocked or was
  blocked by the bootstrapper.

## Running

`cargo fuzz` replaces `RUSTFLAGS`, so pass the repository's stability flag:

```bash
RUSTFLAGS="--cfg commonware_stability_WIP" cargo +nightly fuzz run --fuzz-dir p2p/fuzz lookup_hosts
```
