# commonware-p2p-fuzz

Fuzz targets for the `commonware-p2p` crate, built with `cargo-fuzz`.

| Target | What it runs |
|---|---|
| `types` | Codecs and conversions of the crate's address types. |
| `simulated` | The `simulated` network: channels, links, bandwidth and backlog limits, peer sets and priority sends. |
| `lookup` | The authenticated `lookup` network, every peer in one runtime on `127.0.0.1`. |
| `discovery` | The authenticated `discovery` network, every peer in one runtime on `127.0.0.1`. |

## Simulated target

The harness is `src/simulated.rs`. The input is a list of operations: register a channel, send
at high priority, receive, add and remove a link, limit a peer's bandwidth, list blocks, track a
network-wide peer set through either manager, look up a set and subscribe.

When the input ends with `TAIL_MARKER`, the bytes just before the marker (at most 512, which the
operation decoder may also have read) give a list of extra operations, each run right after a
chosen operation: update a link, limit a peer's
waiting queues, reset a peer's peer sets, track a set for one peer through its own manager or
socket manager, look up a set or subscribe through it, and send at either priority. An input
without the marker runs the operations alone, so inputs written before the extra operations keep
their meaning. Without the extra operations, a reliable link is rare: it needs a success rate of
exactly one. An extra `UpdateLink` makes a link reliable half the time. After each run the target
compares the input's last 4 bytes with the marker once more, so libFuzzer, which mutates with the
operands of recent comparisons, finds the marker from an empty corpus.

One check, `DELIVERY`, judges each received message on its stream (recipient, sender, channel).
Each payload starts with the run's sequence number, so no two messages are equal. A received
message retires every earlier message of its stream, except that a high-priority message passes
low-priority messages that may have been waiting when it was sent: sent in the same capped period
of the pair while an earlier transfer was still sending. A retired message may be missing only for
a documented reason:

- at the send: no link, a link that may lose messages, peers that do not both track each other, a
  recipient without that channel, or a sender's backlog limit when the message may wait and as
  many messages of its priority may already be waiting;
- after the send, until the message reaches the recipient's mailbox: removal of its link, a reset
  of either peer's peer sets, or a peer-set change after which its peers stop tracking each other.
  After each of these, the harness waits until the network has applied it and moves the messages
  already in a mailbox into its own inbox, so only messages still in flight are excused.

The check panics with `DELIVERY lost` for any other missing message, `DELIVERY reordered` for a
message that arrives after it was retired, `DELIVERY duplicated` for a second copy, and
`DELIVERY unexpected` for a message never sent on its stream. Each receive also reads, without
waiting, every receiver that expects nothing, so a copy after the last expected message is seen.
Updating a link, a bandwidth limit and lowering a backlog limit excuse nothing. After the last
operation, if a message that may not be lost is still missing, the harness lifts every bandwidth
cap, waits longer than any link set in the run can delay a message, reads every receiver, and
reports what never arrived. Empty messages carry no sequence number, so only their number is
judged: at least as many must arrive as were sent with no excuse.

### Oracle contract

The simulated network does not expose its waiting queues or how far a transfer has got, so two
rules use upper bounds inside an active capped period of a pair. The period starts with the first
non-empty send the network queues while the sender's egress or the recipient's ingress is capped,
and ends when the pair loses its last cap or is cut: its link removed, either peer's peer sets
reset, or a peer-set change after which the two peers stop tracking each other. A send the network
drops before queuing (to itself, without a link, or to a peer it may not reach) neither starts nor
extends a period. A send waits if an earlier non-empty send was queued in the same period; the
first non-empty send of a period, and any empty send before it, does not wait. Inside the period:

- with the sender's backlog limit `L`, a send is excused when it waits and at least `L` earlier
  sends of its priority waited in the period, although transfers that finished meanwhile may have
  shortened the queue;
- a high-priority message may pass an earlier low-priority message of its stream only when that
  message waited and both were sent in the period, although that message may already have started
  sending.

Everywhere else both rules are exact: on an uncapped pair nothing is excused by a backlog limit
and nothing passes, the first non-empty send of a period never waits, and cap removal or a cut
starts a new period. The bounds only accept more; they never report a valid run.

## Running

`cargo fuzz` replaces `RUSTFLAGS`, so pass the repository's stability flag:

```bash
RUSTFLAGS="--cfg commonware_stability_WIP" cargo +nightly fuzz run --fuzz-dir p2p/fuzz simulated
```
