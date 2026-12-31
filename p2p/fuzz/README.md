# commonware-p2p-fuzz

Fuzz targets for the `commonware-p2p` crate, and for the resolver and buffered broadcast engines
over its `lookup` network, built with `cargo-fuzz`.

| Target | What it runs |
|---|---|
| `types` | Codecs and conversions of the crate's address types. |
| `simulated` | The `simulated` network: channels, links, bandwidth and backlog limits, peer sets and priority sends. |
| `lookup` | The authenticated `lookup` network, every peer in one runtime on `127.0.0.1`. |
| `discovery` | The authenticated `discovery` network, every peer in one runtime on `127.0.0.1`. |
| `lookup_hosts` | `lookup` with one simulated machine per peer and a fault plan. |
| `discovery_hosts` | `discovery` with one simulated machine per peer and a fault plan. |
| `mux` | The subchannel multiplexer (`utils::mux`) of two peers over an in-memory wire. |
| `transport_boundary` | `lookup` with one simulated machine per peer, small buffers, a Byzantine peer, blocks and a fault plan. |
| `authenticated_resolver_broadcast` | The `resolver::p2p` engine and the `broadcast::buffered` engine on two channels of one `lookup` network per peer, with a Byzantine peer and a fault plan. |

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

## Host targets

`lookup_hosts` and `discovery_hosts` decode the same operations as `lookup` and `discovery`
(send, receive, register a peer set, block a peer, rotate keys). Each peer runs on its own host of
the deterministic runtime (`Runner::orchestrate`), with its own IP address, so connection limits
that apply per IP address apply per peer.

Key rotation runs as in `lookup` and `discovery`: each peer holds three keys, and `RotateKeys`
registers a set under a SAKE V2 entry that gives each member one of them, at every running peer
that does not lag, then may wait for linked peers to move to the new keys. A machine that is down
does not learn the set, and a restarted machine starts again from the sets of its configuration.
So the fault plan also crashes, cuts and throttles links while peers replace them.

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
  crashed is still expected. From the first key rotation that a running peer learns on, a
  replacement link delivers beside the old one, so each message may arrive at most once, in any
  order. A nonempty message starts with as many low bytes of a run sequence number as fit, and
  at most one message of a run is empty, so no two messages are equal.
- `RECONNECT`: in each round, every pair judged in it delivers a fresh message in each direction
  within a bound derived from the peers' configuration. Every pair is judged except a pair in
  which one peer blocked the other and, in `discovery`, a pair with a peer that blocked or was
  blocked by the bootstrapper. The sets of the first round evict every set a rotation
  registered, so the peers close the links under rotated keys and connect again under the keys
  of the rounds. That round sends its first probe after one probe interval, when those links
  are closed.

## Transport boundary target

The harness is `src/transport_boundary.rs`. Four or five peers run `lookup`, each on its own host
of the deterministic runtime. The middle peer (`peers / 2`) is Byzantine: its network runs the
honest code, but it sends invalid application payloads and opens raw connections that write random
bytes to an honest listener without a handshake. An honest peer's application blocks the sender of
an invalid payload. `lookup` has no option to keep a blocked peer connected: a block closes every
connection with the peer and refuses it until the block ends, which is after the run. Each peer
registers one peer set in which it dials the peers numbered below it and accepts those above it,
so a block stops both the Byzantine peer's dials to the honest peers below it and the dials of the
honest peers above it.

Each run picks the number of peers, the actors' mailbox size (32, 4 or 1), the send window and
read buffer of every socket (64 KiB, 4 KiB or 256 B), and optionally one peer whose channel quota
is 2 messages per second instead of 16. These settings follow the runtime seed at the start of the
input. The operations send payloads, read one message at every peer that expects one, send bursts
of up to 32 payloads past the sender's quota (waiting at the retry time its sender returns, or
skipping the send), pause a peer's application, send invalid payloads from the Byzantine peer,
make an honest peer block the Byzantine peer, and write random bytes to an honest listener. The
last bytes of the input give the fault plan of the host targets; a restart keeps the machine's
port. The empty input runs one send among four peers with no fault. After the last operation, one
heal lifts every fault, restarts every machine that is down and ends every pause. A run that is
still executing after twice the longest time its steps can take panics with `runtime timeout`.

Six checks judge each run:

- `INTEGRITY`: as in the host targets, every received message was accepted for its receiver by its
  sender, in order for each pair of peers, each at most once. A message may be lost.
- `BLOCK`: an honest peer's network never reports an honest peer as blocked, and no network reports
  a peer its application did not ask it to block since its last start. The harness reads the
  blocked sets after every operation, before every crash and throughout the recovery check.
- `ISOLATION`: a requested block is reported within 10 seconds. From one second after that,
  nothing the blocked peer sends reaches the blocker until the blocker restarts. Before it asks
  for a block, the harness waits up to 30 seconds for the blocker to read a message the blocked
  peer sends it, which shows a working connection. Right after the grace, the blocked peer sends
  the blocker one message, which the harness reads for one second after a witnessed block. Each
  probe round of the recovery check sends one more such message for every block in force. Every
  block an application asks for, during the operations or the recovery check, goes through these
  steps.
- `RATE`: when a sender's check refuses a recipient, the retry time it returns is after the check
  and at most one refill interval later, and a check at that time admits the recipient.
- `RECOVERY`: after the heal, every ordered pair of honest peers delivers a fresh message within a
  bound derived from the configuration: the reconnect bound of `lookup_hosts`, one socket read or
  write timeout, and one refill interval of the slowest quota for each message the pair's sender
  accepted before. The time the harness spends carrying out a block during the check extends the
  bound. While a block is in force, the check runs until that bound ends.
- `RUNNING`: the channel of a peer whose network runs never closes.

## Resolver and broadcast target

The harness is `src/authenticated_apps.rs`, run by the `authenticated_resolver_broadcast` target.
Four or five peers run `lookup`, each on its own host of the deterministic runtime. Every honest
peer runs the resolver engine on channel 0 and the buffered broadcast engine on channel 1 of its
one network, and both engines use the network's oracle as their peer provider and blocker. The
middle peer (`peers / 2`) is Byzantine: its network runs the honest code, but the harness drives
both of its channels. It ignores requests, answers them with corrupt values or `Error`, sends
frames that do not decode on either channel, floods fresh or repeated requests, broadcasts valid
messages (fresh ones or copies of honest ones), and writes random bytes to an honest listener on a
raw connection.
Each value has a ground truth of 16 to 256 bytes, which the honest producers serve for the keys
they hold.

Each run picks the number of peers, the actors' mailbox size (32, 4 or 1), the send window and
read buffer of every socket (64 KiB, 4 KiB or 256 B), optionally one honest peer whose channel
quota is 4 messages per second instead of 16, the resolver and broadcast priorities, the cache
size per sender (2, 4 or 8), the block duration (one hour or 2 seconds), the fetch timeout
(500 ms, 1.5 s or 3 s), the fetch retry delay (0, 50 or 200 ms) and the producer delay (up to
20 ms). The operations fetch keys (also targeted at chosen peers), cancel, retain and clear
fetches, publish keys, broadcast fresh or duplicate messages, subscribe to and get messages, fire
bursts of fetches and broadcasts, track fresh peer sets that leave peers out, make the Byzantine
peer act, and sleep. The last bytes of the input give the fault plan of the host targets; a
restart that moves a machine to a new port makes every running peer track a fresh peer set with
the new address. The empty input runs one fetch among four peers with no fault.

After the last operation, one heal lifts every fault, restarts every machine that is down and the
Byzantine machine, clears every honest resolver and tracks the full peer sets again. The harness
then waits until every queue has drained, by a bound from the configuration and the messages each
pair's senders accepted, and runs the recovery checks. A run that is still executing after twice
the longest time its steps can take, computed from the input, panics with `runtime timeout`.

Checks that hold under every configuration:

- `RESOLVER_INTEGRITY`: every subscriber the consumer receives was attached by a fetch to that key
  on that incarnation of the peer, no subscriber appears twice in one delivery or is delivered
  again after it completed, every received value is the key's ground truth or a corrupt value the
  Byzantine peer sent that peer for that key, and every accepted value is the key's ground truth.
- `BROADCAST_INTEGRITY`: every message a subscription or a `get` returns has the requested digest
  and equals the message sent with it.
- `BLOCK_NO_HONEST`: an honest peer's network never reports an honest peer as blocked.
- `BLOCK_CAUSE`: an honest peer blocks the Byzantine peer only once the Byzantine peer's sender
  accepted for it a frame that does not decode or a value that is not the ground truth, and the
  Byzantine peer's network blocks nobody.
- `ACTOR_LIVENESS`: on every running machine the network and both engines keep running.
- `CROSS_CHANNEL_BLOCK_ISOLATION`, with the one-hour block: one second after an honest peer's
  network reports the Byzantine peer blocked, neither a fresh message nor a request that the
  Byzantine peer sends it afterwards reaches its engines, whichever channel caused the block, and
  its resolver sends the Byzantine peer no request, even for a fetch targeted at it alone.

Checks after the heal, with every fault lifted and the quotas, payloads and timeouts inside the
quota-sizing contract that the module documentation states with its bounds:

- `RESOLVER_RECOVERY`: every honest peer resolves a probe key from the next honest peer and, with
  the one-hour block, every honest peer that blocks the Byzantine peer resolves it from any peer.
- `BROADCAST_RECOVERY`: every honest peer receives a probe from every other honest peer.
- `ERROR_RETRY`: one at a time, every honest peer that does not block the Byzantine peer fetches
  a key from it alone; once the Byzantine peer reads the live request, the fetch also targets the
  next honest peer, which holds the key, and the Byzantine peer answers `Error`, as it answers
  every later request of the fetch. The check is anchored at the moment the Byzantine peer's
  sender accepts that `Error`. The fetch sends its first request within a bound, to the
  Byzantine peer, and the `Error` to it is sent before it could time out; the fetch sends no
  other request before the `Error`, since a new target does not make the resolver send a request
  for an active fetch; its first request after the `Error` leaves before the first request could
  time out; it ends with the key only after a request to the honest peer sent after the `Error`,
  and the key arrives before that request could time out; and the `Error` does not make the
  honest peer block the Byzantine peer. Sends, the `Error` and deliveries are stamped with one
  sequence, so events of the same millisecond keep their order. The resolver samples peers with
  replacement, so a fetch that keeps picking the Byzantine peer and never asks the honest peer is
  cancelled after a bounded wait, and its resolution is not judged.
- `UNBLOCK_RECOVERY`, with the 2-second block: after the block report below, every honest peer,
  still blocking the Byzantine peer, resolves a key that only the Byzantine peer, now answering
  honestly, holds, once the block expires and the pair reconnects.
- `BLOCK_BOUND`: every honest peer that does not block the Byzantine peer gets one blockable
  frame from it over the healed connection (a channel-1 frame that does not decode, or a corrupt
  answer to a fetch targeted at it) and reports the block within the bound the quotas give.
  Blockable frames before the heal are not judged, since faults and full queues may drop them.

## Mux target

The harness is `src/mux.rs`. Each of two peers wraps its end of an in-memory wire in a `Muxer`,
built through one of the five builder paths and driven by `start` or `run`, with a capacity of one
to four messages. The operations register subchannels, cancel a registration before the muxer
answers, clone a handle, drop receivers, send through subchannel senders and the global sender
(checked or not, with the priority flag set or not, and an inner sender that accepts, backs off,
is closed, rejects or fails the check), inject raw frames (valid, unknown subchannel,
non-canonical, truncated, arbitrary prefix, longer than any sender writes), read subchannels and
the backup channel, drop the backup channel, close a peer's inner receiver and drop a peer's
handles and receivers. Most sends and reads use a subchannel the receiving peer has registered;
half of the valid injected frames do. The runtime stops after the last operation.

The scenario is read from a 2048-byte stream: the input's own bytes, then bytes the input seeds,
so a short input still runs a whole scenario and bytes past 2048 are ignored. The wire loses and
reorders nothing, and after each operation the harness waits until every running muxer has read
every frame, so a model predicts every result exactly. Before the harness drops a receiver or the
backup channel it reads it until the model expects nothing more. The checks panic with `FRAME` (a
sender's frame is not the canonical prefix and the payload, or is longer than `prefixed`),
`PARSE` (`parse` disagrees with the harness's own varint decoder), `ROUTE missing`, `ROUTE
unexpected` and `ROUTE mismatch` (a receiver or the backup channel misses a message the model
holds, yields one it does not hold, or yields another sender or payload), `ROUTE stalled` (a muxer
leaves frames unread), `REGISTER`, `SEND` (the priority flag, recipients, feedback or retry time
differs from the inner sender's) and `EXIT`. The module documentation states each rule.

## Running

`cargo fuzz` replaces `RUSTFLAGS`, so pass the repository's stability flag:

```bash
RUSTFLAGS="--cfg commonware_stability_WIP" cargo +nightly fuzz run --fuzz-dir p2p/fuzz simulated
RUSTFLAGS="--cfg commonware_stability_WIP" cargo +nightly fuzz run --fuzz-dir p2p/fuzz lookup_hosts
```
