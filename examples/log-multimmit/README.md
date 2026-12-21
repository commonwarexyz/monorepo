# commonware-log-multimmit

Order blocks from independent producers in a single log with Multimmit.

## Usage

Run the example from `examples/log-multimmit` with [Rust](https://www.rust-lang.org/tools/install).
The local committee has six validators. Participants 0 and 1 each produce blocks on their own
chain. Watch the two chains advance independently and compare the order in which the nodes
deliver their blocks.

### Run the committee

Install [mprocs](https://github.com/pvolok/mprocs) and start one node per pane.

```bash
cargo build --release
mprocs
```

Each pane shows the node's current view, finality, and outstanding work. The chain display
compares the latest known, certified, and finalized heights. The local producer's chain appears
in bold. The log shows each block's index, chain, height, and digest, newest first.

Press `Down` for older blocks, `Up` for newer ones, and `Esc` to quit. Restart a pane to
recover the node from its own directory under `/tmp/commonware-log-multimmit`.

### Run one node per terminal

Start participant 0 first so the others can connect to it.

```bash
cargo run --release -- \
  --me 0@3000 --participants 0,1,2,3,4,5 --producers 0,1 \
  --storage-dir /tmp/commonware-log-multimmit/0
```

Run this command in five more terminals, setting `id` to a different number from 1 through 5
in each.

```bash
id=1
cargo run --release -- \
  --me "$id@$((3000 + id))" --bootstrappers 0@127.0.0.1:3000 \
  --participants 0,1,2,3,4,5 --producers 0,1 \
  --storage-dir "/tmp/commonware-log-multimmit/$id"
```

Keep `--participants` and `--producers` in the same order on every node. Participant numbers
are unique labels. A participant's position in the list determines its keys. Producer order
determines chain order. Omit `--producers` to let every participant produce.

The example derives **every participant's private keys** from a shared seed. Use it only for
testing. Each validator uses an Ed25519 network identity and one FN-DSA-512 consensus key.
Each kind of signed message has its own namespace. In a deployment with independent validators,
keep each signing key private and register its public key alongside the network identity.

## How it works

1. A producer builds a block of deterministic bytes, stages it with Marshal, and returns the
   body digest to consensus. It can prepare the next block while Marshal writes the first.
2. Once the block is durable, consensus can sign the header. Marshal's relay broadcasts the
   complete block. Validators wait for a durable copy and check it against the header before
   voting for data availability (DA). Marshal can fetch missing blocks from peers.
3. A leader proposes a position on each chain. Validators can extend those positions in their
   votes. Marshal uses the resulting proofs and the history they authenticate to order blocks
   across chains. The application acknowledges each delivery. In terminal mode it also keeps a
   recent history for the display.

Each node shares one authenticated connection per peer across six channels. Four carry DA
messages, consensus messages, certificates, and requests for missing proofs. Marshal uses two
more for block broadcast and retrieval. Each channel has its own quota. Blocking a peer
disconnects all six.

## Options

Run `cargo run --release -- --help` for the full list.

| Option | Effect |
| --- | --- |
| `--body-size` | Set bytes per block body. The default is 1 KiB. |
| `--offered-bytes-per-second` | Limit the input rate per producer. By default, input is always available. |
| `--production-interval-ms` | Set the minimum delay between builds by one producer. The default is zero. |
| `--pipeline-depth` | Limit the blocks a proposal can add above a chain's anchor. The default is 32. |
| `--extension-bound` | Limit how many more blocks a vote can add per chain. The default is 16. Zero disables extensions. |
| `--pipeline-window` | Limit how far ahead producers can build and validators can DA-vote. Defaults to the depth or one, whichever is larger. You can widen this window. |
| `--marshal-memory-bytes` | Size Marshal's block, fetch, and record buffers. The default is 1 GiB. Retained indexes and minimum buffer sizes can take memory beyond this budget. |
| `--compute-threads` | Set the size of the bulk verification pool. |
| `--critical-threads` | Set the pool for signing, certificate assembly, and verification that a view waits for. The default is one thread per eight validators, with a minimum of two. |

Validators count the window from their latest certificate. Producers count from the higher
of the certified and finalized heights. At a fixed byte rate, smaller blocks mean more blocks
in flight while the producer collects a certificate. Size the window for that delay.

By default, `--proposal-policy endorsed` starts at the highest DA certificate the leader holds
and adds the contiguous blocks it DA-voted for. With `--proposal-policy tip-anchored`, the leader
can omit that certificate if starting at the parent tip reaches the same block within the depth
limit. See [Proposal](https://github.com/commonwarexyz/monorepo/blob/main/consensus/src/multimmit/docs/STATE_MACHINE.md#proposal)
for the effect on ordering.

Use `--headless` for JSON logs with a progress report every second. Add `--debug` for debug
events or `--trace-endpoint <url>` to export traces over OTLP HTTP. In terminal mode,
`--trace-file <path>` writes debug events as JSON lines.

## Payment chains

Build every node with `cargo run --release --features payments --` and add these arguments to
the commands above. Use a fresh storage directory for each node when changing the chain limits.

```text
--pipeline-depth 0 --extension-bound 0 --pipeline-window 8
```

With payments enabled, zero depth and zero extension bound make each chain a payment chain.
A producer can build eight blocks ahead, but only certified blocks enter proposals. Each
ordering sweep visits payment chains first. In this six-node committee, four DA votes certify a
block and five give the producer a receipt. The signer bitmap lets the producer count votes.
A block can be ordered even if the producer never collects the fifth vote.

## Remote deployment

Generate configuration files for six validators, split evenly across two AWS regions. Choose
a new output directory. This command writes files locally and creates no cloud resources.

```bash
cargo run --release -- deploy \
  --output-dir deploy \
  --producers 0,1 \
  --regions us-west-2,us-east-1 \
  --instance-type c8g.xlarge \
  --monitoring-instance-type c8g.4xlarge \
  --storage-size 50 \
  --monitoring-storage-size 75 \
  --worker-threads 2 \
  --compute-threads 2 \
  --body-size 1048576
```

The bundle contains one configuration per node, `dashboard.json`, and the deployer's
`config.yaml`. The generator assigns validators to regions in turn. `--nodes` sets the
committee size (at least six). `--port` sets the peer port opened in the validator security
group. Validator gp3 volumes default to 16,000 IOPS and 1,250 MiB/s. Configure monitoring
storage separately. Run `cargo run --release -- deploy --help` for deployment options.

Build the [Linux binaries](https://github.com/commonwarexyz/monorepo/tree/main/examples/log-multimmit/assets/docker)
for the validators' architecture. From the example directory, create the deployment with
[commonware-deployer](https://github.com/commonwarexyz/monorepo/tree/main/deployer).

```bash
just build
cd deploy
deployer aws create --config config.yaml
```

Connect to Grafana from the IP address that created the deployment. Keep the matching
`commonware-log-multimmit-debug` binary locally to resolve symbols in profiles. From the
`deploy` directory, capture a profile of validator 0 with the following command.

```bash
deployer aws profile --config config.yaml --instance 0 --binary commonware-log-multimmit-debug
```

When finished, run `deployer aws destroy --config config.yaml` from the same directory.
