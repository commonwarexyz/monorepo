# Release Notes

## v2026.12.0

<details>
<summary>Rollback Support</summary>

_These instructions do not cover changes to ALPHA primitives._

To retain a path back to v2026.11.0:

**Defer incompatible changes:**

- **Simplex voter journal sections:** Set `simplex::Config::views_per_section`
  to `NZU64!(1)` on every partition that v2026.11.0 may need to reopen,
  including fresh or empty partitions. Because each epoch opens a new voter
  partition, an upgraded validator with `views_per_section` above 1 is exposed
  starting at its first new epoch. Existing nonempty per-view journals keep one
  section per view regardless of this setting. Never open a partition that has
  written batched sections (width above 1) with v2026.11.0: the old voter reads
  section numbers as view numbers when pruning and can delete batched sections
  that still hold live votes, letting a validator forget past votes and sign
  conflicting votes on restart. Even one brief start on v2026.11.0 can delete
  those sections, and returning to v2026.12.0 cannot restore them. Once a
  partition uses batched sections, keep its width fixed for the life of the
  partition. A record that maps to a different section causes startup to panic,
  and lowering `views_per_section` back to 1 does not convert a batched
  partition ([#6306]).
- **P2P transport and online suite upgrades:** For SAKE/CUPS connections to
  v2026.11.0, keep a keyed entry whose peer names encode the original signing
  public keys. Use the same signing keys, `X25519`, `Blake3`, application
  namespace, cipher, `sake::KeyedVersion` (`V0` or `V1`), and `cups::Version`
  (`V0` or `V1`). Build it with `SakeCups::keyed` or wrap `Sake::keyed` with
  `Cups::entry`. For discovery, keep the original signing public key type as the
  peer name type while exchanging keyed records, because matching encoded bytes
  alone is insufficient. Do not use `named` entries, SAKE V2 handshakes, other
  exchanges or KEMs, or other transcript hashers toward v2026.11.0 peers,
  because v2026.11.0 rejects them along with named discovery tags. Keep a
  compatible keyed peer set within `tracked_peer_sets`, keep the same membership
  and keyed format at every discovery set index shared with v2026.11.0, and put
  named entries at new indices because a keyed connection can carry a named
  reply for a named set. Replay required peer sets on restart. Pair any
  `cups::Version` change with a handshake entry that peers can tell apart, give
  each distinct SAKE V2 entry its own scheme byte (including when changing
  exchange or record protocol), and assign a SAKE V2 scheme byte when the only
  difference between keyed entries would be KEMs with equal-length encapsulation
  keys ([#6030], [#6177], [#6273], [#6460], [#6517], [#6658], [#6719]).
- **Discovery message limits:** Do not set
  `discovery::Config::peer_gossip_max_count` to 0 on any v2026.11.0 peer that
  will talk to v2026.12.0. The field is now `NonZeroUsize` (minimum 1), so a
  nonempty gossip reply exceeds a v2026.11.0 peer's limit of 0. Use the same
  `max_message_size` on every node, and include
  `discovery::min_message_size::<N>(max_peers_per_set, max_signature_size)` in
  `p2p::max_message_size` alongside application payload bounds, using the
  largest registered signature and largest configured set capacity. A v2026.11.0
  peer can still send a full count-limited gossip reply that exceeds that
  minimum, so ensure its largest encoded reply fits the upgraded peer's
  `max_message_size + authenticated::MAX_PAYLOAD_OVERHEAD` or lower its
  `peer_gossip_max_count` while keeping it positive. Keep discovery set sizes,
  gossip counts, and application payloads within each receiver's limits
  ([#5972], [#6657]).
- **Resolver message encodings:** `resolver::p2p` now asks its `Blocker` to
  block the sender of any undecodable message instead of dropping it. When
  changing a resolver request or response encoding on an existing channel, ship
  decode and serve support for both formats first. Switch sends at a coordinated
  epoch and retain old-format support while older requests remain in flight
  ([#6302]).
- **Certificate schemes and rosters:** Keep the certificate scheme, signing
  keys, roster, and block codecs compatible with v2026.11.0 for every epoch it
  may read or serve, and defer switching to a scheme it cannot decode or verify.
  An indexed verifier preserves each era's native encoding ([#6177], [#6273]).
  In mixed-version epochs, build each Ed25519 roster with `BiMap::from(keys)` so
  every name is its own signing key and signer indices match v2026.11.0
  ([#6230]).
- **Coded Marshal commitments:** Use digest types whose byte slices match their
  fixed-size encodings while mixing versions or retaining rollback ([#6434]).
- **QMDB operation codecs:** Full QMDBs now rebuild Merkle digests from stored
  operation bytes, and key-only replay can skip decoding values. Keep operation
  codecs able to decode all retained values, including on rollback, and ensure
  decoded operations re-encode byte for byte ([#6468], [#6495], [#6522]).

**Known consequences of rolling back:**

- **Exact live pruning:** Contiguous journals, prunable archives, and ordinals
  now hide entries below an exact live pruning boundary without removing a
  partially retained oldest blob. Reopening on either release can expose
  physically retained entries before that boundary, while authenticated journals
  reopen at their durable frontier ([#5478], [#6232]).
- **Marshal recovery and cache pruning:** Rolling back Marshal forfeits the
  durable-finalization delivery gate, stale-floor recovery fixes, bounded
  backfill turns, and combined anchor-successor lookups ([#5834], [#6470],
  [#6571], [#6638]). Marshal also persists its view-cache prune floor (rounded
  down to a nonzero section start) under two optional `U64` keys (`0xFB` and
  `0xFA`) in the existing `{partition_prefix}-application-metadata` partition.
  v2026.11.0 reads and preserves those keys without applying or advancing them,
  so voter replay on rollback can rewrite deleted cache sections. Re-upgrading
  reapplies the last saved cut when that epoch opens and removes recreated
  sections below it, though any partial section's earlier prefix can reappear.
  Keep `marshal::Config::prunable_items_per_section` fixed for a partition
  prefix across versions ([#6653]). An interrupted `marshal::Start::Anchor`
  startup can also leave a pending anchor height under the optional key `0xFC`,
  which v2026.11.0 preserves but ignores. Let v2026.12.0 finish one Marshal
  startup before rolling back so it completes or clears that marker ([#6177]).

_With the same application codecs and certificate schemes, runtime V0 and V1
blob headers, CRC-32C checksums, Marshal archive and cache record layouts (aside
from the optional application-metadata keys above), and QMDB operation,
frontier, witness, and sync wire encodings are unchanged._

</details>

### Stability

The following APIs are new at BETA or promoted to BETA:

- `commonware_actor::mailbox::Receiver::drain` ([#6571])
- `commonware_coding::Scheme::supports` ([#6703])
- `commonware_simd::{Simd, Neon, ArmV9, X86V4C, ClMul, Operation, dispatch,
  emulated, native}` and `X86V4C::zero_upper` ([#6208], [#6695])
- `commonware_cryptography::blake3::{Backend, hash_across, hash_many}`
  (including `Backend::MAX_GATHER_CHUNKS`) ([#6429], [#6562], [#6712])
- `commonware_cryptography::keccak256` (`Keccak256`, `CoreKeccak256`) ([#6460])
- `commonware_cryptography::sha3_256` (`Sha3_256`, `CoreSha3_256`) ([#6331],
  [#6460])
- `commonware_codec::{FixedArray, ReadSize}` ([#6456], [#6550])
- `commonware_cryptography::{Kem, SecretHasher, x25519, X25519}` ([#6030],
  [#6550])
- `commonware_cryptography::handshake::sake::Exchange` (requires `std`)
  ([#6658])
- `commonware_cryptography::transcript::Hasher` ([#6460], [#6550])
- `commonware_cryptography::StridedLayout` and `Hasher` strided methods
  ([#6383])
- `commonware_cryptography::certificate::{Roster, Attester, Signer,
  StatefulSigner, UnboundedCodec, ScopeCfg, bisect, individual, indexed,
  Bundler, Term, Claim}` (`indexed` requires `std`) ([#4482], [#6026], [#6177],
  [#6456])
- `commonware_cryptography_crc::{Crc32, Digest, checksum, checksum_parts,
  extend}` ([#6208], [#6429])
- `commonware_cryptography_ml_dsa` platform `MlDsa44`, `MlDsa65`, `MlDsa87`,
  shared types, `certificate`, and `impl_certificate_ml_dsa!` (with `std` on
  x86-64 and AArch64, and with or without `std` on other architectures)
  ([#6027], [#6331])
- `commonware_cryptography_ml_kem` platform `MlKem512`, `MlKem768`, `MlKem1024`,
  and shared types (with `std` on x86-64 and AArch64) ([#6031], [#6331])
- `commonware_consensus::simplex::marshal::core::Mailbox` methods
  `get_anchor_and_successor`, `report_certificate`, `try_get_block`, and
  `wait_for_floor`, plus `marshal::Start::Anchor` and
  `marshal::coding::types::try_coding_config_for_participants` (non-`wasm32`)
  ([#6177], [#6470], [#6638], [#6703])
- `commonware_consensus::simplex::scheme::ml_dsa` ([#6027], [#6331])
- `commonware_math::algebra::HashToField` ([#5759])
- `commonware_p2p::authenticated::discovery::min_message_size` ([#6657])
- `commonware_parallel::RayonPools` (requires `std`) ([#6525])
- `commonware_runtime::buffer::paged` methods `CacheRef::warm_limit`,
  `Sealed::pages_to_warm`, and `Writer::truncate_pages` ([#6706], [#6707])
- `commonware_storage::Error` (requires `std`) ([#6540])
- `commonware_storage::archive::prunable::Archive::retained_start` (requires
  `std`) ([#6710])
- `commonware_storage::qmdb` `any::Db::prefetch_child_floor`,
  `current::Db::prefetch_child_floor` (require `std`), and
  `any::traits::DbAny::prefetch_child_floor` (requires `std` and `test-traits`)
  ([#6711])
- `commonware_utils::{NonEmptyBytes, bplus_tree, radix}` ([#6273], [#6358],
  [#6380])

`#[stability]`, `stability_mod!`, and `stability_scope!` add the opt-in `WIP`
tier and no longer accept numeric levels 0 through 4. Replace numeric levels
with their named tiers (`ALPHA`, `BETA`, `GAMMA`, `DELTA`, `EPSILON`). Default
consumer builds exclude `WIP`. Repository builds pass `--cfg
commonware_stability_WIP` through `.cargo/config.toml`, and examples are now at
`WIP` and are no longer published ([#5747]). When overriding repository build or
rustdoc flags, pass a stability cfg (such as `--cfg commonware_stability_WIP`
for the repository default or `--cfg commonware_stability_ALPHA` for the
consumer view), or the build fails without a stability cfg ([#5891]).

### Networking and Online Upgrades

Authenticated networking now supports stable peer names, multiple held signers,
per-peer handshake suites, and online transitions across exchanges and KEMs,
signature schemes, transcript hashers, and record protocols and versions
([#6030], [#6177], [#6460], [#6658], [#6659], [#6719]). On `Upgrader` and
`Handshake`, `PublicKey` is renamed to `Name` and `public_key` is renamed to
`name`. Both traits add `Suite` and require `pairs(own: &Self::Suite, peer:
&Self::Suite) -> bool`. `dial` takes the peer suite and an optional own suite
and returns the selected own suite first. `Upgrader::listen` takes an async
bouncer returning `Admission<Suite>` and returns the peer name, peer suite, own
suite, sender, and receiver. `Handshake::listen` uses `Admission<(Suite, T),
Suite>` and returns the peer name, peer suite, attached value `T`, own suite,
and `Secret`, while `Handshake::dial` returns the own suite and `Secret`.
`commonware_stream` adds `Entry`, `Peers`, `Admission`, `Secret`, and
`SakeCupsSuite` (with `AsRef<sake::Suite>`), and `SakeCups<N, C>` now takes the
peer name type `N` ([#6177], [#6460], [#6659]).

`sake::Sake::new(identity, synchrony_bound, max_handshake_age)` replaces the old
struct literal. `sake::Sake<N, M = Secret>` and `sake::Identity<N, M = Secret>`
parameterize exchange output material `M`, and
`Identity::new(name).with::<H>(signer, exchange)` registers each signer under a
`(PublicKey, Exchange, Hasher)` triple (the default `Secret` accepts only KEMs,
and only `Sake<N, Secret>` implements `Handshake`). `Sake::keyed` takes a KEM
and `sake::KeyedVersion::{V0, V1}` to build SAKE V0 or V1 sessions,
`Sake::named` takes an exchange and a `u8` scheme byte to build SAKE V2
sessions, and `SakeCups::{keyed, named}` accept only KEMs and add a
`cups::Version` argument. `Cups::new(handshake)` drops its version argument and
binds `cups::Version` per entry via `Cups::entry`, while
`version.header_len::<C>(len)` and `version.record_len::<C>(len)` replace the
instance methods on `Cups`. `commonware_stream::sake::Error` adds `Unsupported`,
`UnacceptedScheme`, `UnacceptedKey`, `UnacceptedPair`, and `UnheldKey` ([#6030],
[#6177], [#6273], [#6460], [#6517], [#6719]).

In low-level `commonware_cryptography::handshake::sake`, the new sealed
`Exchange` trait covers both KEMs and the new `authentication::Authentication`
exchange (which takes `authentication::V2(u8)` as its version, yields
`Session<R>` with a signer, verifier, and public ID, and uses the first
signature of the dialer's fresh record key as the acknowledgement). Pass
`Names::new(local, peer)` after the context to `dial_start` and `listen_start`
(V0 and V1 ignore names, while V2 commits names and the exchange). `Context`,
`DialState`, and `ListenState` add `Exchange` and `transcript::Hasher`
parameters (defaulting to `X25519` and `Blake3`), `Syn` and `SynAck` add the
exchange, `dial_end` returns `(K::Ack, K::Output<H>)`, and `listen_end` takes
`K::Ack` and returns `K::Output<H>` ([#6030], [#6177], [#6460], [#6658],
[#6719]).

`commonware_stream::sips` adds Signed In-order Plaintext Stream (SIPS), which
authenticates ordered records while leaving messages in cleartext, and
`SakeSips<N, C, R>` serves encrypted CUPS through `keyed` and `named` entries
alongside SIPS through `sips::<P, H>(scheme)` on the same listener (register
`Authentication::<R>::default()` on the identity for SIPS). Both peers must
configure the same message limit. `sips::Sender::send_many` packs whole messages
into signed records, and `sips::Receiver::recv` validates each complete record
before returning a message, copying messages out of packed records and returning
views for single-message records ([#6659]).

In `commonware_p2p`, `UnlimitedSender`, `LimitedSender`, `CheckedSender`,
`Receiver`, `Provider`, and `Blocker` replace `PublicKey` with `Name: Array`.
This also updates `Recipients`, `Message`, `p2p::utils::limited::Connected`,
`collector::{Originator, Handler, Monitor}`, `consensus::Relay`,
`marshal::core::Buffer`, `resolver::TargetedResolver`, and
`resolver::p2p::Config::me`, while `public_key` is renamed to `name` on
`broadcast::buffered::Config` and `marshal::resolver::p2p::Config`.
`PeerSetUpdate` keeps `index`, `latest`, and `all`, and both peer lists and
`Provider::peer_set` now use `TrackedPeers<Set<N>>`. Replace
`AddressableTrackedPeers<P>` with `TrackedPeers<Map<N, Address>>`. `Manager` and
`AddressableManager` each add an associated type `Suite` and accept
`Into<PeerSet<N, S>>` and `Into<AddressedPeerSet<N, S>>`. In
`authenticated::{lookup, discovery}`, `Oracle<N, S>` carries the suite type,
`authenticated::Suite` bounds it, and `discovery::Config::bootstrappers` takes
`(Name, Ingress, Suite)` triples ([#6177]).

Discovery removes its `Handshake` trait and replaces its `Upgrader` contract
with `commonware_stream::Upgrader<Name: Array> + HasIdentity<Identity:
Records<...>>`, adding `Records`, `Signatures`, `VerifyKeyed`, and `HasIdentity`
(`sake::Identity<N, M>` implements `Records` for every suite that implements
`AsRef<sake::Suite>`, and `SakeSips` implements `HasIdentity`). Discovery keeps
wire tags Data (0), Greeting (1), BitVec (2), and Peers (3), and adds NamedPeers
(4) and NamedGreeting (5). Discovery signs its greeting with the connection's
own suite. Gossip replies forward records for the requested set, signing the
local record only if the node holds that set's key, and one `SakeSips` can
switch a discovery network from CUPS to WOTS+C SIPS by tracking a new peer set
while keeping peer names ([#6177], [#6273], [#6566]).

Dialers prefer pairs from newer tracked peer sets and rotate after failed dials.
During a local handoff, the router installs the replacement before the tracker
asks the old link to close. Router membership stays continuous if the
replacement remains registered until the old link is released, though queued
messages can still be lost. Authenticated trackers add `replacement_failures`,
and discovery adds the `named_peers` message label ([#6177], [#6273], [#6517]).

Discovery gossip replies now sample eligible peers without replacement up to
`peer_gossip_max_count`, then trim the random selection to fit the frame, fixing
the previous shuffle's truncation bias ([#6155], [#6657]). Discovery no longer
enlarges the transport frame beyond `max_message_size + 16`:
`discovery::Network::new` panics unless `max_message_size` is at least the new
`discovery::min_message_size::<N>(max_peers_per_set, max_signature_size)`
helper, which callers should include in `p2p::max_message_size` ([#6657]).
`resolver::p2p` now calls its `Blocker` when an inbound message fails to decode
instead of silently dropping it ([#6302]). `Recipients` gains `AllBut(N)`, and
`Recipients::union_with` handles exclusions ([#6443]).

`p2p::utils::mux::GlobalSender` drops `LimitedSender` (and therefore `Sender`),
and `CheckedGlobalSender` drops `CheckedSender`. Call `GlobalSender::check` to
inspect `recipients` and bind a subchannel with `with_subchannel` to obtain a
`CheckedSubSender` ([#6517]). `MuxHandle::register` now returns `Error::Closed`
if the muxer stops before replying and `Error::AlreadyRegistered(channel)` for a
duplicate, and dropping an old receiver can no longer deregister its replacement
([#6693]). `p2p::utils::codec::WrappedBackgroundReceiver` gains
`with_transform`, which `broadcast::buffered` uses to compute message digests on
its background decode workers ([#6367]). `cups::Sender::send_many` caps its
initial allocation hint at 64 items ([#6517]).

### Simplex and Marshal

`commonware_consensus::marshal` moves to
`commonware_consensus::simplex::marshal`, with no re-export at the old path.
Partition names, archive layouts, and wire encodings are unchanged by the move
([#4994]). `commonware_consensus::simplex::types::Attributable` moves to
`commonware_consensus::types::Attributable`, while `AttributableMap` stays in
`simplex::types` ([#4991]). `commonware_consensus::aggregation` is removed
([#6220]). `commonware_utils::N5f1::l_quorum` and `m_quorum` are removed. Call
`N5f1::quorum(n)` via `Faults` with `n: NonZeroU32` in place of `l_quorum`
([#4985], [#6456]).

`consensus::Application::SigningScheme` is renamed to `Verifier`. Simplex
`Scheme<D>` now combines `CertificateVerifier<D>`,
`certificate::StatefulSigner`, and an epoch-scoped certificate decoder
(`ScopeCfg<Epoch>`), with stateless `certificate::Signer` implementations
qualifying through a blanket impl. `simplex::Config` requires `StatefulSigner`,
`Floor` requires `Verifier`, electors require `Roster`, and `Vote`, `Artifact`,
`Activity`, `max_payload_size`, `AttributableReporter`, and Marshal activity
reporters use `Attester` (with `CertificateVerifier` for vote checks).
`Variant::check_payload` moves to `marshal::core::CheckPayload<S>`, and custom
variants must supply `PayloadConfig` and `payload_config`. Coded Marshal
requires the epoch `Roster`, and `scheme_provider` is renamed to
`verifier_provider` on `marshal::coding::MarshaledConfig` and
`marshal::coding::shards::Config`. For multi-era storage, pass the provider's
`certificate_codec_config_unbounded()` to the trusted certificate archive and
forward certificates through `report_certificate` ([#6177], [#6273], [#6456]).

`simplex::Config` adds required field `views_per_section: NonZeroU64`.
Consecutive views share journal section `view / views_per_section`, which
reduces file opens and removals while the voter still syncs each iteration's
appends before broadcasting. The oldest section can retain up to
`views_per_section - 1` extra views. Reopening an existing nonempty per-view
journal detects width 1 automatically and keeps one section per view. For new or
empty partitions, use 1,024 views per section only when certificates are small
and rollback to v2026.11.0 is not needed, and use fewer views for larger
certificates because startup buffers each section's decoded records above the
replay floor in view order (`replay_buffer` sizes the scan buffer and does not
cap that memory) ([#6306], [#6673]). Once a partition uses batched sections,
keep its width fixed for the life of the partition, because reopening validates
every record against `view / views_per_section` and panics on a mismatch
([#6306], [#6424]).

Reopening a voter partition that holds local votes panics unless the scheme is
the signer at the same participant index, even for votes below the replay floor.
For stateful counter signers, the voter keeps the section holding the highest
durable signing sequence until a higher slot is durable, so retention can reach
below the activity floor ([#6331], [#6456], [#6531]). Before skipping a view for
inactivity, the voter now rechecks whether it holds an uncontradicted proposal,
so a proposal received while skip budget is exhausted suppresses the skip and
other timeout reasons take precedence over inactivity ([#6718]).

Simplex voter rounds now share one `Arc<S>` committee instead of cloning the
roster per round, keep an owned signed nullify vote only for the current view,
and drop full historical certificates from in-memory rounds ([#6410], [#6412]).
The Simplex peer resolver now serves historical notarizations and nullifications
from published voter journal sections through `segmented::variable::Reader`
instead of holding full encoded histories in memory, keeping only the highest
finalization cached ([#6411]). On read failures from that journal, the resolver
ignores pruned entries, stops quietly on `Closed` or `Aborted`, and panics on
genuine storage errors ([#6478]).

All Simplex Marshal variants now emit `Update::Block` only after both the block
and a covering finalization at or above its height are durable. Queued consensus
finalization reports share per-epoch round-cache syncs, queued notarizations can
share flushes per epoch and archive, and deferred finalized writes can share the
paired archive sync at the end of a mailbox pass, so a mailbox reply no longer
guarantees a prior report's archive sync has started (`get_processed` may lag,
and a lookup between queued reports can observe a later finalization) ([#5817],
[#5834], [#6571]). On restart, Marshal scans stored blocks above both the
finalized tip and processed height, highest first, and restores the first
matching cached finalization. Resolver-supplied finalizations are not cached, so
reissue `hint_finalized` if still needed ([#5834]).

`marshal::Start` adds `Anchor` to start from a locally trusted, already
processed block without a finalization certificate ([#6177]). Marshal also
recovers without stalling when a pruned floor's anchor block is overtaken by
stored evidence. `core::Mailbox` adds `wait_for_floor` (span
`marshal.mailbox.wait_for_floor`), `try_get_block`, and
`get_anchor_and_successor` (span `marshal.mailbox.get_anchor_and_successor`),
which fetches the processed anchor and optional next height in one actor request
while overflow pruning preserves waiting anchor and floor requests ([#6470],
[#6638]).

Marshal now serves published height hits and actor-forwarded peer reads
concurrently from archive readers while writes or syncs run, adding spans
`marshal.reader.lookup` and `marshal.reader.serve`. Local misses, anchor-pair
lookups, and pending floors still route through the actor, and callers must
finish or cancel outstanding reads before reopening archives ([#6358], [#6638]).
Marshal now takes a finite pass over queued mailbox messages and handles up to
`Config::max_repair` backfill deliveries before the next pass even under
sustained reports, while incoming peer requests stay lowest priority.
`marshal::resolver::handler` splits deliveries and peer requests into separate
queues (each with the configured capacity, with overflow retention on deliveries
only) and moves the `backoff` counter into separate `deliveries` and `requests`
child scopes ([#6571]).

Custom `Blocks` and `Certificates` stores must supply `type Reader` and
`reader()` implementing `BlockReader` and `CertificateReader`, whose `Error`
must implement `commonware_storage::Error + Send`. `Blocks::Error` and
`Certificates::Error` now also require `commonware_storage::Error + Send + Sync
+ 'static`, so custom store error types must implement `is_closed_or_aborted`
([#6643]). `Blocks::prepare_read_by_digest` is optional and defaults to an actor
lookup ([#6358], [#6540]). `store::Certificates::Scheme` is renamed to
`Verifier` ([#6177]). Once a reader accepts a lookup, Marshal does not retry
storage read failures, treating `Closed` or `Aborted` as shutdown and panicking
on genuine storage errors ([#6478], [#6540]). On actor shutdown, Marshal drops
outstanding actor-owned sync waits, stops a paired archive sync as soon as
either half is interrupted, and ends quietly when a buffered write waiting on a
prior flush observes `Closed` or `Aborted` storage while panicking on other
write failures ([#6434], [#6511], [#6571]).

Marshal view-based cache pruning now starts asynchronous section removals
without blocking the view loop and waits before destroying an epoch ([#6333]).
Marshal persists the lowest retained section start across its four view
archives, once it is nonzero, in `{partition_prefix}-application-metadata`,
reapplies that cut when reopening the matching epoch to hide and finish removing
earlier sections and skip replay writes below it (a partial section's earlier
prefix can still reappear), and requires
`marshal::Config::prunable_items_per_section` to stay fixed for a partition
prefix ([#6653], [#6710]). Marshal now dispatches earlier finalized blocks while
a later batch's round-cache sync is pending ([#6394], [#6571]). `Inline`,
`Deferred`, and coded `Marshaled` can now build on their own locked-in proposal
before Marshal publishes it ([#5727]). Marshal reuses verified-block cache
writes for late notarized fetches and certifications ([#6401]) and shares a
coded block write when notarization arrives before verification queues it
([#6405]).

Coded Marshal attempts to relay its validated assigned shard to
`Recipients::AllBut(source)`. With a pending verifier, certification can wait
for one in-progress decode of the same commitment before requesting the block by
round. Without a verification task it can still fetch immediately. Verification
can also wait for an in-progress parent decode before requesting the parent
([#6443]). `marshal::coding::types::try_coding_config_for_participants(n)`
returns `None` below four participants (check the returned config with
`Scheme::supports` for the chosen coder) ([#6703]).

`commonware_consensus::types::coding::Commitment` tuple conversions now encode
each digest with its fixed-size codec instead of copying the digest byte slices
([#6434]). `marshal::Config::partition_prefix` docs now state its 199-byte limit
so derived partition names fit within the 255-byte runtime bound ([#6054]). The
`Block` docs now require `Digestible::digest` to commit to the block's contents,
including height and parent, and the `Relay::broadcast` parameter `payload` is
renamed to `digest` ([#4993]).

### Multimmit

`commonware_consensus::multimmit` adds the Multimmit single-epoch consensus
engine for concurrent producer chains. It exports `config`, `faults`
(`MultimmitFaults`), `scheme` (including `fn_dsa` and `ml_dsa` suites), `types`,
and `epoch` handoff. On non-`wasm32` targets, `multimmit` exports
`Engine::open`, `Planes`, `Running`, `Inspector`, and `marshal` (including
`boundary`, `epochs`, and `handoff`), while the `mocks` feature enables
`multimmit::mocks` and `multimmit::test_utils`. `examples/multilog` adds the
companion unpublished `commonware-multilog` example ([#4995], [#6526]).
Multimmit's ordinary, DA, and nullify roles require `certificate::Signer`, with
fixed-size signatures and `Bundler` on the ordinary role ([#4995], [#6456]).
Vote-certificate assembly skips re-encoding preverified votes ([#6491]).

`commonware_cryptography::certificate` adds `Bundler`, `Term`, and `Claim` for
verifying and bundling ordered multi-subject attestations across distinct
signers. `impl_certificate_individual!` implements `Bundler` for the generated
`Scheme`, with `certificate::individual::Bundle<Self::Signature>` as its bundle
type ([#4482]).

### Cryptography, Post-Quantum, and Coding

Certificate traits in `commonware_cryptography::certificate` replace
`certificate::Scheme` with separate role traits: `Verifier` (certificate
verification, dropping `PublicKey`), `Roster: Verifier` (adding `Name: Array`,
`me`, and `participants`), `Attester: Roster` (adding `Signature`, vote
verification, assembly, `is_attributable`, and `is_batchable`), `Signer:
Attester` (stateless `sign`), `StatefulSigner: Attester` (`sign_after` and
`apply_signature`, with a blanket impl for every `Signer`), and `Bundler:
Attester`. Unbounded codec sizing moves from `Verifier` to the new
`UnboundedCodec` trait. `Attester::Signature` drops `FixedSize` and now requires
`CodecShared<Cfg = ()> + MaxEncodeSize + ReadSize`.
`Verifier::verify_certificates` now takes a `&[(Subject, &Certificate)]` slice
and returns a per-item `Vec<bool>` instead of a `NonEmpty` iterator and `bool`,
and `verify_certificates_bisect` is removed in favor of `certificate::bisect`
([#4482], [#6177], [#6456]).

`Provider::Scheme` and `scheme(scope)` are renamed to `Verifier` and
`verifier(scope)`, and `Provider` adds required method
`certificate_codec_config_unbounded` (`ConstantProvider` requires `S:
UnboundedCodec`). `Scoped<S>` now bounds `S: Verifier`. `Scoped::scheme` and
`Scoped::into_scheme` are renamed to `full` and `into_full`, and `Scoped` adds
`as_full`. `certificate::indexed::Index` and `impl_certificate_indexed!` support
multi-era certificate verification across upgrades while preserving each era's
native certificate bytes ([#6177], [#6273]). `simplex::types` adds
`CertificateActivity` and `Activity::certificate`, and `Notarization`,
`Nullification`, `Finalization`, and `marshal::Start` accept verification-only
schemes. For group-key-only BLS12-381 threshold verification (including Simplex
standard and VRF), replace `Generic::certificate_verifier` and
`Scheme::certificate_verifier` with `GenericCertificateVerifier::new(namespace,
identity)` and `CertificateVerifier::new(namespace, identity)` ([#6177]).

`commonware_cryptography::certificate::individual` adds the shared per-signature
scheme `Generic<P, K, N>`, `Certificate<S>`, and `impl_certificate_individual!`
([#6026]). `ed25519::certificate::Generic` and `secp256r1::certificate::Generic`
move to `certificate::individual::Generic`. Ed25519's generated `Scheme<N>` now
takes a `BiMap<N, PublicKey>` instead of a `Set<PublicKey>`, and secp256r1
widens its `BiMap` name type to `Array`, so member names can differ from signing
keys ([#6026], [#6230]). `individual::Certificate` now shares its payload behind
an `Arc` and adds `verify` and `max_encode_size` ([#6217], [#6456]). Replace
direct `.signers` and `.signatures` field reads with `signers()` and
`signatures()` and struct literals with `Certificate::new(signers, signatures)`.
Serialized Ed25519 and secp256r1 certificates keep their wire encoding
([#6217]). `commonware_cryptography::Signer::sign` now documents that signing
must be deterministic: repeated calls with the same key, namespace, and message
must return the same signature bytes ([#6026]).

`commonware_cryptography::Crc32` and `commonware_cryptography::crc32` move to
the new `commonware-cryptography-crc` crate. It provides SIMD-backed Castagnoli
CRC-32C (`Crc32`, `Digest`, `checksum`, `checksum_parts`, `extend`) without
requiring `std`, makes `Crc32::resume` `const`, reuses flushed prefix CRCs
across paged appends, processes 16 bytes per step on the scalar fallback (also
used on x86-64 CPUs that lack AVX2 or PCLMULQDQ), and reads near address order
with prefetching on `X86V4C` for inputs over 65,536 bytes ([#6208], [#6211],
[#6429], [#6620], [#6624]).

`commonware_cryptography` adds `SecretHasher: Hasher + Zeroize` (with
nondestructive `snapshot` and default `hash_secret`) for wiping working state
after hashing secrets, implemented by portable and explicit `Blake3`,
`Keccak256`, and `Sha3_256` and by `commonware_cryptography_sha2::Sha256`
([#6550]). `commonware_cryptography::transcript::Transcript` becomes
`Transcript<H: transcript::Hasher = Blake3>`. The new `transcript::Hasher`
extends `SecretHasher<Digest: FixedArray<32>> + Clone` and is implemented by
`Blake3`, `Keccak256`, and `Sha3_256`. `commonware_cryptography` adds
`Sha3_256`/`CoreSha3_256`, and `transcript::Summary` adds `Zeroize` and
constant-time equality ([#6331], [#6460], [#6517], [#6550]).

`commonware_cryptography::Hasher` gains defaulted `strided_layout`,
`strided_pair_layout`, and `hash_strided` with `StridedLayout` for batch-hashing
equal-length messages in caller-owned slots ([#6383], [#6387], [#6424]).
`commonware_cryptography::strided` exports `layout` and `hash_bytes`, and
`commonware_cryptography::hash` exports `LaneKernel`, `find_counter`,
`run_chains`, `run_lockstep`, and `hash_many_bytes` ([#6331], [#6429]).

Portable hashers stay at `commonware_cryptography::{Blake3, Keccak256, Sha256,
Sha512}`, joined by the new `Sha3_256`. Explicit SIMD implementations live in
the new `commonware-cryptography-blake3` (adding `KeyedCounterBlocks`),
`commonware-cryptography-keccak`, and `commonware-cryptography-sha2` (adding
`sha256::compress_many_x86_v4c_groups` and `sha256::PreparedBlock`) crates and
share digest types with the parent crate ([#6331], [#6429], [#6461], [#6695]).
`commonware_cryptography::blake3` exports `Backend` (with required
`MAX_GATHER_CHUNKS: NonZeroUsize`, `start`, `finish`, `hash_subtree`, and
`merge`), `hash_across`, and `hash_many`, letting both portable and explicit
`Blake3` split large messages across workers in mixed batches while preserving
input order ([#6429], [#6562], [#6712]).

This release adds the following post-quantum, symmetric, and coding crates
alongside Simplex scheme integrations:

- `commonware-cryptography-ml-dsa` (platform `MlDsa44`, `MlDsa65`, `MlDsa87` via
  AWS-LC or RustCrypto, plus SIMD `native` variants) and
  `simplex::scheme::ml_dsa` ([#6027], [#6090], [#6331], [#6337])
- `commonware-cryptography-ml-kem` (platform `MlKem512`, `MlKem768`, `MlKem1024`
  via AWS-LC, plus SIMD `native` variants) implementing the new
  `commonware_cryptography::Kem` trait ([#6030], [#6031], [#6127], [#6331],
  [#6337])
- `commonware-cryptography-fn-dsa` (`FnDsa512`, `FnDsa1024`) and
  `simplex::scheme::fn_dsa` ([#6028], [#6331])
- `commonware-cryptography-slh-dsa` (SHA2, SHAKE, and BLAKE3 profiles) and
  `simplex::scheme::slh_dsa` ([#6331])
- `commonware-cryptography-faest` (FAEST and FAEST-EM, copying `Self::SIZE`
  bytes when decoding `Signature` so certificates cannot pin larger vote
  buffers) and `simplex::scheme::faest` ([#6331], [#6567])
- `commonware-cryptography-wots-c` (`TreeLayout<ROOTS, HEIGHT>`, `SlotSigner`,
  `W1024` and `W2048` profiles alongside smaller widths across BLAKE3, SHA-256,
  and SHA3-256, SIMD salt-search and chain kernels with bounded uniform-length
  chain scheduling, `EpochCommitment<D>`, `LightClientVerifier`, and
  `impl_certificate_wots_c!`, where light proofs use addressed `V::N`-byte nodes
  in each signer's upper path and full digests in the shared validator
  multiproof and epoch root, and on 16-byte profiles with two or more roots a
  malicious validator doing about 2^64 work at registration can make a vote that
  light verifiers accept and full validators reject), `simplex::scheme::wots_c`
  (counter signing, plus `fallback` with `Policy`, `Prover`, and
  `LightVerifier`, where peers accept a stateless signature once the signed view
  exceeds `SLOTS / 2`, so bind the WOTS+C hash family and fallback suite in the
  application namespace), and `commonware-stream-wots-c` (`Chains<V>`
  implementing `authentication::Keys` for SIPS, with `ChainKey<V>` as its public
  key, a fresh chain per direction, and WOTS+C parameters bound into the SAKE V2
  transcript, so give each WOTS+C hash family a separate V2 entry or connection
  namespace) ([#6331], [#6456], [#6461], [#6469], [#6531], [#6550], [#6553],
  [#6568], [#6660], [#6677], [#6678], [#6691], [#6695], [#6713])
- `commonware-cryptography-aes` (`Aes128`, `Aes192`, `Aes256`, `rijndael`, and
  `TweakedCtr`) ([#6331])
- `commonware-coding-reed-solomon` (wire-compatible GF(2^16) SIMD Reed-Solomon
  `Plan`, `Workspace`, and `ReedSolomon<H>` implementing
  `commonware_coding::Scheme`, consuming the same checked `Buf::chunk()` slice
  during `Scheme::encode`) ([#6464], [#6630])

Implementations of `commonware_coding::Scheme` must provide required `fn
supports(config: &Config) -> bool`, with `encode` and `decode` rejecting
unsupported shard counts ([#6703]). `commonware_coding::ReedSolomon` now rejects
unsupported original/recovery shard splits in `check` and `check_many` before
hashing ([#6693]).

`commonware_cryptography_curve25519::signing::VerifyingKey` now checks that
decoded 32-byte keys decode to a valid curve point during `Read::read_cfg` and
collection reads instead of deferring validation to signature verification
([#5844]). `commonware_cryptography::Secret<T>` now stores its value in
`MaybeUninit` and wipes its slot through a single pointer, including when the
inner destructor unwinds ([#6023], [#6469]). `commonware_math::algebra` adds
`HashToField` ([#5759]).

### QMDB

`qmdb::SnapshotBuild` is renamed to `qmdb::IndexBuild` ([#5839]). `init_cache`
is removed from `qmdb::any::Config`, `qmdb::current::Config`, and
`qmdb::store::Config`. Startup index rebuild now sorts retained key records in
memory and extends parallel rebuild, previously partitioned-only, to
unpartitioned indexes when `init_concurrency > 1`. Startup can hold every keyed
record from the floor to the tip in memory ([#6379], [#6424], [#6434]).
`qmdb::store::Db` and `Batch` now take an index type parameter `I` in place of
the translator `T`. Use `store::unpartitioned::{Db, Batch, Config}` or
`store::partitioned::{Db, Batch, Config}`, add `init_concurrency: NonZeroUsize`
to `store::Config`, and pass a `Spawner` context to `store::Db::init` ([#5650]).

`MerkleizedBatch` in `journal::authenticated` and in Any, Current, Immutable,
Keyless, and compact QMDB (along with `clearing::bajillion::PayoutBatch`) now
takes the concrete `Hasher` type `H` instead of the digest type `D`. Remove
redundant method-level hasher type arguments on `new_batch`, reads, and proof
methods ([#5926]).

Any, Current, Immutable, Keyless, and compact databases add consuming `snapshot`
methods that capture an owned point-in-time read view for concurrent serving and
proofs while appends and prunes continue ([#4532], [#5971]). Any and Current add
`prefetch`, `prefetch_child_floor(&batch)`, and ordered `prefetch_neighbors`,
and Any adds `prefetch_floor(floor, candidates)`, returning `Result<(),
commonware_runtime::Error>`, backed by `Contiguous::{prefetch, prefetch_dense}`
and journal counters `prefetched_pages` and `prefetch_failures` (a truncated
prefetch logs a warning with `budget` and `skipped_pages`). With `test-traits`,
`qmdb::any::traits::DbAny` requires `prefetch` and `prefetch_child_floor`.
`prefetch` and ordered `prefetch_neighbors` compact full candidate position
buffers during collection so temporary position memory scales with input key
count plus distinct locations ([#5216], [#6222], [#6224], [#6479], [#6635],
[#6707], [#6711]).

QMDB index and Merkle startup replay now reads stored encoded bytes directly,
decoding only operation tags and keys for Any, Current, Immutable, and Store
while hashing stored operation bytes for Merkle trees and proofs.
`qmdb::operation` adds `KeyConfig<K>`, required on operation codec configs for
Any, Current, and Immutable `init` and `sync` ([#6468], [#6495], [#6501]). Store
writes and deletes now resolve indexed update candidates without decoding old
values ([#6497]).

QMDB sync now reuses verified boundary pins and compatible in-flight requests
when a trusted target advances strictly on the same log. Fixed and variable
journals replay local leaves up to the current blob boundary or the target,
whichever comes first, while QMDB advances local pins in batches of at most
`Config::apply_batch_size` leaves ([#6459], [#6500], [#6709]). Current now
prunes its grafted tree in place when the whole-chunk boundary advances and
reuses durable pins for prunes within the same chunk ([#6503]). Ordered
partitioned indexes now store partitions in B+ trees instead of spill tables,
replacing the `spills` counter with `splits` ([#6380]).

QMDB batching removes the activity bitmap lock on Current ([#4601]), drops
duplicate value copies from Any, Current, and Immutable batch diffs ([#5863],
[#5887], [#5899]), and records each changed key's immediate parent location in
diffs ([#6392], [#6424]). Speculative reads on Any and Current and bitmap
changes on Current now resolve in parallel ([#6381], [#6382]), dense ancestor
searches narrow by key prefix ([#6417]), allocation overhead drops on batch
paths ([#5851]), and `Update` adds `into_value_and_cached` ([#5904]). Solidity
Merkle, BMT, and BLS12-381 verifiers reduce verification gas without changing
external ABI or proof formats ([#6334]).

### Journals, Archives, and Merkle Trees

Fixed and variable contiguous journals, prunable archives, caches, and ordinals
now enforce the exact requested live pruning boundary immediately on reads and
puts while physical deletion stays at section or blob granularity. Contiguous
journal `bounds().start` and `pruning_boundary` now track the live cut while
`retained` and `prune_target` track physical retention, and `Mutable::prune`
returns `true` only when whole blobs are removed ([#5478], [#6232]).

Custom implementations of `journal::contiguous::Contiguous` must update three
breaking changes: `type Item` now requires `commonware_codec::Read`, `read_many`
and `try_read_many_sync` now take `&[impl Borrow<u64> + Sync]` (which
`merkle::Location` now implements), and the trait adds required
`read_many_encoded` and `replay_encoded` plus defaulted `prefetch` and
`prefetch_dense` ([#5216], [#5900], [#6224], [#6479], [#6522]).
`journal::contiguous` adds `Snapshottable`, implemented by fixed and variable
journals, with owned `Reader` views. `journal::authenticated::Journal::snapshot`
returns an owned `authenticated::Snapshot` that can also serve proofs ([#4532]).

`journal::segmented::variable::Journal` adds `reader` and `publish` returning a
cloneable `Reader` that serves published sections while the writer appends
([#6396]). `journal::segmented::glob` adds `Reader` (`open`, `size`, `get`,
`get_many`) and `Glob::snapshot`, while `Oversized` adds `append_many`,
`value_snapshot`, `start_snapshot`, and `sync_markers`, and `journal::Error`
adds `SectionNotFlushed(u64)`. Glob single and batched appends now preflight
frame and aggregate size bounds before allocating ([#4861], [#4862], [#4863],
[#6368], [#6375]).

Prunable and immutable archives add concurrent `Reader` views and
`archive::Lookup`, and prunable archives add `start_prune`, `wait_for_removals`,
and `retained_start` (returning the first index of the oldest section pruning
keeps, resetting to zero on reopen) ([#6333], [#6358], [#6710]).
`commonware_storage::Error` is a new trait with `is_closed_or_aborted` for
distinguishing shutdown from storage failures ([#6540]). `Cache` startup now
decodes the first record in full and indexes later records from their stored
frame prefixes without decoding values ([#6501], [#6708]).
`journal::segmented::variable::Journal::append` now documents that the item's
frame ends at the section's new `size` ([#6708]). `Cache::put_sync` now syncs
earlier accepted retained writes even when the new index is below the live prune
floor (while still ignoring the below-floor write), and `Queue::enqueue_bulk`
with an empty iterator now commits earlier appends so they become durable and
visible to the reader ([#6625]).

Contiguous journal ranged replay now stops reading at the range's last page via
`buffer::paged::Replay::seek_to_range` ([#5860]). Unbounded variable contiguous
recovery rechecks the last retained acknowledged frame unless replay starts in a
nonempty successor blob, accounts for a mid-blob start when checking capacity,
keeps an empty successor when remaining positions are full, and bounds initial
batch reservations against remaining items and compressed sizes ([#5919],
[#6469], [#6521], [#6693]). Fixed contiguous `read_many` now copies consecutive
cached positions as one range ([#6107]), compressed journal item decoding
consumes the same checked `Buf::chunk()` slice ([#6630]), and fixed and variable
`Contiguous::read` futures box storage-miss state only on a cache miss
([#6627]). Freezer no longer grows a one-entry table before its entry reaches
`table_resize_frequency`, counts saturated entries once, increments `resizes`
only after growing, and uses 64-bit resize offsets ([#6693]).

Merkleized batches now retain unresolved ancestor changes even after
intermediate ancestor handles are dropped ([#5963]), and
`UnmerkleizedBatch::merkleize` records `base.pruning_boundary()` on the returned
`MerkleizedBatch` so child `update_leaf` calls (and `std` `update_leaf_digest`
and `update_leaf_batched`) return `Error::ElementPruned` for leaves pruned
before parent merkleization ([#6556]). `storage::merkle::hasher::Hasher` gains
defaulted `leaf_layout`, `leaf_digests`, `node_layout`, and `node_digest_many`,
and Merkle batching and authenticated journal replay group equal-length leaves
and parents into strided hash batches without changing positions or digests
([#6383], [#6384], [#6387], [#6424], [#6523]).
`merkle::verification::ProofStore::range_proof` now returns `ElementPruned` when
the range needs a shorter nonempty prefix than stored, and docs for
`Proof::verify_range_inclusion_and_extract_digests` and
`qmdb::ProofExt::verify_and_extract_digests` now state that the result omits
prefix and suffix accumulators, even for a single peak ([#6693]). QMDB Merkle
proof verification reuses one scratch buffer when encoding leaves ([#5903]).

### Runtime and Allocator

`commonware_runtime::iouring` now requires Linux 7.0 or later and replaces the
external `io-uring` crate with private Linux ABI bindings ([#5850], [#5880]).
`iouring::RingConfig` (including its `timeout_wheel_tick`, previously 5 ms by
default) and `Config::{with_ring_config, ring_config}` are removed ([#5532],
[#5880]). Configure submission ring size and per-ring concurrent storage depth
separately with `Config::{with_ring_size, ring_size}` and
`Config::{with_storage_queue_depth, storage_queue_depth}` (both `NonZeroU32`,
default 1,024), so network operations no longer consume storage queue slots
([#5880], [#5972]). Blocking tasks now run on a bounded pool of ringless threads
sharing one runner-wide I/O worker instead of spawning one ring per task,
configured via `with_max_blocking_threads` (default 512),
`with_min_blocking_threads` (default 0), and `with_blocking_keep_alive` (default
10 s) ([#6165]).

Native `io_uring` workers replace `eventfd` wakeups with futex bitset parking
and slack-free idle timers ([#5598], [#5837], [#5841]). They serve sleeps and
network deadlines from hierarchical timer wheels with a fixed 1,048,576 ns tick
and calibrate one idle spinner per runner ([#5532], [#6157]). Workers pass
`IORING_ENTER_NO_IOWAIT` on network-only waits, suppress successful cancellation
CQEs, and run `accept4` directly for TCP accepts ([#5836], [#5847], [#5979]).
Native `io_uring` storage runs `Blob::resize` with asynchronous
`IORING_OP_FTRUNCATE` and finishes `WriteOptions::SYNC` with one whole-file
data-sync barrier ([#5676], [#5840]). Workers also catch up deferred ring work
before polling and guard teardown against reentrant drops ([#5948], [#6272]).

`commonware_runtime::{Quota, RateLimiter, KeyedRateLimiter}` are now native
runtime types backed by the runtime clock, removing the `governor` dependency
and dropping its supertraits from `Clock`. Replace `direct_with_clock` and
`hashmap_with_clock` with `new(quota, clock)`, pass `&mut self` to `check` and
`check_key` (which now return `Result<(), SystemTime>`), and use the new
`until_ready` and `peek_key` methods ([#5821], [#5845]).

`Storage` adds `start_remove_many` returning a cloneable `Removal` future (with
`ready`, `submitted`, and `peek`) and metered counter
`runtime_storage_removals_submitted_total` ([#5737]). The Tokio storage backend
now orders directory operations per partition, batches unlinks with deferred
descriptor closes on its blocking pool, and drains pending directory work and
closes on shutdown ([#5729], [#5730], [#6209]). It retries the partition
directory open during blob removal only on `EMFILE` or `ENFILE` when it can free
closed descriptors, poisons an open when a `WriteOptions::SYNC` write fails, and
returns a view of the aligned buffer for lone direct-I/O Linux reads of at least
one 4,096-byte page ([#5846], [#6502], [#6520]).

Storage backends now unify error classification and bounds checking. Invalid or
empty partition names return `PartitionNameInvalid`. Empty blob names and
overlong partition (over 255 bytes) or blob (over 127 bytes) names return
`Error::Io(InvalidInput)`. Removing a missing named blob returns `BlobMissing`,
removing or scanning a missing partition returns `PartitionMissing`, and
nonempty reads past EOF return `BlobInsufficientLength`. `io_uring` preserves
underlying OS causes and returns `Closed` for reads observed after teardown
([#6017], [#6018], [#6053], [#6054], [#6478]). `commonware_runtime::Error` adds
`is_closed_or_aborted` ([#6434]).

Paged buffers now retire a blob's cached pages when its last handle drops,
making `CacheRef::{next_id, cache}` private ([#5477]). Paged buffers add
`{Writer, Sealed}::prune`, `Sealed::{warm, page_cache, pages_to_warm}`,
`Writer::{written, truncate_pages}`, `CacheRef::warm_limit`, `WarmError`,
`buffer::Write::try_snapshot`, and `buffer::Snapshot` ([#4861], [#5216],
[#5479], [#6706], [#6707]). They also size hint tables at four `u32` slots per
page, batch cold page misses on contiguous reads, and reject reads over
unwritten logical bytes ([#5626], [#6017], [#6415]).

`tokio::Config` adds `with_thread_start_hook`, which runs on Tokio workers,
blocking threads, dedicated threads, and Rayon workers created through the
context ([#6395]). Tokio TCP connections now reuse one timeout timer per half
([#6170]). With OpenTelemetry disabled, `tokio::telemetry::init` no longer drops
an eligible log message after a disabled `tracing::enabled!` check on the same
thread ([#6391]).

`commonware-allocator` adds the opt-in `mailloc` module (`mailloc` feature, with
`Mailloc`, `Region`, `Mapping`, `Heap`, `Config`, `Capacity`, `Commit`, `Purge`,
`Stats`, `Error`, plus optional `mailloc-allocator-api` and `mailloc-metrics`
features and an unpublished C ABI preload crate) ([#5898], [#6295], [#6399],
[#6414], [#6445], [#6457]). Enabling `commonware-runtime/mailloc` exports
`runtime_allocator_*` metrics when `Mailloc` is the active global allocator
([#5898], [#6457]).

### NonZero Configuration Types

Configuration fields, setters, and parameters that require positive values now
use `NonZeroU8`, `NonZeroU32`, `NonZeroU64`, `NonZeroUsize`, or
`NonZeroDuration`. `NonZeroDuration::{new, new_panic}` are now `const`, so
`NZDuration!` works in const contexts ([#5972]).

- `commonware_utils`: `modulo` (`NonZeroU64`), `channel::tracked::bounded`
  (`NonZeroUsize`), and `Faults::{max_faults, quorum}` (`NonZeroU32`, or call
  `ordered::Quorum` on a participant set) ([#6456])
- `commonware_math`: `ntt::Matrix::as_polynomials` (`NonZeroUsize`)
- `commonware_consensus`: `simplex::Config::{leader_timeout, timeout_retry}`,
  `simplex::elector::{Terms::stable, RoundRobin::with_term}`
  (`NonZeroDuration`), `simplex::elector::Random::select_leader` (`NonZeroU32`)
- `commonware_p2p`: `discovery::Config::{handshake_timeout, dial_timeout,
  dial_frequency, gossip_bit_vec_frequency}` (`NonZeroDuration`) and
  `peer_gossip_max_count` (`NonZeroUsize`), `lookup::Config::{handshake_timeout,
  dial_timeout, ping_frequency, dial_frequency}` (`NonZeroDuration`)
- `commonware_stream`: `utils::Timeout::new` (`NonZeroDuration`)
- `commonware_resolver`: `opaque::init` `fetch_retry_delay` (`NonZeroDuration`)
- `commonware_runtime`: `deterministic::Config::{with_cycle, cycle}`
  (`NonZeroDuration`), `tokio::Config` and `iouring::Config` `worker_threads`
  (`NonZeroUsize`), `connect_timeout` and `read_write_timeout`
  (`NonZeroDuration`) with setters and accessors, `with_global_queue_interval`
  (`NonZeroU32`, with getter returning `Option<NonZeroU32>` on Tokio and
  `NonZeroU32` on `io_uring`), and `tokio::Config` `max_blocking_threads`
  (`NonZeroUsize`)
- `commonware_storage`: `freezer::Config::{table_resize_frequency,
  table_resize_chunk_size}`,
  `archive::immutable::Config::{freezer_table_resize_frequency,
  freezer_table_resize_chunk_size}`
- `commonware_deployer`: `aws::{create, update}` `concurrency` (`NonZeroUsize`)
  and `aws::profile` `duration` (`NonZeroU64`)

### Stateful Applications and Removals

`commonware_glue::dkg` and the `commonware-dkg` example are removed, while
`commonware_cryptography::bls12381::dkg` remains ([#6221]). The published
`commonware-flood` example is also removed ([#5813]).

In `commonware_glue::stateful::db`, `DatabaseSet::{apply, finalize, prune}` now
consume and return the set. `DatabaseSet` drops `Clone`. `DatabaseSet::Readers`
now requires `Clone + Send + Sync + 'static`, and the `db::Merkleized` trait
adds a `Clone` supertrait. `ManagedDb` adds `Snapshot` and `DatabaseSet` adds
`Snapshots`. Both gain `snapshot` and return snapshots from `finalize`.
`ManagedDb::new_batch(Reader<Self>)` and
`DatabaseSet::new_batches(&Self::Readers)` return futures yielding `Result<_,
Closed>`, and `Reader::read` returns `Result<ReadGuard<'_, T>, Closed>`. Use
`Single<T>` for a one-database set ([#6358]).

`Shared`, `WriteSlot`, `BatchContext`, `AttachableResolver`,
`AttachableResolverSet`, and `db::p2p::Mailbox::attach_database` are removed,
and `db::p2p::Mailbox` drops its database type parameter. Remove
`db::p2p::Config::database`. Create a publisher and subscriber with
`db::Publisher::new(&context)`, set `stateful::Config::snapshot_publisher`, and
pass the subscriber or a member from `members()` to
`db::p2p::Actor::new(context, cfg, subscriber)`.
`stateful::Mailbox::subscribe_databases` now returns readers ([#6358]).
`db::p2p::Config` adds `operation_codec_config`. Set it to the same operation
decoder settings on every peer, using `()` for unit codecs ([#5833]).
`db::p2p::Actor` now panics on genuine storage read failures while serving
snapshots and stops quietly on `Closed` or `Aborted` ([#6540]).

`stateful::Application::SigningScheme` is renamed to `Verifier`. The futures
returned by `prepare`, `propose`, and `process` now yield `Result<_,
ExecutionError>`, where `ExecutionError` has variants `Stale`, `Closed`,
`Invalid(String)`, and `Fatal(BoxedError)`. QMDB batch merkleization now uses
`db::qmdb::BatchError` as its error type ([#6177], [#6273], [#6358], [#6540]).
Stateful actors drop outstanding sync waits on shutdown, follow overtaken floor
anchors in the syncer (reading the anchor and its successor in one
`get_anchor_and_successor` request and starting from the successor only when its
commitment matches the selected finalization), and prefetch child floor raises
alongside processing ([#6222], [#6470], [#6479], [#6511], [#6638], [#6711]).
`PruneConfig::retained_qmdb_blocks` docs no longer describe `0` as generally
safe and advise raising it when peers are still fetching operations during
pruning ([#6459]).

The unpublished `examples/upgrade` example starts with Ed25519 handshake keys,
X25519, and BLAKE3 on keyed SAKE V0 and CUPS V0, with BLS12-381 certificates,
moves through named SAKE V2, ML-DSA-65, FN-DSA-512, ML-KEM-768, ML-KEM-1024,
SHA3-256, and CUPS V1, and finishes at `--wots-c-epoch` (default 18) on SAKE V2
entry 3 with SLH-DSA-SHA2-128f identities, WOTS+C SIPS signed plaintext streams,
and per-epoch WOTS+C votes with SLH-DSA fallback after 64 views, checking
validator counts via `Scheme::supports` and bounding coded blocks via
`CodingContext::MAX_ENCODE_SIZE` ([#6177], [#6273], [#6460], [#6564], [#6703],
[#6704]). `examples/estimator` adds fault-derived thresholds (`<a>f+<b>` and
`n-<a>f` with `resilience=R`), `Threshold::Faults`, `FaultBound`, Multimmit
scripts, and runtime-driven event delivery ([#4990], [#6320]).

### Parallelism, SIMD, Encoding, and Utilities

`commonware_parallel::Strategy::spawn` now uses precise capture (`use<Self, F,
T>`) so returned futures can outlive the borrow of `&self` ([#4986]).
`Strategy`, `Batches`, `certificate::Attester`, Simplex certificate builders,
and BLS `combine_messages` drop `Send` bounds on input iterators consumed
locally ([#5345], [#6456]). `commonware_parallel::RayonPools` coordinates
disjoint Linux CPU placement across separate Rayon pools in Tokio and `io_uring`
runners, preferring separate physical cores and preserving spare threads shared
by all pools' masks ([#6525], [#6549], [#6551]). `Rayon::spawn` adds a
caller-thread inline burst budget and single-flight cold seeding, and idle Rayon
workers skip empty deques during early spin rounds ([#6025], [#6365]).

`commonware_simd` adds `ClMul` as a supertrait of `Neon` and `X86V4C`, moves
`U16`, `u16_xor`, `u16_shl`, and `u16_shr` from `Neon` to `Simd`, and adds
required `X86V4C::zero_upper(self)` to clear upper vector state above 128 bits
without changing live values. It also adds `u16`, `u32`, `u32x4`, `u64`,
CRC-32C, carry-less multiply, AES, SHA-512, equality, GF affine, and prefetch
methods across `Simd`, `Neon`, `ArmV9`, and `X86V4C`, and adds
`commonware_simd::transpose` ([#6090], [#6127], [#6208], [#6331], [#6380],
[#6464], [#6695]).

`commonware_codec` adds `FixedArray<const N: usize>` (also implemented by
`#[derive(FixedArray)]`) and `ReadSize::peek_size` ([#6456], [#6550]). `Lazy<T>`
now uses `ReadSize` to read variable-size encodings without extra framing, adds
`Lazy::encoded` to cache serialized bytes eagerly, and makes `Lazy::new` `const`
under `std` ([#6366], [#6456]). `commonware_actor::mailbox::Receiver<T: Policy>`
adds `drain(&mut self) -> Vec<T>`, returning ready messages followed by
policy-retained overflow in delivery order ([#6571]).

`commonware_utils` adds `NonEmptyBytes` and `NonEmptyBytes!`,
`bplus_tree::BPlusTree`, `radix::Map`, `ordered::BiMap::from(Set)`,
`bitmap::Atomic::prefetch`, `sync::TracedAsyncRwLock::try_read`, and
`cache::Cache` slot and eviction helpers (`SlotEntry`, `Evicted`,
`ExpectedEntry`, `get_or_insert_mut_with_prior_key`,
`get_or_insert_mut_expected`, `get_or_insert_mut_expected_with_prior_key`,
`expect`, `expect_returning_evicted`, `is_referenced`, `main_capacity`,
`remove_returning_slot`, `key_at`, `remove_at`) ([#5216], [#5477], [#5736],
[#6222], [#6230], [#6273], [#6358], [#6380], [#6468]).

### Deployer, Toolchain, and Dependencies

`commonware_deployer::aws` adds `INSTANCE_PROFILE_ENV`
(`COMMONWARE_DEPLOYER_INSTANCE_PROFILE`) so instances can download S3 artifacts
with an EC2 instance profile in `us-east-1` instead of presigned URLs. `aws::s3`
replaces its client, bucket, and presigning free functions (`create_client`,
`ensure_bucket_exists`, `object_exists`, `cache_and_presign`, `presign_url`,
`delete_prefix`, `delete_bucket`, `delete_bucket_and_contents`,
`upload_instance_files`) with `Access`, `Bucket`, and `Downloads`.
`aws::ec2::launch_instances` adds `instance_profile: Option<&str>` after
`key_name`. `aws::Error` adds `BucketRegionMismatch` and
`InvalidInstanceProfile`, `S3Operation` adds `HeadBucket` and `PutObject`, and
public IP lookup for SSH ingress now bypasses the HTTP proxy ([#5931]).
`aws::TRACES_PORT` (4318) is now public, and Node Exporter enables the `ethtool`
and `qdisc` collectors ([#4989]).

The workspace removes `governor`, `io-uring`, `crc`, and `crc-fast` from its
workspace dependencies, updates `aws-lc-rs` to 1.19.0 (with `aws-lc-sys`
0.47.0), `tokio` to 1.54.2, `curve25519-dalek` to 5.1.0 (fixing
`RUSTSEC-2026-0620` in its optional AVX-512 backend), and `ecdsa` to 0.17.1
(replacing yanked 0.17.0, with lockfile updates to `elliptic-curve` 0.14.3 and
`pin-project-lite` 0.2.19 replacing yanked 0.2.17), and keeps Rust 1.95.0 as its
minimum supported version ([#5821], [#5850], [#6027], [#6031], [#6208], [#6209],
[#6569]). Hosted MCP downloads now retry transient transport errors and HTTP
408, 429, and 5xx responses ([#6338]). Contributor tooling adds `just
implied-bounds` and `just fuzz_jobs=N fuzz` and fixes `just check-stability -p
<crate>` ([#6135], [#6198], [#6261]).

### Testing

`commonware_runtime::deterministic` adds multi-host simulation with `World`,
`Host`, `Runner::{orchestrate, orchestrate_and_recover}`, `Checkpoint::hosts`,
and `Context::{ip, storage}`. It also adds
`commonware_runtime::network::simulated` (`bandwidth`, `delivery`, `scheduler`,
`socket`, with `deterministic::network` re-exports), replaces
`Context::storage_fault_config` with `deterministic::storage::Oracle`, and
reorders `deterministic::Blob` wrapper layers ([#6320]).
`deterministic::FaultConfig` adds `reorder_rate`, `reopen_flush_rate`,
`in_call_order`, `reorder`, and `reopen_flush` to model overlapping mutation
reordering and unsynced bytes across reopen ([#6087]), and deterministic storage
no longer draws faults for empty reads or for ranges past the largest file
offset ([#6018], [#6054], [#6705]). `deterministic::Checkpoint` adds
`fork_storage` under `test-utils` ([#5832]).
`commonware_p2p::simulated::Network` drops its runtime `Network` bound, `Oracle`
adds `update_link` and `limit_backlog`, and split simulated senders enforce the
original checked recipient set ([#6320], [#6517]).

With `commonware-runtime/test-utils`, `runtime::mocks` adds `Gated`, `Gates`,
`DelayedOpenContext`, `DelayedReadContext`, `DelayedReadBlob`,
`DeferredRemoves`, `DeferredRemoveContext`, and `RecordingSnapshot::removes`,
and `runtime::telemetry::metrics` adds `metric_sum` and `histogram_percentile`
([#4987], [#5737]). With `commonware-stream/test-utils`, `sake::Suite` and
`SakeCupsSuite` add signer-free `keyed` and `named` constructors and
`sips::Suite` adds `keyed`, `named`, and `sips` ([#6177], [#6659], [#6719]).
`commonware_p2p::utils::mocks` adds `NoopBlocker<N>` under `mocks` ([#4988]).
`commonware_consensus::twins` extracts the shared twins test framework under
`mocks` ([#4992]). `commonware_invariants::minifuzz::Builder` adds
`with_partition` ([#6160]). `commonware_parallel::mocks` adds `worker_cpu_masks`
on Linux under `test-utils` ([#6525]).

`commonware_simd::check_consistent` now returns the scalar result `R` instead of
`()` ([#6348]), and `commonware_simd` adds `check_dispatch` ([#6352]).
`commonware_cryptography::certificate::mocks` adds `Bundle` helpers,
`certificate_signers`, `malformed` (requiring `Attester<Signature: FixedSize>`),
and `Suite` (requiring `Signer + Bundler` with fixed-size signatures). The new
`commonware_cryptography::test` module (under `mocks`) provides hasher and
`secret_hasher` test helpers, `simplex::scheme::wots_c` adds plain and fallback
fixtures under `mocks`, and `commonware_math::algebra::test_suites` adds
`fuzz_hash_to_field` ([#4482], [#5759], [#6331], [#6429], [#6456], [#6531],
[#6550]). `#[test_async]` and `#[test_traced]` avoid adding a duplicate
`#[test]` on `rstest` functions, and `#[test_traced]` and
`#[test_collect_traces]` preserve callsite filtering across threads ([#6223],
[#6235]). New crates add `arbitrary` features where applicable (including
`ChainKey` in `commonware-stream-wots-c`) and `fuzz` plans for `ml-dsa`,
`ml-kem`, `crc`, and `mailloc` ([#5898], [#6090], [#6127], [#6208], [#6331],
[#6464], [#6660]).

[#4482]: https://github.com/commonwarexyz/monorepo/pull/4482
[#4532]: https://github.com/commonwarexyz/monorepo/pull/4532
[#4601]: https://github.com/commonwarexyz/monorepo/pull/4601
[#4861]: https://github.com/commonwarexyz/monorepo/pull/4861
[#4862]: https://github.com/commonwarexyz/monorepo/pull/4862
[#4863]: https://github.com/commonwarexyz/monorepo/pull/4863
[#4985]: https://github.com/commonwarexyz/monorepo/pull/4985
[#4986]: https://github.com/commonwarexyz/monorepo/pull/4986
[#4987]: https://github.com/commonwarexyz/monorepo/pull/4987
[#4988]: https://github.com/commonwarexyz/monorepo/pull/4988
[#4989]: https://github.com/commonwarexyz/monorepo/pull/4989
[#4990]: https://github.com/commonwarexyz/monorepo/pull/4990
[#4991]: https://github.com/commonwarexyz/monorepo/pull/4991
[#4992]: https://github.com/commonwarexyz/monorepo/pull/4992
[#4993]: https://github.com/commonwarexyz/monorepo/pull/4993
[#4994]: https://github.com/commonwarexyz/monorepo/pull/4994
[#4995]: https://github.com/commonwarexyz/monorepo/pull/4995
[#5216]: https://github.com/commonwarexyz/monorepo/pull/5216
[#5345]: https://github.com/commonwarexyz/monorepo/pull/5345
[#5477]: https://github.com/commonwarexyz/monorepo/pull/5477
[#5478]: https://github.com/commonwarexyz/monorepo/pull/5478
[#5479]: https://github.com/commonwarexyz/monorepo/pull/5479
[#5532]: https://github.com/commonwarexyz/monorepo/pull/5532
[#5598]: https://github.com/commonwarexyz/monorepo/pull/5598
[#5626]: https://github.com/commonwarexyz/monorepo/pull/5626
[#5650]: https://github.com/commonwarexyz/monorepo/pull/5650
[#5676]: https://github.com/commonwarexyz/monorepo/pull/5676
[#5727]: https://github.com/commonwarexyz/monorepo/pull/5727
[#5729]: https://github.com/commonwarexyz/monorepo/pull/5729
[#5730]: https://github.com/commonwarexyz/monorepo/pull/5730
[#5736]: https://github.com/commonwarexyz/monorepo/pull/5736
[#5737]: https://github.com/commonwarexyz/monorepo/pull/5737
[#5747]: https://github.com/commonwarexyz/monorepo/pull/5747
[#5759]: https://github.com/commonwarexyz/monorepo/pull/5759
[#5813]: https://github.com/commonwarexyz/monorepo/pull/5813
[#5817]: https://github.com/commonwarexyz/monorepo/pull/5817
[#5821]: https://github.com/commonwarexyz/monorepo/pull/5821
[#5832]: https://github.com/commonwarexyz/monorepo/pull/5832
[#5833]: https://github.com/commonwarexyz/monorepo/pull/5833
[#5834]: https://github.com/commonwarexyz/monorepo/pull/5834
[#5836]: https://github.com/commonwarexyz/monorepo/pull/5836
[#5837]: https://github.com/commonwarexyz/monorepo/pull/5837
[#5839]: https://github.com/commonwarexyz/monorepo/pull/5839
[#5840]: https://github.com/commonwarexyz/monorepo/pull/5840
[#5841]: https://github.com/commonwarexyz/monorepo/pull/5841
[#5844]: https://github.com/commonwarexyz/monorepo/pull/5844
[#5845]: https://github.com/commonwarexyz/monorepo/pull/5845
[#5846]: https://github.com/commonwarexyz/monorepo/pull/5846
[#5847]: https://github.com/commonwarexyz/monorepo/pull/5847
[#5850]: https://github.com/commonwarexyz/monorepo/pull/5850
[#5851]: https://github.com/commonwarexyz/monorepo/pull/5851
[#5860]: https://github.com/commonwarexyz/monorepo/pull/5860
[#5863]: https://github.com/commonwarexyz/monorepo/pull/5863
[#5880]: https://github.com/commonwarexyz/monorepo/pull/5880
[#5887]: https://github.com/commonwarexyz/monorepo/pull/5887
[#5891]: https://github.com/commonwarexyz/monorepo/pull/5891
[#5898]: https://github.com/commonwarexyz/monorepo/pull/5898
[#5899]: https://github.com/commonwarexyz/monorepo/pull/5899
[#5900]: https://github.com/commonwarexyz/monorepo/pull/5900
[#5903]: https://github.com/commonwarexyz/monorepo/pull/5903
[#5904]: https://github.com/commonwarexyz/monorepo/pull/5904
[#5919]: https://github.com/commonwarexyz/monorepo/pull/5919
[#5926]: https://github.com/commonwarexyz/monorepo/pull/5926
[#5931]: https://github.com/commonwarexyz/monorepo/pull/5931
[#5948]: https://github.com/commonwarexyz/monorepo/pull/5948
[#5963]: https://github.com/commonwarexyz/monorepo/pull/5963
[#5971]: https://github.com/commonwarexyz/monorepo/pull/5971
[#5972]: https://github.com/commonwarexyz/monorepo/pull/5972
[#5979]: https://github.com/commonwarexyz/monorepo/pull/5979
[#6017]: https://github.com/commonwarexyz/monorepo/pull/6017
[#6018]: https://github.com/commonwarexyz/monorepo/pull/6018
[#6023]: https://github.com/commonwarexyz/monorepo/pull/6023
[#6025]: https://github.com/commonwarexyz/monorepo/pull/6025
[#6026]: https://github.com/commonwarexyz/monorepo/pull/6026
[#6027]: https://github.com/commonwarexyz/monorepo/pull/6027
[#6028]: https://github.com/commonwarexyz/monorepo/pull/6028
[#6030]: https://github.com/commonwarexyz/monorepo/pull/6030
[#6031]: https://github.com/commonwarexyz/monorepo/pull/6031
[#6053]: https://github.com/commonwarexyz/monorepo/pull/6053
[#6054]: https://github.com/commonwarexyz/monorepo/pull/6054
[#6087]: https://github.com/commonwarexyz/monorepo/pull/6087
[#6090]: https://github.com/commonwarexyz/monorepo/pull/6090
[#6107]: https://github.com/commonwarexyz/monorepo/pull/6107
[#6127]: https://github.com/commonwarexyz/monorepo/pull/6127
[#6135]: https://github.com/commonwarexyz/monorepo/pull/6135
[#6155]: https://github.com/commonwarexyz/monorepo/pull/6155
[#6157]: https://github.com/commonwarexyz/monorepo/pull/6157
[#6160]: https://github.com/commonwarexyz/monorepo/pull/6160
[#6165]: https://github.com/commonwarexyz/monorepo/pull/6165
[#6170]: https://github.com/commonwarexyz/monorepo/pull/6170
[#6177]: https://github.com/commonwarexyz/monorepo/pull/6177
[#6198]: https://github.com/commonwarexyz/monorepo/pull/6198
[#6208]: https://github.com/commonwarexyz/monorepo/pull/6208
[#6209]: https://github.com/commonwarexyz/monorepo/pull/6209
[#6211]: https://github.com/commonwarexyz/monorepo/pull/6211
[#6217]: https://github.com/commonwarexyz/monorepo/pull/6217
[#6220]: https://github.com/commonwarexyz/monorepo/pull/6220
[#6221]: https://github.com/commonwarexyz/monorepo/pull/6221
[#6222]: https://github.com/commonwarexyz/monorepo/pull/6222
[#6223]: https://github.com/commonwarexyz/monorepo/pull/6223
[#6224]: https://github.com/commonwarexyz/monorepo/pull/6224
[#6230]: https://github.com/commonwarexyz/monorepo/pull/6230
[#6232]: https://github.com/commonwarexyz/monorepo/pull/6232
[#6235]: https://github.com/commonwarexyz/monorepo/pull/6235
[#6261]: https://github.com/commonwarexyz/monorepo/pull/6261
[#6272]: https://github.com/commonwarexyz/monorepo/pull/6272
[#6273]: https://github.com/commonwarexyz/monorepo/pull/6273
[#6295]: https://github.com/commonwarexyz/monorepo/pull/6295
[#6302]: https://github.com/commonwarexyz/monorepo/pull/6302
[#6306]: https://github.com/commonwarexyz/monorepo/pull/6306
[#6320]: https://github.com/commonwarexyz/monorepo/pull/6320
[#6331]: https://github.com/commonwarexyz/monorepo/pull/6331
[#6333]: https://github.com/commonwarexyz/monorepo/pull/6333
[#6334]: https://github.com/commonwarexyz/monorepo/pull/6334
[#6337]: https://github.com/commonwarexyz/monorepo/pull/6337
[#6338]: https://github.com/commonwarexyz/monorepo/pull/6338
[#6348]: https://github.com/commonwarexyz/monorepo/pull/6348
[#6352]: https://github.com/commonwarexyz/monorepo/pull/6352
[#6358]: https://github.com/commonwarexyz/monorepo/pull/6358
[#6365]: https://github.com/commonwarexyz/monorepo/pull/6365
[#6366]: https://github.com/commonwarexyz/monorepo/pull/6366
[#6367]: https://github.com/commonwarexyz/monorepo/pull/6367
[#6368]: https://github.com/commonwarexyz/monorepo/pull/6368
[#6375]: https://github.com/commonwarexyz/monorepo/pull/6375
[#6379]: https://github.com/commonwarexyz/monorepo/pull/6379
[#6380]: https://github.com/commonwarexyz/monorepo/pull/6380
[#6381]: https://github.com/commonwarexyz/monorepo/pull/6381
[#6382]: https://github.com/commonwarexyz/monorepo/pull/6382
[#6383]: https://github.com/commonwarexyz/monorepo/pull/6383
[#6384]: https://github.com/commonwarexyz/monorepo/pull/6384
[#6387]: https://github.com/commonwarexyz/monorepo/pull/6387
[#6391]: https://github.com/commonwarexyz/monorepo/pull/6391
[#6392]: https://github.com/commonwarexyz/monorepo/pull/6392
[#6394]: https://github.com/commonwarexyz/monorepo/pull/6394
[#6395]: https://github.com/commonwarexyz/monorepo/pull/6395
[#6396]: https://github.com/commonwarexyz/monorepo/pull/6396
[#6399]: https://github.com/commonwarexyz/monorepo/pull/6399
[#6401]: https://github.com/commonwarexyz/monorepo/pull/6401
[#6405]: https://github.com/commonwarexyz/monorepo/pull/6405
[#6410]: https://github.com/commonwarexyz/monorepo/pull/6410
[#6411]: https://github.com/commonwarexyz/monorepo/pull/6411
[#6412]: https://github.com/commonwarexyz/monorepo/pull/6412
[#6414]: https://github.com/commonwarexyz/monorepo/pull/6414
[#6415]: https://github.com/commonwarexyz/monorepo/pull/6415
[#6417]: https://github.com/commonwarexyz/monorepo/pull/6417
[#6424]: https://github.com/commonwarexyz/monorepo/pull/6424
[#6429]: https://github.com/commonwarexyz/monorepo/pull/6429
[#6434]: https://github.com/commonwarexyz/monorepo/pull/6434
[#6443]: https://github.com/commonwarexyz/monorepo/pull/6443
[#6445]: https://github.com/commonwarexyz/monorepo/pull/6445
[#6456]: https://github.com/commonwarexyz/monorepo/pull/6456
[#6457]: https://github.com/commonwarexyz/monorepo/pull/6457
[#6459]: https://github.com/commonwarexyz/monorepo/pull/6459
[#6460]: https://github.com/commonwarexyz/monorepo/pull/6460
[#6461]: https://github.com/commonwarexyz/monorepo/pull/6461
[#6464]: https://github.com/commonwarexyz/monorepo/pull/6464
[#6468]: https://github.com/commonwarexyz/monorepo/pull/6468
[#6469]: https://github.com/commonwarexyz/monorepo/pull/6469
[#6470]: https://github.com/commonwarexyz/monorepo/pull/6470
[#6478]: https://github.com/commonwarexyz/monorepo/pull/6478
[#6479]: https://github.com/commonwarexyz/monorepo/pull/6479
[#6491]: https://github.com/commonwarexyz/monorepo/pull/6491
[#6495]: https://github.com/commonwarexyz/monorepo/pull/6495
[#6497]: https://github.com/commonwarexyz/monorepo/pull/6497
[#6500]: https://github.com/commonwarexyz/monorepo/pull/6500
[#6501]: https://github.com/commonwarexyz/monorepo/pull/6501
[#6502]: https://github.com/commonwarexyz/monorepo/pull/6502
[#6503]: https://github.com/commonwarexyz/monorepo/pull/6503
[#6511]: https://github.com/commonwarexyz/monorepo/pull/6511
[#6517]: https://github.com/commonwarexyz/monorepo/pull/6517
[#6520]: https://github.com/commonwarexyz/monorepo/pull/6520
[#6521]: https://github.com/commonwarexyz/monorepo/pull/6521
[#6522]: https://github.com/commonwarexyz/monorepo/pull/6522
[#6523]: https://github.com/commonwarexyz/monorepo/pull/6523
[#6525]: https://github.com/commonwarexyz/monorepo/pull/6525
[#6526]: https://github.com/commonwarexyz/monorepo/pull/6526
[#6531]: https://github.com/commonwarexyz/monorepo/pull/6531
[#6540]: https://github.com/commonwarexyz/monorepo/pull/6540
[#6549]: https://github.com/commonwarexyz/monorepo/pull/6549
[#6550]: https://github.com/commonwarexyz/monorepo/pull/6550
[#6551]: https://github.com/commonwarexyz/monorepo/pull/6551
[#6553]: https://github.com/commonwarexyz/monorepo/pull/6553
[#6556]: https://github.com/commonwarexyz/monorepo/pull/6556
[#6562]: https://github.com/commonwarexyz/monorepo/pull/6562
[#6564]: https://github.com/commonwarexyz/monorepo/pull/6564
[#6566]: https://github.com/commonwarexyz/monorepo/pull/6566
[#6567]: https://github.com/commonwarexyz/monorepo/pull/6567
[#6568]: https://github.com/commonwarexyz/monorepo/pull/6568
[#6569]: https://github.com/commonwarexyz/monorepo/pull/6569
[#6571]: https://github.com/commonwarexyz/monorepo/pull/6571
[#6620]: https://github.com/commonwarexyz/monorepo/pull/6620
[#6624]: https://github.com/commonwarexyz/monorepo/pull/6624
[#6625]: https://github.com/commonwarexyz/monorepo/pull/6625
[#6627]: https://github.com/commonwarexyz/monorepo/pull/6627
[#6630]: https://github.com/commonwarexyz/monorepo/pull/6630
[#6635]: https://github.com/commonwarexyz/monorepo/pull/6635
[#6638]: https://github.com/commonwarexyz/monorepo/pull/6638
[#6643]: https://github.com/commonwarexyz/monorepo/pull/6643
[#6653]: https://github.com/commonwarexyz/monorepo/pull/6653
[#6657]: https://github.com/commonwarexyz/monorepo/pull/6657
[#6658]: https://github.com/commonwarexyz/monorepo/pull/6658
[#6659]: https://github.com/commonwarexyz/monorepo/pull/6659
[#6660]: https://github.com/commonwarexyz/monorepo/pull/6660
[#6673]: https://github.com/commonwarexyz/monorepo/pull/6673
[#6677]: https://github.com/commonwarexyz/monorepo/pull/6677
[#6678]: https://github.com/commonwarexyz/monorepo/pull/6678
[#6691]: https://github.com/commonwarexyz/monorepo/pull/6691
[#6693]: https://github.com/commonwarexyz/monorepo/pull/6693
[#6695]: https://github.com/commonwarexyz/monorepo/pull/6695
[#6703]: https://github.com/commonwarexyz/monorepo/pull/6703
[#6704]: https://github.com/commonwarexyz/monorepo/pull/6704
[#6705]: https://github.com/commonwarexyz/monorepo/pull/6705
[#6706]: https://github.com/commonwarexyz/monorepo/pull/6706
[#6707]: https://github.com/commonwarexyz/monorepo/pull/6707
[#6708]: https://github.com/commonwarexyz/monorepo/pull/6708
[#6709]: https://github.com/commonwarexyz/monorepo/pull/6709
[#6710]: https://github.com/commonwarexyz/monorepo/pull/6710
[#6711]: https://github.com/commonwarexyz/monorepo/pull/6711
[#6712]: https://github.com/commonwarexyz/monorepo/pull/6712
[#6713]: https://github.com/commonwarexyz/monorepo/pull/6713
[#6718]: https://github.com/commonwarexyz/monorepo/pull/6718
[#6719]: https://github.com/commonwarexyz/monorepo/pull/6719

## v2026.11.0

### Stability

The following crates and APIs are now BETA ([#5810]):

- `commonware_storage::qmdb`
- `commonware_storage::merkle`
- `commonware_storage::merkle::mmr`
- `commonware_storage::merkle::mmb`
- `commonware_storage::bmt`
- `commonware_storage::journal::authenticated`
- `commonware_storage::AuthenticatedBitMap`
- `commonware_storage::MerkleizedBitMap`
- `commonware_storage::UnmerkleizedBitMap`
- `commonware_storage::index::immutable`
- `commonware_storage::journal::contiguous::fixed::Journal::init_at_size`
- `commonware_storage::journal::contiguous::variable::Journal::init_at_size`
- `commonware_coding`
- `commonware_cryptography::reed_solomon`
- `commonware_collector`
- `commonware_consensus::Application`
- `commonware_consensus::marshal::standard::Inline`
- `commonware_consensus::marshal::standard::Deferred`
- `commonware_consensus::marshal::coding`
- `commonware_consensus::types::coding`
- `commonware_utils::range::contains_cyclic`

### QMDB Formats

QMDB operations now share one tag table: commit is 0, update is 1, delete is 2,
set is 3, and append is 4. `qmdb::operation` now exports the tags as
`COMMIT_CONTEXT`, `UPDATE_CONTEXT`, `DELETE_CONTEXT`, `SET_CONTEXT`, and
`APPEND_CONTEXT`. The new tags change how Any, Current, Immutable, and Store
encode operations and how Keyless encodes appends. Every root and proof that
commits to a retagged operation also changes, including the genesis roots of
Any, Current, and Immutable. Rebuild Store in fresh partitions. Rebuild or
resync each of the other databases into fresh partitions. Then recompute every
pinned root of those databases ([#5787]).

`LibQMDBCurrent` now expects the new update and commit tags when it parses the
operation in an exclusion proof. Redeploy any contract that embeds
`LibQMDBCurrent.verifyExclusion` or the `verifyExclusion` wrapper of
`LibQMDBCurrentMMR` or `LibQMDBCurrentMMB`. The other Solidity QMDB verifiers
hash the operation bytes they receive, so they need only the new roots and
proofs. The `commonware-dkg` example's genesis block commits to a QMDB root, so
start a fresh example network instead of reusing the example's existing storage
([#5787]).

Any, Current, and the full (non-compact) Immutable and Keyless databases no
longer persist Merkle nodes. The authenticated journal that these databases
build on no longer persists Merkle nodes either. The databases and the journal
now store an operation log and a frontier, which records the pruning boundary
and the digests pinned there. At startup, the databases and the journal now
replay the retained operations to rebuild the tree in memory. Startup time
therefore grows with the number of retained operations, so keep databases well
pruned to keep it short. On a large database, set `init_concurrency` above 1 so
that several tasks share the replay ([#5158]).

A standalone authenticated journal with a pruned log cannot reopen under a fresh
frontier. Rebuild it, or seed it with its pruning boundary and pinned digests
through `Journal::from_components` and `persist_boundary`. Nothing in this
release reads or removes the old node journal partitions that
`journal_partition` named. Delete those partitions, and the rest of each
replaced database, once nothing needs them. Compact databases keep their witness
journal, and the standalone `merkle::full::Merkle` keeps its node journal
([#5158]).

`sync::CompactTarget` is removed, so describe a compact database's state with a
`sync::Target` whose range is `[size - 1, size)`. `CompactDb::target` now
returns that `Target`. The encoded target now carries both ends of the range, so
re-encode any payload that carries a compact target ([#4590]).

### QMDB Configuration

In Any and Current, `Config::merkle_config` is renamed to `merkle` and
`Config::journal_config` is renamed to `log`. In Immutable,
`Config::merkle_config` is renamed to `merkle`, the name Keyless already uses
([#5574]). In Any, Current, Immutable, and Keyless, `merkle` is now a
`journal::authenticated::Config` instead of a `merkle::full::Config`. Replace
`metadata_partition` with `partition`, which names the frontier's partition, and
give that partition a fresh name. Add `resident_height`, and keep
`replay_buffer` and `strategy`. Remove `journal_partition`, `items_per_blob`,
`write_buffer`, and `page_cache`, which described the node journal. Current
keeps `grafted_metadata_partition` ([#5158]).

`resident_height` takes a `ResidentHeight`, the lowest tree height a database
keeps in memory. When a proof, prune, or sync request needs a node below that
height, the database rebuilds the node from the operations beneath it. A lower
`ResidentHeight` therefore uses more memory and fewer reads.
`ResidentHeight::new` accepts 0 through 8, and the default is 5. A height of 0
keeps every node in memory ([#5158]).

Any and Current `Config` drop their fourth type parameter, which was the type of
`init_concurrency`. `init_concurrency` is now a `NonZeroUsize` for every index
type. Immutable and Keyless `Config` gain `init_concurrency`, and their
`Db::init` now requires a context that implements `Spawner`. Set
`init_concurrency` to 1 to replay on the calling task ([#5158]).

`FixedConfig` and `VariableConfig` are removed from `qmdb::any` and
`qmdb::current`. Use the `Config` that each fixed and variable module, including
each partitioned module, now exports beside its `Db` ([#5575]). Current's
ordered, unordered, fixed, variable, and partitioned modules now re-export
`Operation` and `Update`. Current's partitioned modules gain `p256` and `p64k`,
which Any's partitioned modules already have. Both `p256` and `p64k` provide a
`Db` and a `Config` ([#5610]). The free function `any::init` is removed, so call
`Db::init` on the database type ([#5495]). `SnapshotBuild::build_snapshot` and
`SnapshotBuild::Concurrency` are removed, so rebuild a snapshot by opening the
database ([#5158], [#5783]).

Any, Current, and the full Immutable and Keyless databases no longer report the
`merkle_journal` and `merkle_metadata` metric families. The frontier's metadata
now reports under `frontier`. The in-memory tree now reports
`resident_hits_total`, `region_fills_total`, `filled_leaves_total`,
`replayed_leaves_total`, and `resident_bytes` under `merkle` ([#5158]).

### QMDB Types and Batches

`immutable::Immutable` is renamed to `immutable::Db`, and `keyless::Keyless` is
renamed to `keyless::Db` ([#5577]). `qmdb::any`, `qmdb::current`, and
`qmdb::store` now export `Db` directly instead of through their `db` modules.
`qmdb::store` now exports `Batch`, `Changeset`, and `Config` the same way
([#5608]). The ordered and unordered Current `db` modules are no longer public,
so name `current::Db` or a fixed or variable alias ([#5633]). `any::Db` now
takes the bitmap chunk size as a const parameter after the strategy and defaults
it to 64 bytes. Omit the chunk size when naming the type, because an Any
database opens and syncs only at the default size ([#5792]).

`FixedEncoding`, `VariableEncoding`, `ValueEncoding`, `FixedValue`, and
`VariableValue` move from `qmdb::any::value` to `qmdb::value` ([#5606]).
`ValueEncoding` is now sealed, so choose `FixedEncoding` or `VariableEncoding`
([#5644]). `operation::Key` no longer requires `Deref<Target = [u8]>`. QMDB now
indexes a key by its `AsRef<[u8]>` bytes. A key's ordering must match the
ordering of those bytes ([#5780]). `chain::Commitment` now implements the codec
traits ([#5591]).

In Any and Current, `Operation::CommitFloor` is renamed to `Operation::Commit`.
Any and Current commits now display their floor as `floor:<location>` ([#5612]).
Any and Current operations now implement `Eq`. `qmdb::any` and `qmdb::immutable`
now re-export the operation tags they use ([#5613]). `inactivity_floor_loc` is
renamed to `inactivity_floor` on every database. Any and Current now expose
`inactivity_floor` without the `commonware-storage/test-traits` feature.
`has_floor` is renamed to `inactivity_floor` on Immutable and Keyless operations
([#5580]).

`operation::Floored` is removed, so call `Committable::inactivity_floor` in
place of `Floored::has_floor` ([#4590], [#5580]). `operation::Committable` now
takes the Merkle family as a type parameter and gives `is_commit` a default
implementation. `Committable` now requires `inactivity_floor` and
`initial_commit` ([#4590]). Immutable operations now implement `Committable`
([#5611]). Immutable operations no longer implement `operation::Operation`. Use
`key` to borrow a key. Match `immutable::Operation::Set` in place of `into_key`
([#5644]).

In Any and Current, unmerkleized batches and the `Staged` batches that `stage`
returns now take commit metadata through `with_metadata` instead of an argument
to `merkleize`. `merkleize` now advances the floor with `floor::Proportional`
and no longer takes a policy. To use another policy, call `merkleize_with(&db,
&mut policy)` on an unmerkleized batch or `merkleize_with(slots, unstaged, &db,
&mut policy)` on a staged batch. Immutable and Keyless batches, including
compact batches, now take metadata through `with_metadata` and the floor through
`with_inactivity_floor`, both before `merkleize(&db)`. An Immutable or Keyless
batch that sets no floor inherits the floor of its database or parent batch. In
Any, Current, Immutable, and Keyless, a batch that sets no metadata commits
without metadata ([#5316]).

In Any and Current, `stage` now returns `(staged, values)` and `expand` now
returns `(staged, range, values)`. Update every use that reads these tuples by
position, because some code written for the previous order still compiles with
the values swapped ([#5601]). Ordered Any's `get_all` is renamed to
`get_with_next_key` ([#5603]). Ordered Current gains `get_with_next_key`
([#5577], [#5603]). `get_many` now takes a slice of owned or borrowed keys on
Any, Current, and full Immutable databases and batches. `stage` and `expand` on
Any and Current now take the same kind of slice. An empty slice literal now
needs an element type, as in `&[] as &[K]` ([#4886]).

`size` is removed from Store and full Immutable databases, so read
`bounds().end` ([#5577]). `size` is also removed from full Keyless merkleized
batches, so read `bounds().tip.size` ([#5605]). `get` and `get_many` on full
Keyless merkleized batches now order their type parameters `E, C, H` ([#5577]).

Immutable `get` and `get_many` now return `None` for a key whose set operation
lies below the inactivity floor, as batch reads already do. Do not treat `None`
as proof that the key was never set ([#5770]). Keyless `get` and `get_many` now
return `BelowInactivityFloor` for a location below the floor, whether or not the
log still holds the operation at that location ([#5784]).

Store batches now use `write(key, Some(value))` and `write(key, None)` instead
of `update` and `delete`. `store::Db` and `store::Batch` gain `get_many`, which
returns results in input order. On a batch, `get_many` also reflects the batch's
own writes and deletes ([#5600]). Store batches now take metadata through
`with_metadata`, and `finalize` now takes no argument.
`store::Db::apply_batch(batch)` now applies `floor::Proportional`, so call
`apply_batch_with(batch, &mut policy)` to use another policy ([#5577]).

`store::Config`, `Db`, and `Batch` gain a strategy type parameter, and `Config`
gains `strategy`. Pass `Sequential` to keep reads on the calling thread
([#5649]). Store now reports the operation log metrics that the full databases
share. Store now also emits INFO spans under `qmdb.store.db` for `apply_batch`,
`commit`, `sync`, `start_sync`, and `prune` ([#5647]).

`Error::FloorBeyondSize` is renamed to `FloorBeyondCommit` ([#5313]). When a
database's `init` is given `Some(max_size)`, it now returns
`Error::NoRetainedCommit` if pruning prevents it from selecting a commit within
that bound. For that failure, the new error replaces `HistoricalFloorPruned` on
compact databases and `Journal(ItemPruned)` on the others ([#5158], [#5791]).
The `codec_config` docs now state that the setting limits what a database can
decode and does not limit what the database writes. Check keys, values, and
commit metadata against that configuration before writing them. A write outside
those limits can succeed and leave data that the database cannot decode. For a
compact database, check commit metadata against `witness.codec_config`
([#5786]).

An Immutable read now panics instead of returning `UnexpectedData` when the
database's index points at an operation that is not a set. Full Keyless
`get_metadata` now panics instead of returning `None` when the last operation is
not a commit. Both checks guard invariants that a valid database upholds
([#5642]).

### QMDB Proofs

`qmdb::ProofExt` replaces the free functions of `qmdb::verify`. Only the Merkle
`Proof` implements `ProofExt`. On a proof, call `verify` in place of
`verify_proof`, `verify_with_pinned_nodes` in place of
`verify_proof_and_pinned_nodes`, and `verify_and_extract_digests` in place of
`verify_proof_and_extract_digests`. Call `to_proof_store` in place of
`create_proof_store` and `verify_multi` in place of `verify_multi_proof`. Call
`ProofStore::multi_proof` in place of `create_multi_proof` ([#5543], [#5793]).
Every `ProofExt` method except `verify_multi` takes an exact-size iterator of
operation references instead of a slice ([#5615]). `verify_multi` takes an
iterator of location and operation pairs instead of a slice ([#5633]).

Current proofs can now be verified only by calling a method on the proof's own
type. `RangeProof::verify` replaces `Db::verify_range_proof`, and
`RangeProof::verify_and_extract_digests` replaces the free
`verify_proof_and_extract_digests`. Unordered Current's `KeyValueProof` is now a
struct that wraps an `OperationProof` in its `proof` field.
`KeyValueProof::verify` replaces `Db::verify_key_value_proof` ([#5530]).
`RangeProof::verify` and `verify_with_chunk_size` now take an exact-size
iterator of operation references ([#5615]). `RangeProof` gains
`verify_and_extract_digests_with_chunk_size` for a chunk size chosen at runtime
([#5543]).

Current `key_value_proof` now borrows its key and returns `(proof, value)`
([#5529]). Current `Db::pinned_nodes_at` is renamed to `ops_pinned_nodes_at`.
The other databases keep `pinned_nodes_at` ([#5607]). `KEY_VALUE_CONTEXT` and
`COMMIT_CONTEXT` move from `current::ordered` to `current::ordered::proof`
([#5613]). Current `Db::ops_root_witness` is no longer async and now returns a
reference. Current `MerkleizedBatch` gains `chunks`, `pruned_chunks`,
`grafted_nodes`, `ops_pinned_nodes`, and `ops_root_witness`. These methods
expose what the batch publishes when it is applied ([#5562]).

A historical proof or sync request on a non-compact database now returns
`Error::NotCommitBoundary` for a size of zero. The request now also returns that
error when the last operation within the requested size is retained and is not a
commit ([#5785]).

### QMDB Sync and Compact Databases

`sync::engine::Config` moves to `sync::Config`, and `qmdb::immutable::sync` is
no longer public ([#5313]). `Target::new` is removed, so build `Target { root,
range }` ([#5613]). `sync::Database` gains `init`, `initial_target`, `target`,
and `prune_to_target`. Read `target().root` in place of `sync::Database::root`.
On Current, both give the ops root, and `Db::root` still returns the canonical
root. The new `sync::MerkleizedBatch` trait reports the `root` and `target` that
a database reaches when it applies the batch. Compact sync now returns
`EngineError::InvalidTarget` for a target that covers more than the last commit.
`InvalidTarget` now carries `bounds` instead of `lower_bound_pos` and
`upper_bound_pos` ([#4590]).

`sync::Database` is now sealed, so only the databases that `commonware-storage`
provides can implement it. The trait no longer exposes `from_sync_result`,
`persist_sync_result`, or `local_pinned_nodes`, so run a sync through
`sync::sync` ([#5795]). A sync now persists its frontier and prunes older
operations only after it verifies the target root. After an interrupted sync,
call `sync::sync` again with a trusted target ([#5158]). When the destination
database holds none of the target's operations, a sync now discards that
database's leftover Merkle state before it appends fetched operations ([#5665]).

`qmdb::compact` is now public and exports `Db`, `Config`, `Operation`,
`UnmerkleizedBatch`, `MerkleizedBatch`, and `initial_root`. The Immutable and
Keyless `CompactDb` and `CompactConfig` aliases keep their names.
`Config::commit_codec_config` is removed, so set the codec configuration in
`witness.codec_config`. Compact sync now checks a fetched commit against the
destination's codec configuration before it replaces the witness journal.
Opening a compact database now returns `Error::Journal` instead of
`DataCorrupted` when the selected witness holds a commit that does not decode.
The `qmdb.keyless.compact.*` and `qmdb.immutable.compact.*` spans are renamed to
`qmdb.compact.*` and gain a `kind` field ([#4605]). Keyless
`CompactUnmerkleizedBatch` gains `size`, the location of the next append
([#5605]).

### Journals and Recovery

`Recovery` replaces the `Replay` types of the segmented fixed, variable, and
`Oversized` journals, and `replay` is removed from all three. Read an open
segmented or `Oversized` journal with `get` at known positions ([#5663],
[#5664], [#5671]). Dropping a pending `Recovery::next` on any of the three
journals now ends that recovery. The next call to `next` returns
`Error::ReplayInterrupted` and `finish` returns `Error::ReplayFailed`, so open
the journal again ([#5535]).

Segmented variable `Journal::init` now takes the `ReadOptions` that `replay`
took and returns a `Recovery`. Drain `Recovery::next` until it returns `None`,
then call `finish` to get the journal. `Config` gains `replay_buffer`, which
sets the size of the replay buffer for recovery and `init_at_most`. Recovery now
reads every section from its first item ([#5664]).

Segmented fixed `Journal::init` is removed. Open the journal by calling
`Journal::preflight_floors` with an empty map and the `ReadOptions` that
`replay` took. Then drain `Recovery::next` and await `finish`. To restore an
exact durable checkpoint, call `preflight_restore` with the section and byte
size that the checkpoint records, then await `finish` without draining. `Config`
gains `replay_buffer`, and `init_at_most` keeps its signature ([#5663],
[#5671]).

`Oversized::init`, `init_at_most`, and `init_with_metadata_at_most` are removed.
`init_with_metadata` is renamed to `init_with_markers` and now returns a
`Recovery`. Pass the same marker partition for a journal that already used
markers, or a new, empty partition for a journal that relied on
`Oversized::init`. With a new, empty partition, recovery now checks each section
from its first entry and truncates the section at the first missing, incomplete,
or checksum-invalid value. In both cases, drain `next` and await `finish` to get
the journal. For a journal that already used markers, `finish` replaces
`finish_tracked` ([#5663]).

Open a new journal with `init_with_checkpoint` and `(0, 0)`. Use `(0, 0)` only
for empty storage or an intentional reset, because `init_with_checkpoint`
restores exactly the checkpoint it is given. Restore an existing journal only to
a checkpoint that the journal's owner published after syncing the data it
covers. `init_with_metadata_at_most` has no replacement. `Glob::init` is
removed, so call `glob::Recovery::init` and then `finish` ([#5663]).

After an interrupted `destroy`, a contiguous variable journal now reopens
through ordinary crash recovery or as an empty journal at position zero, as the
contiguous fixed journal already does. `Queue` now reopens the same way. After
an interrupted `destroy`, an unbounded `init` of Store now reopens the database
at the last retained commit or as a new database ([#5665]).

If an index already holds a record, `Ordinal::put` now leaves that record
unchanged and still returns `Ok`. Write a replacement at a new index. A
segmented fixed journal whose item type encodes to zero bytes no longer
compiles. The `Freezer::destroy` docs now state that a checkpoint returned
earlier stops describing the stored data once `destroy` is called. Retire the
checkpoint before calling `destroy`, and reopen with `None` after an interrupted
`destroy` ([#5687]).

`contiguous::Mutable` gains `prune_target`, which reports where pruning to a
given position stops. The default clamps the position to the journal's bounds,
so override `prune_target` in a custom journal that prunes in larger units
([#5158]). Segmented variable `Journal::get_many` now takes an `IntoIterator` of
owned offsets, so pass `offsets.iter().copied()` for a slice ([#4886]). A
contiguous variable journal now declines a cached batch read when it finds
overlapping frame ranges, including ranges it computes from a frame's length
prefix ([#5766]).

`Metadata::init` now returns `Error::Corruption` instead of panicking when a
blob passes its checksum but does not decode ([#5158]). `RMap::missing_items`
now returns an empty vector for a limit of zero instead of panicking ([#5772]).
A synchronous cached read of a single fixed journal item now uses a stack buffer
if the item encodes to at most 128 bytes ([#5261]). The `Queue` docs now state
that reopening can deliver appends that were never committed, including part of
an interrupted `enqueue_bulk`. Handle duplicate deliveries ([#5773]).

### Merkle Trees and Authenticated Journals

Merkle `Proof` methods and `ProofStore::new` now take the location before the
elements, and `verify_multi_inclusion` now takes `(location, element)` pairs.
BMT `Proof::verify_element_inclusion` now takes the position before the leaf,
and BMT `verify_multi_inclusion` now takes `(position, digest)` pairs.
`AuthenticatedBitMap::verify_bit_inclusion` now takes the bit before the chunk.
`Proof::verify_proof_and_pinned_nodes` is renamed to
`verify_range_inclusion_with_pinned_nodes`. Calls in the previous order no
longer compile ([#5545]).

The Merkle range methods, `reconstruct_root`, and `ProofStore::new` now take
their elements as an exact-size iterator instead of a slice. BMT
`verify_multi_inclusion` now takes an iterator of pairs ([#4886]). BMT
`verify_range_inclusion` now takes an exact-size iterator of digests ([#5615]).

With the `commonware-storage/std` feature, `merkle::batch::UnmerkleizedBatch`
gains `add_many`, which appends a slice of items and uses the batch's strategy
to hash whole subtrees. Pass the same hasher to `add_many` and `merkleize`
([#4942]).

A custom Merkle family must now implement `Family::birth_offset` ([#4942]).
`subtree_root_position` and `leftmost_leaf` move from `Graftable` to `Family`. A
custom family's `peaks` and `nodes_to_pin` must now return at most
`MAX_PINNED_NODES` entries. A merkleized batch now keeps the ancestor digests
its proofs need, so those proofs no longer depend on the parent batches staying
alive ([#5158]).

`authenticated::Journal::new` and `init_at_most` now take
`authenticated::Config` instead of `merkle::full::Config`.
`Journal::from_components` now takes the context, the config, the operation
journal, the hasher, the start location, the digests pinned at that location,
and the apply batch size. `from_components` builds the tree without persisting a
frontier, so call the new `persist_boundary` after verifying the root. Until
`persist_boundary` records the boundary, `prune` does nothing on that journal.
`Journal` gains `pinned_nodes_at` and now implements `merkle::storage::Storage`
and `merkle::Readable`. The journal's `bounds` now start at the frontier. A read
before the frontier now returns `ItemPruned` even when a blob still holds the
operation ([#5158]).

The authenticated journal no longer implements `contiguous::Mutable`, and
`journal::Error::Merkle` is removed. Call the authenticated journal's own
methods, apply a journal batch in place of `append_many`, and match
`authenticated::Error::Merkle` in place of `journal::Error::Merkle` ([#5794]).
`Journal::destroy` now removes the operation log first and the frontier second,
and Current removes its grafted metadata last. After an interrupted destroy, a
database now reopens as the previous database or as an empty one. Reopening also
discards any frontier or grafted metadata left beside an empty log ([#5158],
[#5665]).

### Broadcast and Networking

Buffered broadcast `Config` and `Engine` gain a blocker type parameter ahead of
the strategy. `Config` gains `blocker`, so pass a `Blocker` for the network's
peers. The engine now decodes inbound messages on its strategy in the
background. The engine now handles decoded messages as they become available, in
an order that can differ from arrival order. The engine now calls its blocker on
the sender of a message that fails to decode. Decoded messages now wait in an
inbox as large as the network receiver's `capacity`. The engine now drops a
decoded message that arrives while that inbox is full. When several broadcasts
of one digest wait behind a full `Mailbox`, they now merge into a single send to
the union of their recipients. The message encoding is unchanged ([#5519]).

The engine now counts decode results by status in `ingress_decode_total`, and
`receive_total` no longer reports `Invalid`. The coding marshal's shard engine
now reports `shard_ingress_decode_total` ([#5519]).

`Recipients` gains `union_with` ([#5519]). `p2p::max_message_size` now takes an
`IntoIterator` of sizes instead of a slice ([#5615]). `Resolver::fetch_all` and
`TargetedResolver::fetch_all_targeted` now take an `IntoIterator` instead of a
`Vec` ([#4886]).

### Parallelism and SIMD

`Rayon::new` now takes a `commonware_parallel::rayon::ThreadPoolBuilder`, and
`ThreadPoolBuilder::new` now takes the worker count as a `NonZeroUsize`, so
write `Rayon::new(ThreadPoolBuilder::new(n))`. `ThreadPoolBuilder` no longer
implements `Default`, and `num_threads` is removed. The builder no longer reads
`RAYON_NUM_THREADS` or `RAYON_RS_NUM_CPUS`, so set the worker count explicitly.
The `thread_name` and `start_handler` callbacks now receive a `WorkerPosition`
instead of an index. Read `index` for the index the callbacks received before,
or `group` and `offset` for the worker's group and its position in that group
([#5508]).

On Linux, `Rayon::new` can now group its workers by last-level cache. For each
group assigned a cache, `Rayon` asks the kernel to keep the threads it started
on the CPUs that share that cache. The tokio and io_uring runtimes now build
their strategies with `Rayon::new`, so those strategies can group workers the
same way. When a thread outside any pool calls `Rayon`, the call can now run
with that thread limited to one group's CPUs. When `Rayon` limits a caller to
one group's CPUs, it asks the kernel to restore the caller's previous CPU
affinity when the call ends. A thread that the caller starts while limited
inherits the limit. A pool passed to `Rayon::with_pool` stays a single group and
keeps its threads' affinity. Every pool on macOS also stays a single group and
keeps its threads' affinity. `Rayon::new` now names the threads it starts
`group<g>-<w>` unless the builder sets `thread_name` ([#5508]).

`Strategy::join` on `Rayon` can now run both closures in sequence on the caller
when the caller is outside its pool. Neither closure may rely on the other
running on a worker. When `join` runs the closures in sequence on a caller
outside the pool, the second closure does not run if the first panics ([#5508]).

To decide whether to try running work serially on the caller, `Rayon` now
measures the time threads spend on the work instead of the elapsed time. Time
that work spends queued behind other jobs therefore no longer prevents a serial
run. `Strategy` gains `block_on`, which waits synchronously for a future. The
default implementation polls the future in a loop. On `Rayon`, a pool worker
runs queued jobs while it waits, and any other caller parks between polls.
Inside work that runs on the strategy, use `block_on` to wait on the future that
`Strategy::spawn` returns, so that `Rayon` counts the spawned work and not the
wait ([#5551]).

`Simd` tokens must now be `Send`, `Sync`, and `'static`. The vector and table
types of `Simd` and `Neon` must now be `Send` and `Sync` ([#5724]). On an x86-64
target built without SSE2, `commonware_simd::dispatch` now uses the scalar
backend, and `NativeX86V3` and `NativeX86V4C` are unavailable ([#5691]).

### Collector

The collector's p2p engine now carries requests and responses on one channel
instead of two. `Engine::start` now takes a single sender and receiver pair.
Each message is now a one-byte tag followed by the unchanged request or response
encoding. Upgrade every collector peer together. Size the channel with the new
`collector::p2p::max_message_size`, and set the channel's quota for request and
response traffic combined ([#5761]).

`Handler::process` now returns the `oneshot::Receiver` of a response channel
that the handler supplies, instead of taking a sender. Drop that channel's
sender to decline a request. The `Handler::process` and `Monitor::collected`
docs now state that each method must return promptly, because both run on the
engine's loop. In `p2p::Config`, `priority_request` is renamed to
`priority_requests` and `priority_response` is renamed to `priority_responses`.
`request_codec` is renamed to `request_codec_config` and `response_codec` is
renamed to `response_codec_config`. `p2p::Message` is removed. `Mailbox::new` is
no longer public, so take the mailbox from `Engine::new`. Requests and responses
no longer need `Digestible`. The `Engine` type now requires its context to
implement `Metrics` ([#5761]).

The engine no longer reports `requests_total` and `responses_total`. It now
reports `send_total`, `collect_total`, and `serve_total` by status,
`invalid_total` for messages that fail to decode, and a `serve_processing` gauge
of requests the engine is still serving ([#5761]).

### DKG and Stateful Applications

With an enabled `state_sync::Plan`, the DKG orchestrator now writes each epoch's
boundary block to a checkpoint before it acknowledges the block. A validator
with no applicable state-sync record can now restart from that checkpoint after
marshal has pruned the block. The probe now serves boundary certificates and
blocks from checkpoints that hold a finalization. During discovery, the probe
now samples again when its boundary fetch runs out of responders without finding
the block. Probe messages are unchanged ([#5555]).

`dkg::state_sync::Plan` now takes the signing scheme and the marshal variant as
`Plan<S, MV>`. `state_sync::Config` gains a type parameter and
`block_codec_config`, which must match marshal's block codec configuration.
Initialize one plan, and give a clone to the orchestrator and to the reshare
actor. Pass another clone as the new second argument of
`probe::Mailbox::attach`, which panics on `Plan::disabled()`.
`orchestrator::Config` and `orchestrator::Actor` drop their DKG variant
parameter ([#5555]).

The plan's state-sync record now also stores the height of its floor. Neither
this release nor v2026.10.1 reads the other's record. Start with an empty
state-sync partition or a new `partition_prefix`. A validator that starts with
neither a checkpoint nor a state-sync record still needs marshal to hold the
current epoch's boundary block ([#5555]).

Marshal's `Mailbox::get_finalization` now also checks marshal's cache when the
archive holds the block at the requested height without that block's
finalization ([#5555]). The `SecretStore` docs now state that reads after a
restart must reflect the state that earlier runs left. The `SecretStore` docs
also state that no operation from an earlier run may change the store once those
reads begin ([#5753]). The `DatabaseSet` docs now state that a caller must
discard the whole set and every handle to its databases when a pending `apply`,
`finalize`, or `prune` is cancelled ([#5540]).

`stateful::db::qmdb` adds `Unmerkleized<D>` and `Merkleized<D>`, where `D` is
the database type. These types wrap the batches of Any, Current, Immutable,
Keyless, and compact databases. They replace `AnyUnmerkleized`, `AnyMerkleized`,
`CurrentUnmerkleized`, `CurrentMerkleized`, and the Immutable and Keyless
wrappers. The modules of the Immutable and Keyless wrappers are no longer
public. `Merkleized<D>` provides `target` ([#4590]). `D` must implement the new
sealed `stateful::db::qmdb::Qmdb` trait ([#4590], [#5795]). Ordered Any
databases and partitioned Any and Current databases now implement `ManagedDb`
and `StateSyncDb`. Compact databases now use `sync::Target` as their
`ManagedDb::SyncTarget` ([#4590]).

`glue::transfers` now settles balances in the account's own amount type.
`Account` gains an associated `Amount` type, so add `type Amount = u64` to keep
an existing account's `u64` balances. `Change` now takes the account type
instead of the effect type and no longer implements `Hash`. `Transfer::changes`
now yields `(&Self::Key, Change<Self::Account>)` ([#5695]).

### Runtime

`buffer::Read::read` now restores the reader's position when a read fails or is
cancelled ([#5539]). The runtime now records the `write_at`, `resize`, `sync`,
and `start_sync` spans of `runtime.storage.blob` at DEBUG instead of INFO.
OpenTelemetry now exports the `write_at` span's `bytes` field and the `resize`
span's `len` field as numbers ([#5677]). The io_uring runner now propagates a
waker panic raised while the runner drops queued messages at shutdown, even when
the root task finished without error ([#5597]). `Spawner::spawn` no longer makes
the compiler prove `Send` a second time for a spawned future. That second proof
could exceed the recursion limit for deeply nested futures ([#5804]). The
runtime now does less work when it spawns under a parent with many children,
polls a task that stays pending, or reads from the page cache in batches
([#5526], [#5527], [#5622]).

### Encoding and Utilities

`commonware-codec` adds `Uint<BITS, LIMBS>` and its `U256` alias. A `Uint` is an
unsigned integer of a fixed width that encodes as big-endian bytes. `Uint`
provides `ZERO`, `ONE`, `MAX`, `BYTES`, `from_limbs`, `as_limbs`,
`leading_zeros`, `overflowing_add`, and `overflowing_sub`. `varint::UInt` now
encodes a `Uint`, and `varint::Decoder` now reads a `Uint`. The varint of a
`Uint` has the same bytes as the varint of an unsigned primitive that holds the
same value. `commonware-utils` adds the `Amount` trait, which provides `ZERO`
and checked and overflowing addition and subtraction. `u8`, `u16`, `u32`, `u64`,
`u128`, and `Uint` implement `Amount` ([#5657]).

`Viewing::new` is no longer `const`. `Viewing` gains `split_to`, which returns a
cursor over the next `len` bytes and advances the original cursor past them
([#5627]). `Lazy<T>` now treats two values with identical retained bytes as
equal without decoding them. Compare only values read under the same
`Read::Cfg`, and do not mutate a decoded value in a way that changes its
equality, ordering, or hash. `Lazy<T>` now requires `T: Eq` for its `PartialEq`
and `PartialOrd` ([#5447]). `PrioritySet::reconcile` now takes an `IntoIterator`
of references instead of a slice ([#4886]).

### Cryptography

`threshold::recover_multiple` now takes an `IntoIterator` instead of a `Vec`
([#4886]). The `Output::revealed` docs now state that the set lists the players
whose shares the selected dealers may have exposed in the round. The set can
omit a player whose share leaked outside the protocol. The set can also omit a
player when an adversary can rebuild that player's new share from an earlier
share and this round's reveals ([#5706], [#5708]).

On x86-64 CPUs with SHA-NI, AVX2, SSSE3, and SSE4.1, `Sha256::hash` gains a fast
path for single messages shaped like Merkle leaves and nodes ([#5719]). The
paired SHA-NI path now clears the upper vector registers first, which avoids a
slowdown on affected CPUs ([#5713]). Both changes leave digests unchanged
([#5713], [#5719]).

### Toolchain and Dependencies

Every Commonware package now declares Rust 1.95.0 as its minimum supported
version, which the workspace already required. `commonware_utils::sync` now
re-exports its locks and guards from `parking_lot` 0.13. Update a direct
`parking_lot` dependency to 0.13 wherever its types are used with Commonware's
types ([#5691]). The workspace lockfile now selects `crypto-bigint` 0.7.11
instead of the yanked 0.7.5 ([#5763]).

### Clearing

The new `commonware-clearing` crate adds Bajillion, a protocol that preconfirms
payments and settles them in epochs. Validators certify each epoch's summary. An
operator countersigns the payment state a sender submits in a
`bajillion::Request`. The sender then issues each receiver a `Receipt`. `Close`,
`Checked`, and `Proposal` settle an epoch against the QMDB `Balances` and
`Payouts` stores. `Summary`, `Challenge`, `BalanceProof`, and `PayoutProof` let
a deployment's ledger verify posts, shortfalls, and claims. Each deployment
chooses its `Amount` type and a `Namespace` for its signatures ([#5591]).

### Deployer

Deployer YAML now accepts `bandwidth_weighting` under `monitoring` and under
each instance. On instance types that support the setting, `vpc-1` favors
networking and `ebs-1` favors EBS. The deployer applies the setting when it
creates an instance. `InstanceConfig` and `MonitoringConfig` gain a
`bandwidth_weighting` field. The new `BandwidthWeighting` enum has `Default`,
`Vpc1`, and `Ebs1`. With the `commonware-deployer/aws` feature,
`ec2::launch_instances` now takes `bandwidth_weighting` after
`storage_throughput`, so pass `BandwidthWeighting::Default` to keep the standard
split ([#5619]). With the same feature, `aws::s3::hash_files` now takes an
`IntoIterator<Item = String>` instead of a `Vec<String>` ([#4886]).

### Testing

The certificate macros for Ed25519, Secp256r1, and BLS12-381 now generate
`fixture` whenever `commonware-cryptography/mocks` is enabled, instead of when
the calling crate has a `mocks` feature. `impl_certificate_mock!` now generates
`fixture` and `fixture_with` on the same condition. Enable `mocks` on the
`commonware-cryptography` dependency of any test that calls a generated fixture.
The Ed25519, Secp256r1, and BLS12-381 macros no longer add `#[allow(dead_code)]`
to `fixture` ([#5654]).

With the `commonware-storage/test-traits` feature, `DbAny` and `Provable` now
take the family as `Family = F` instead of a type parameter. On `BatchableDb`
and `UnmerkleizedBatch`, `K` is renamed to `Key` and `V` is renamed to `Value`.
`DbAny` now inherits `Key` and `Value` from `BatchableDb` ([#5614]). A custom
`UnmerkleizedBatch` must now implement `with_metadata` and `merkleize_with`
([#5316]). `DbAny::size` is removed, so read `bounds().end` ([#5605]).
`BitmapPrunedBits::oldest_retained` is removed, so read `*db.bounds().start`
([#5496]). `DbAny::get_many` now takes a slice of owned or borrowed keys
([#4886]).

The simulated network now sends a message only when the sender tracks the
recipient and the recipient tracks the sender. `Control` gains `manager` and
`socket_manager`, which return managers for one peer's sets. `Control` also
gains `reset_peer_sets`, which queues a reset that clears those sets and ends
subscriptions to them. When an oracle manager accepts a set, the manager now
copies that set to each peer whose retained sets all have lower indices.
`tracked_peer_sets` now bounds each peer's history. A peer that tracks a set
through its own manager now counts toward `max_peers_per_set` even when the set
omits that peer ([#5572]).

With the `commonware-runtime/test-utils` feature, `commonware_runtime::mocks`
adds `ReadGate`, `ReadGateContext`, and `ReadGateBlob`, which park reads from
one storage partition. `ReadGateContext::new` wraps a context and returns the
wrapper with a disarmed gate. `ReadGate::arm` parks every later read of the
partition, and `disarm` lets new reads through without releasing the parked
ones. `blocked` counts the reads parked since the last `arm` ([#5535]).
`ReadGate::parked` returns a receiver that gets a signal when a later read is
parked. `ReadGateContext` implements `Spawner` when the wrapped context does
([#5158]).

With the `fuzz` feature, `commonware-codec`, `commonware-parallel`, and
`commonware-utils` each add a `fuzz::Plan`, whose `run` executes one generated
test case. With the same feature on targets other than `wasm32`,
`commonware-consensus` adds its own `fuzz::Plan` and `fuzz::simplex::{FuzzInput,
Mode, Scheme}`. `Scheme::run` drives a Simplex simulation. Simplex's
`mocks::twins` and `mocks::wrapped` are no longer compiled when
`commonware_stability_BETA` is set ([#5774]).

`commonware-collector` gains an `arbitrary` feature ([#5761]). The new
`commonware-clearing` crate has an `arbitrary` feature as well ([#5591]). With
the `commonware-codec/arbitrary` feature, `Uint` implements `Arbitrary`
([#5657]). With the `commonware-storage/arbitrary` feature,
`qmdb::chain::Commitment` now implements `Arbitrary` ([#5591]).

`conformance_tests!` now finds `conformance.toml` through `CARGO_MANIFEST_DIR`
when a test runs, so set that variable to run a generated test binary directly.
`test_group` now looks for the nextest config from the calling crate unless
`COMMONWARE_NEXTEST_CONFIG` is set ([#5524]). `commonware-bench` adds `Inputs`.
`Inputs::current` picks `Smoke`, `Standard`, or `Full` inputs when a benchmark
runs. Set `COMMONWARE_BENCH_FULL=1` for `Full` instead of rebuilding with a cfg
flag ([#5588]).

[#4590]: https://github.com/commonwarexyz/monorepo/pull/4590
[#4605]: https://github.com/commonwarexyz/monorepo/pull/4605
[#4886]: https://github.com/commonwarexyz/monorepo/pull/4886
[#4942]: https://github.com/commonwarexyz/monorepo/pull/4942
[#5158]: https://github.com/commonwarexyz/monorepo/pull/5158
[#5261]: https://github.com/commonwarexyz/monorepo/pull/5261
[#5313]: https://github.com/commonwarexyz/monorepo/pull/5313
[#5316]: https://github.com/commonwarexyz/monorepo/pull/5316
[#5447]: https://github.com/commonwarexyz/monorepo/pull/5447
[#5495]: https://github.com/commonwarexyz/monorepo/pull/5495
[#5496]: https://github.com/commonwarexyz/monorepo/pull/5496
[#5508]: https://github.com/commonwarexyz/monorepo/pull/5508
[#5519]: https://github.com/commonwarexyz/monorepo/pull/5519
[#5524]: https://github.com/commonwarexyz/monorepo/pull/5524
[#5526]: https://github.com/commonwarexyz/monorepo/pull/5526
[#5527]: https://github.com/commonwarexyz/monorepo/pull/5527
[#5529]: https://github.com/commonwarexyz/monorepo/pull/5529
[#5530]: https://github.com/commonwarexyz/monorepo/pull/5530
[#5535]: https://github.com/commonwarexyz/monorepo/pull/5535
[#5539]: https://github.com/commonwarexyz/monorepo/pull/5539
[#5540]: https://github.com/commonwarexyz/monorepo/pull/5540
[#5543]: https://github.com/commonwarexyz/monorepo/pull/5543
[#5545]: https://github.com/commonwarexyz/monorepo/pull/5545
[#5551]: https://github.com/commonwarexyz/monorepo/pull/5551
[#5555]: https://github.com/commonwarexyz/monorepo/pull/5555
[#5562]: https://github.com/commonwarexyz/monorepo/pull/5562
[#5572]: https://github.com/commonwarexyz/monorepo/pull/5572
[#5574]: https://github.com/commonwarexyz/monorepo/pull/5574
[#5575]: https://github.com/commonwarexyz/monorepo/pull/5575
[#5577]: https://github.com/commonwarexyz/monorepo/pull/5577
[#5580]: https://github.com/commonwarexyz/monorepo/pull/5580
[#5588]: https://github.com/commonwarexyz/monorepo/pull/5588
[#5591]: https://github.com/commonwarexyz/monorepo/pull/5591
[#5597]: https://github.com/commonwarexyz/monorepo/pull/5597
[#5600]: https://github.com/commonwarexyz/monorepo/pull/5600
[#5601]: https://github.com/commonwarexyz/monorepo/pull/5601
[#5603]: https://github.com/commonwarexyz/monorepo/pull/5603
[#5605]: https://github.com/commonwarexyz/monorepo/pull/5605
[#5606]: https://github.com/commonwarexyz/monorepo/pull/5606
[#5607]: https://github.com/commonwarexyz/monorepo/pull/5607
[#5608]: https://github.com/commonwarexyz/monorepo/pull/5608
[#5610]: https://github.com/commonwarexyz/monorepo/pull/5610
[#5611]: https://github.com/commonwarexyz/monorepo/pull/5611
[#5612]: https://github.com/commonwarexyz/monorepo/pull/5612
[#5613]: https://github.com/commonwarexyz/monorepo/pull/5613
[#5614]: https://github.com/commonwarexyz/monorepo/pull/5614
[#5615]: https://github.com/commonwarexyz/monorepo/pull/5615
[#5619]: https://github.com/commonwarexyz/monorepo/pull/5619
[#5622]: https://github.com/commonwarexyz/monorepo/pull/5622
[#5627]: https://github.com/commonwarexyz/monorepo/pull/5627
[#5633]: https://github.com/commonwarexyz/monorepo/pull/5633
[#5642]: https://github.com/commonwarexyz/monorepo/pull/5642
[#5644]: https://github.com/commonwarexyz/monorepo/pull/5644
[#5647]: https://github.com/commonwarexyz/monorepo/pull/5647
[#5649]: https://github.com/commonwarexyz/monorepo/pull/5649
[#5654]: https://github.com/commonwarexyz/monorepo/pull/5654
[#5657]: https://github.com/commonwarexyz/monorepo/pull/5657
[#5663]: https://github.com/commonwarexyz/monorepo/pull/5663
[#5664]: https://github.com/commonwarexyz/monorepo/pull/5664
[#5665]: https://github.com/commonwarexyz/monorepo/pull/5665
[#5671]: https://github.com/commonwarexyz/monorepo/pull/5671
[#5677]: https://github.com/commonwarexyz/monorepo/pull/5677
[#5687]: https://github.com/commonwarexyz/monorepo/pull/5687
[#5691]: https://github.com/commonwarexyz/monorepo/pull/5691
[#5695]: https://github.com/commonwarexyz/monorepo/pull/5695
[#5706]: https://github.com/commonwarexyz/monorepo/pull/5706
[#5708]: https://github.com/commonwarexyz/monorepo/pull/5708
[#5713]: https://github.com/commonwarexyz/monorepo/pull/5713
[#5719]: https://github.com/commonwarexyz/monorepo/pull/5719
[#5724]: https://github.com/commonwarexyz/monorepo/pull/5724
[#5753]: https://github.com/commonwarexyz/monorepo/pull/5753
[#5761]: https://github.com/commonwarexyz/monorepo/pull/5761
[#5763]: https://github.com/commonwarexyz/monorepo/pull/5763
[#5766]: https://github.com/commonwarexyz/monorepo/pull/5766
[#5770]: https://github.com/commonwarexyz/monorepo/pull/5770
[#5772]: https://github.com/commonwarexyz/monorepo/pull/5772
[#5773]: https://github.com/commonwarexyz/monorepo/pull/5773
[#5774]: https://github.com/commonwarexyz/monorepo/pull/5774
[#5780]: https://github.com/commonwarexyz/monorepo/pull/5780
[#5783]: https://github.com/commonwarexyz/monorepo/pull/5783
[#5784]: https://github.com/commonwarexyz/monorepo/pull/5784
[#5785]: https://github.com/commonwarexyz/monorepo/pull/5785
[#5786]: https://github.com/commonwarexyz/monorepo/pull/5786
[#5787]: https://github.com/commonwarexyz/monorepo/pull/5787
[#5791]: https://github.com/commonwarexyz/monorepo/pull/5791
[#5792]: https://github.com/commonwarexyz/monorepo/pull/5792
[#5793]: https://github.com/commonwarexyz/monorepo/pull/5793
[#5794]: https://github.com/commonwarexyz/monorepo/pull/5794
[#5795]: https://github.com/commonwarexyz/monorepo/pull/5795
[#5804]: https://github.com/commonwarexyz/monorepo/pull/5804
[#5810]: https://github.com/commonwarexyz/monorepo/pull/5810

## v2026.10.1

### Marshal

The coding marshal's `shards::Mailbox` drops its public-key type parameter, so
name it `Mailbox<B, C, H>`, including in `MarshaledConfig::shards`.
`Mailbox::gather(commitment, round)` replaces `discovered` and `notarized`, and
`proposed` is renamed to `disperse`. When certification is the first call to
report a commitment to the shard engine, the engine can now check the shard the
leader sent this validator, count it toward rebuilding the block, and relay it
without learning the leader. The engine also no longer needs to know the leader
to block the sender of a shard whose index is neither the sender's nor the
engine's own. A node outside the participant set no longer receives a successful
`subscribe_assigned_shard_verified` notification, so do not wait for one on such
a node. Vote, certificate, and shard encodings are unchanged ([#5681]).

`BlockProvider::subscribe_parent` now takes `bound: Option<Round>` after the
block, and `AncestorStream::new` takes it before `fetch_duration`. Once a block
finalized in that round or a later one is processed, a provider may stop
fetching the parent. The subscription then completes only if the parent becomes
available locally. Pass either of two rounds. The first is the round consensus
assigned to the block the ancestry walk starts from. The second is the round of
the consensus request the walk serves, such as the proposal being verified or
built. Pass `None` only when every block the walk reaches has been checked
against its own parent, as in certified or finalized ancestry.
`CommitmentFallback::FetchByCommitment` and `Annotation::Untrusted` gain a
`round: Option<Round>` field, and `Request::untrusted` takes the round as its
third argument. A `round` of `None` leaves the request to be retired by height
alone ([#5717]).

Marshal now retires an ancestry walk's request for an uncertified block once
marshal has processed a block finalized in the round the request carries or a
later round. Marshal still retires the request once the processed height reaches
the height the block's child claims for it. With stable leaders and optimistic
validation, a leader could pick that height. A validator could then keep
retrying a fetch that no peer can answer, until the chain reached that height.
`Inline`, `Deferred`, and `glue::stateful` pass the round of the proposal or
block they act on. `Mailbox::ancestry` passes the round of
`DigestFallback::FetchByRound` and no round with `DigestFallback::Wait`, so
start a `Wait` walk only from a block whose ancestry has been checked, such as a
certified or finalized block. The coding marshal ignores `bound` and reads the
parent's round from each child's consensus context ([#5717]).

`Deferred` now checks that a newly proposed block names its consensus context's
parent before the vote to notarize the block, instead of after the vote.
`verify` answers `false` for a newly proposed block that names another parent.
`certify` then answers `false` for that block without waiting for the parent.
Certification requires the same parent, so no block that can be certified loses
a vote. With stable leaders and optimistic validation, a validator that voted
for a newly proposed block that names another parent could verify the block's
child and then fetch and cache ancestors that no round of consensus named
([#5715]).

A vote journaled before the upgrade replays without `Deferred`'s parent check,
and a validator on an earlier release still votes for a block that names another
parent. A validator can therefore still fetch ancestors that no round of
consensus named until every validator has upgraded and a view at or after the
last view any of them voted on before upgrading has finalized. `Deferred` now
relies on the vote-time check and no longer checks the parent link of the block
it builds on. Until every validator has upgraded and such a view has finalized,
an upgraded leader whose application returns a block from `Application::prepare`
can build on a block that names another parent. That block never certifies, so
the build is wasted. A leader that voted for the build under `Handoff::Vote`
cannot propose again in that view ([#5715]).

`Deferred` and coding `Marshaled` now stop verifying a block once certification
is requested for a different block of its round. That request cancels a
verification that is running or still waiting for its block or parent. The
`Application::verify` docs now state that several calls can be outstanding for
one round when its leader equivocates, and that an implementation must give each
its own verdict without cancelling or replacing an earlier one ([#5682]).

When the `view_retention` window reaches back past the start of the epoch of the
previously witnessed finalization round, marshal now counts each view the window
lacks in that epoch as one block height below the epoch instead of as one whole
earlier epoch, and keeps the whole epoch containing the lowest such height.
Where the `epocher` cannot place those heights, each earlier epoch still counts
for one view. The first prune after upgrading destroys the caches of earlier
epochs that the window no longer covers ([#5646]).

Marshal no longer caches a block fetched by commitment when the block's height
maps to an epoch later than the latest epoch its cache has recorded. Marshal
still delivers the block. With stable leaders and optimistic validation, an
ancestry walk that `Mailbox::ancestry` starts from a notarized coded block could
fetch a parent that claims a height in a far later epoch. Caching that parent
raised the latest recorded epoch. Neither pruning nor upgrading lowers that
epoch, and startup probes every epoch from the oldest unpruned one up to it
([#5717]).

### DKG

`SecretStore::put_dealing` and `get_dealing` each gain a `V: Variant` type
parameter and take the dealing's public message as `public: &DealerPubMsg<V>`
after the dealer. Add the type parameter and the argument to these two methods
in every implementation, and include the public message in each private
dealing's key. A validator loses the private dealings of the epoch in progress
at the upgrade unless its store also reads the previous key when the new key
finds nothing. The store needs that fallback until it prunes that epoch. The
reshare store now asks the secret store for the private half of a journaled
dealing, using the dealing's public message. It restores the dealing only when
the secret store returns a private half. With the new key, a player no longer
panics on every resume after interruptions leave only the public half of one
dealing and only the private half of a different dealing from the same dealer. A
dealer that follows the protocol does not send one player two different dealings
in an epoch ([#5728]).

A store that switches to the new key without reading its previous key as a
fallback no longer finds the private dealings it wrote before the upgrade. After
a rollback, the earlier release does not find the private dealings written
since. With the fallback, a store returns for the earlier dealings what the
earlier release returned. The `commonware-dkg` example's `Secrets` store now
keys a dealing by a digest of its dealer and public message and has no fallback
([#5728]).

A validator that restarts without dealings it acknowledged in the current epoch
finishes that epoch with no share for the next epoch once a log from the dealer
of one of those dealings is included. Without that share, the validator cannot
vote or deal in the next epoch. It gets a share again only from a later reshare
that succeeds with it as a player. Until the dealing window closes, the
validator also accepts a different dealing from a dealer it already
acknowledged. That can let a faulty dealer make the validator panic each time it
verifies the epoch's last block and so keep it from finishing the epoch. Dealers
start sending dealings at an epoch's first block, so count as faulty each
validator rolled back and each validator upgraded to a store that does not read
its previous key as a fallback. Each counts as faulty from the end of the epoch
it restarted in until it holds a share again ([#5728]).

### Simplex

Once Simplex has requested `certify` for a view, it no longer requests `verify`
for that view before a restart. Under marshal's `Deferred`, that later `verify`
could run the application's verification a second time. A validator whose
`certify` request comes first therefore no longer casts a late notarize vote for
that view or nullifies it early on a `false` verification verdict. That
validator can still vote to finalize if certification succeeds before the view
is nullified. The voter now also drops the receiver of a pending `verify` when a
certificate for a conflicting proposal of the same view arrives ([#5681]).

The `Automaton::verify` docs now state that consensus may drop the receiver
before a verdict arrives. The `CertifiableAutomaton::certify` docs clarify that
a round can carry conflicting payloads, so state must be keyed by `(round,
payload)` and not by either alone, and that certification can be requested for a
payload this participant was never asked to verify ([#5681]).

### Crash Recovery

Opening a paged blob for writing, as journals and the stores built on them do at
startup, now clears a checksum slot that a torn write left on its partial last
page. A torn shrink or append could leave part of a checksum in that slot, and a
second torn write to the page after a restart could complete it, revalidating
bytes that the shrink or the earlier recovery had discarded.
`paged::Recovery::open` durably zeroes such a slot before opening completes,
including on pages written by earlier releases. The page format is unchanged
([#5660]).

### Memory and Metrics

Commonware's `futures` and `futures-util` dependencies now require at least
0.3.34, including in downstream builds. Version 0.3.32 has a
`FuturesUnordered::into_iter` leak that can retain task allocations when
`glue::stateful` verification resumes after a finalization or prune ([#5583]).

The resolver's `peer_performance` gauge drops a peer's series when the peer
leaves the tracked set. When the DKG reshare actor prepares an epoch, it drops
the `latest_share` series of peers outside that epoch's dealers and the
`latest_ack` series of peers outside its players. A peer that keeps its role
keeps its value ([#5528]).

### Resolver

The p2p resolver now tries pending requests in queue order when their deadlines
match, with fresh requests still ahead of retries. Marshal's fresh requests for
blocks by commitment that queue at the same instant behind a rate-limited peer
are therefore tried in that order instead of digest order ([#5698]).

The resolver's p2p and opaque engines now apply a verdict that a consumer has
already sent, or the drop of the verdict's sender, before they add a fetch for
the same key. A repeat fetch that the consumer issues afterwards for a
subscriber retired by that verdict or drop could be lost, leaving its caller
waiting, when the engine handled the repeat first. The deterministic runtime
does not produce that order. The repeat now starts a new fetch, or receives that
delivery's response while a later subscriber keeps the key in flight. The
`Consumer::deliver` docs now state that a verdict does not retire a fetch issued
after it. They also state that a fetch issued before the verdict for a delivered
subscriber may be retired with that subscriber. `delivery::Tracker` gains
`try_completion`. It takes the completion of a key's delivery if the consumer
has already sent its verdict or dropped the verdict's sender, and returns `None`
otherwise. `next_completion` reports the wait of a delivery taken this way as
`Aborted` ([#5722]).

### Cryptography

The `lthash` docs no longer estimate at least 200 bits of security and instead
describe a published collision attack on its 1024-element, 16-bit state, which
puts collision resistance far below 128 bits. The attack needs colliding sets of
at least 2^72 elements combined, so it does not apply while an adversary cannot
get that many elements of its choosing into the sets being compared. The hash
function is unchanged ([#5590]).

### Testing

With the `commonware-glue/test-utils` feature,
`simulate::action::Crash::ProcessedHeight` now takes `participants:
NonEmptyVec<P>` instead of `participant: P`, so wrap a single participant in a
`NonEmptyVec`. `ProcessedHeight` crashes the listed validators together once all
of them are running and report a processed height inside `heights`. The run
fails if any listed validator reports a height past `heights` before the crash.
`simulate::plan::Plan` now applies scheduled crashes, scheduled restarts, and
`Crash::Random` ticks before it handles finalization updates, so a steady stream
of updates no longer starves them. A run that configures scheduled or random
crashes can therefore take longer ([#5726]).

`commonware_runtime::mocks` adds `MutationFaults`, `MutationFaultContext`, and
`MutationFaultBlob` for recovery tests. `MutationFaults::allow` lets a set
number of mutating storage operations succeed and then fails every later one
([#5673]). `MutationFaults::park_after` also lets a set number succeed, but then
leaves every later one pending so that it never completes ([#5692]).

[#5528]: https://github.com/commonwarexyz/monorepo/pull/5528
[#5583]: https://github.com/commonwarexyz/monorepo/pull/5583
[#5590]: https://github.com/commonwarexyz/monorepo/pull/5590
[#5646]: https://github.com/commonwarexyz/monorepo/pull/5646
[#5660]: https://github.com/commonwarexyz/monorepo/pull/5660
[#5673]: https://github.com/commonwarexyz/monorepo/pull/5673
[#5681]: https://github.com/commonwarexyz/monorepo/pull/5681
[#5682]: https://github.com/commonwarexyz/monorepo/pull/5682
[#5692]: https://github.com/commonwarexyz/monorepo/pull/5692
[#5698]: https://github.com/commonwarexyz/monorepo/pull/5698
[#5715]: https://github.com/commonwarexyz/monorepo/pull/5715
[#5717]: https://github.com/commonwarexyz/monorepo/pull/5717
[#5722]: https://github.com/commonwarexyz/monorepo/pull/5722
[#5726]: https://github.com/commonwarexyz/monorepo/pull/5726
[#5728]: https://github.com/commonwarexyz/monorepo/pull/5728

## v2026.10.0

<details>
<summary>Rollback Support</summary>

_These instructions do not cover changes to ALPHA primitives._

To retain a path back to v2026.9.0:

**Defer incompatible changes:**

- **Transport versions:** Build every stream upgrader with `sake::Version::V0`
  and `cups::Version::V0` over `ChaCha20Poly1305`, with the application
  namespace unchanged. That is the v2026.9.0 wire protocol. Versions are not
  negotiated, so a process on SAKE V1 or CUPS V1 cannot talk to a v2026.9.0
  process. V0 keeps the previous handshake's weaker identity binding ([#5018]).
- **Discovery payload limit:** Do not lower discovery's `max_message_size`
  below its v2026.9.0 value. This release sizes gossip frames separately, but
  the previous binary sizes them from this setting and rejects gossip that no
  longer fits ([#4716]).

_Storage changes are additive: marshal writes its round floor into the existing
application metadata partition, and simplex journals a configured floor as an
ordinary finalization. The previous binary ignores the extra entries and replays
the finalization, and a later restart on this release raises a stale floor from
the archives, so time spent on v2026.9.0 needs no cleanup before upgrading again
([#5294], [#5314], [#5445])._

</details>

### Networking

The `encrypted` stream module is replaced by the `Upgrader`, `Sender`, and
`Receiver` traits, with `sake::Sake` implementing the transcript-producing
`Handshake` and `cups::Cups<H, C>` combining a handshake with a `Cipher` into an
encrypted message stream (`SakeCups<S, C>` names the supplied pair) ([#4829],
[#5018]). The discovery and lookup configs take an upgrader in `handshake`
instead of a signer in `crypto`, `max_handshake_age` and lookup's
`synchrony_bound` move into `Sake` while discovery keeps its own
`synchrony_bound` for gossip, and standalone callers wrap an upgrader in
`stream::utils::Timeout` to bound the whole upgrade including bouncer admission
([#4829], [#5018]). `authenticated::MAX_SIZE` is
`authenticated::max_size::<U>()`, derived from `Upgrader::MAX_SIZE`, and a
custom discovery transport must implement `discovery::Upgrader`, which also
signs gossip under the authenticated identity ([#4829], [#5018]). The raw-frame
helpers `stream::utils::codec::{send_frame, recv_frame}` return
`utils::codec::Error` ([#5018]).

Both protocol versions are explicit and must match across peers ([#5018]). SAKE
V1 binds both identities before every signature, and CUPS V1 encrypts and
authenticates each record's length before reading its body, and `Sake { version:
sake::Version::V0, .. }` inside `Cups::new(.., cups::Version::V0)` with
`ChaCha20Poly1305` reproduces the v2026.9.0 wire protocol ([#5018]). A CUPS
receive error now permanently disables that receiver, and later `recv` calls
return `cups::Error::StreamClosed` without reading, so discard the connection
after any error ([#5285]).

`commonware_p2p::max_message_size` computes an application payload limit from
component bounds, `utils::mux::prefixed` adds the worst-case subchannel prefix,
and discovery sizes its gossip frames separately so gossip no longer needs a
share of the application limit ([#4716]). The discovery and lookup `recommended`
and `local` constructors take a `mailbox_size: NonZeroUsize`, where 1000
preserves the old capacity ([#4716]). Both networks reject an application
payload above `max_message_size` even when it fits the frame, discovery accepts
the initial greeting when `peer_gossip_max_count` is zero, queued dials recheck
the peer's address policy before reserving a connection, and `Duration::MAX`
block and cooldown settings no longer overflow ([#5286]). Inbound rate limiting
consumes quota after waiting, so sustained traffic stays paced by the registered
channel and control quotas, and the `messages_sent_total`,
`messages_received_total`, and `messages_rate_limited_total` series are created
at connection startup and can appear with zero values ([#4957]).

The p2p codec wrappers take directional bounds, `Encode` for senders and
`Decode` for receivers ([#5068]). `WrappedBackgroundReceiver::new` drops its
`channel_capacity` argument and sizes the decoded mailbox from the wrapped
receiver ([#5498]). It no longer caps pending decode jobs, so a slow decode
strategy can accumulate queued work ([#5442]). The `Receiver` trait gained a
required `capacity` method returning how many messages the receiver holds before
it may drop arrivals, and a consumer that queues messages behind a receiver
should hold at least that many ([#5498]). A simulated receiver reports one quota
burst for each identity the tracked peer sets may hold, and mailboxes sized from
that capacity allocate it up front, so give test channels a quota sized to their
traffic rather than `Quota::per_second(NonZeroU32::MAX)` ([#5498]).

`MuxHandle<S, R>` is `MuxHandle<S>`, `SubReceiver<R>` takes the peer public-key
type as `SubReceiver<P>`, and mux constructors require the sender and receiver
to share that type ([#5061]). `Muxer::new` and `Muxer::builder` drop their
`mailbox_size` argument, and each subchannel holds `Receiver::capacity` messages
([#5498]). The simulated network drains queued transmissions iteratively when a
bandwidth cap is lifted, avoiding stack overflow on long queues ([#5230]), and
its unused `SendFrameFailed`, `RecvFrameFailed`, `BindFailed`, `AcceptFailed`,
`DialFailed`, and `PeerMissing` error variants are removed ([#5376]).

### Toolchain and Platform Support

x86-64 builds now require AVX2, BMI2, and ADX (Intel Broadwell, AMD Zen, or
newer), SHA-NI and AVX-512 stay runtime-detected, AArch64 builds assume NEON,
and only little-endian targets are supported ([#5064]).

`commonware-runtime` lost the `iouring`, `iouring-network`, and
`iouring-storage` Cargo features because the native io_uring runtime is
available on Linux without them ([#4674], [#5461]), and its `bench` feature went
with the buffer pool ([#5277]). `commonware-cryptography` lost `blake3-parallel`
in favor of strategy-driven hashing ([#5188]). `commonware-broadcast`,
`commonware-collector`, and `commonware-resolver` no longer enable
`commonware-runtime/test-utils` from their production dependencies, so tests
that relied on that must enable the runtime feature themselves ([#5398]). The
curve25519 crate's `arbitrary` feature now implies `std` ([#4675]).

### Buffers and Allocation

The runtime buffer pool is gone: `BufferPool`, `BufferPoolConfig`,
`BufferPooler`, the `with_network_buffer_pool_config` and
`with_storage_buffer_pool_config` setters on the tokio and deterministic
configs, `iobuf::PoolError`, and the six `*_buffer_pool_*` metric series are
removed, and `IoBufMut::with_capacity` allocates exactly the requested size
([#5277]). Construct page caches with `CacheRef::new(page_size, capacity)`
instead of `from_pooler`, drop the pool argument from `buffer::Read::new`,
`buffer::Write::new`, `p2p::utils::codec::wrap`, and `WrappedSender::new`,
replace `encode_with_pool` with `EncodeExt::encode_iobufs`, and pass
`IoBufsBuilder::new` an exact `usize` inline capacity ([#5277]). `coalesce`
replaces the `coalesce_with_pool` variants, `IoBuf::into_mut_with_pool` becomes
`IoBufMut::from`, which keeps the copying fallback, or `try_into_mut` for
fallible zero-copy recovery, and `BufsMut::push` now requires a `'static` chunk
([#5277]).

`BufferPoolClassConfig`, `BufferPoolThreadCache`, `Error::Pool`, both
`is_pooled` methods, and the `page_size` and `cache_line_size` host queries are
removed as well, and `encode_with_pool_mut` is replaced by allocating an
`IoBufMut` of `encode_size()` bytes and writing into it ([#5277]). Every engine
and actor that carried a `BufferPooler` bound lost it, and the storage `Context`
bound is now `Storage + Clock + Metrics` ([#5277]). Keep each persisted store's
logical page size when constructing its cache ([#5277]). Tests using
`mocks::MemoryStorage` switch to `mocks::Storage::new()` ([#4933], [#5277]).
Aligned `IoBufMut` constructors expose exactly the requested capacity and no
longer reserve an inline owner header ([#5275]). `IoBufs` and `IoBufsMut`
collect from iterators and convert from fixed-size arrays without copying
([#4894]).

Asynchronous mutations of `buffer::Write` and `buffer::paged::Writer`, including
`snapshot` and `replay`, consume the writer and return it on success, so rebind
after each await and reopen after a failed or cancelled mutation ([#5041]).
`start_sync` returns `Result<(Self, Handle<()>), Error>` and reports a failed
initial flush directly instead of handing back an already-failed handle whose
drop could let later writes damage an acknowledged prefix ([#4819], [#5041]).
`Write::try_write_at` and `Writer::try_append` perform synchronous buffered
writes when capacity allows, and `Writer::try_append_value` encodes a value
directly into the write buffer ([#4821], [#4943], [#5041]).

The live `Writer::resize` is replaced by a recovery phase: open
`paged::Recovery` on a fresh blob handle, `truncate` to the retained prefix,
which is made durable before the writer is published, and convert with
`Writer::from` ([#4910]). `Writer::try_snapshot` captures a view without I/O
once every full page is written ([#5232]), `read_ranges_into` reads ordered
variable-size ranges into one destination ([#5403]), replay rejects a short
interior page with `Error::InvalidChecksum` instead of returning a shortened
view ([#5291]), and `recoverable_prefix_len_at_most` bounds forward validation
by a requested length ([#4910]).

`commonware-allocator` vendors mimalloc 3.5.3, installed through
`mimalloc::MiMalloc::new(Config { ..Config::DEFAULT })` as the binary's global
allocator ([#5275]). The configuration covers purging, reservations, huge-page
policy, and arena limits and takes effect at the first allocation ([#5275]).
Building it needs a C toolchain, and a binary loaded through `dlopen` needs the
`local-dynamic-tls` feature ([#5275]). The runtime's new `mimalloc` feature
exports `runtime_allocator_*` metrics from the tokio and io_uring runtimes when
this allocator serves global allocations, without installing it ([#5275]).
`Config::stats_merge_threshold` merges per-thread statistics after 4 MiB of
allocation and freeing by default, bounding how far cross-thread frees let the
reported allocated bytes lag, and zero disables threshold-based merging and
permits unbounded drift in reported allocated bytes ([#5484]).

### Encoding and Utilities

Codec readers take `commonware_codec::Buf` and full decoders take `Input`: pass
owned `Bytes`, `BytesMut`, `Vec<u8>`, or runtime buffers directly so retained
byte fields share the input allocation, and wrap an intentionally borrowed slice
in `Copying`, whose retained fields allocate and copy ([#4667]). `Viewing`
borrows a `Bytes` for an independent cursor whose retained fields still share
the storage ([#5512]). Custom `Read` implementations and decoding helpers must
import and adopt `commonware_codec::Buf`, since the runtime's `Buf` re-export
remains `bytes::Buf` for raw buffer implementations and I/O ([#4667]). Pass
`IoBufMut` and `IoBufsMut` by value to full decoders, or freeze them before
sequential `Read` calls ([#4667]). `Arc<T>` implements `Read` when `T` does
([#4692]), and collection decoders no longer require cloneable keys or values
([#4854]). `OwnedBytes` and `Buf::take_owned` let a reader return views in its
own storage type, so an `IoBuf` field decoded from an `IoBuf` keeps the native
owner ([#5301]), and `Buf::try_take_owned` reports a shortfall without advancing
the cursor ([#5335]). `Lazy` decodes through a borrowed cursor and shares
retained bytes with its input ([#5129]).

`MaxEncodeSize` supplies `MAX_ENCODE_SIZE` for types with a fixed upper bound,
with a blanket implementation for `FixedSize` types, and `Ingress` and `Address`
implement it ([#4716]). `BitMap` and `Prunable` decode with `RangeCfg<u64>`
instead of a maximum bit count, so replace `&max_bits` with
`&(..=max_bits).into()` or use `RangeCfg::exact`, where the range bounds
retained bits on `Prunable` ([#4771]). `BitMap::extend_from_bitmap` appends
another bitmap, even one with a different chunk size ([#5134]).

`commonware_utils::cache::Clock` is replaced by `cache::Cache`, a Clock2Q+ cache
with bounded ghost-key history and the same method shapes, and keys no longer
need `Clone` ([#4575]). `channel::tracked::Message::guard` holds a cloneable
`Guard<B>` instead of `Arc<Guard<B>>`, and clones share one delivery lifetime
([#5346]). `futures::try_join_all` preserves input order on success and returns
an observed error without waiting for earlier pending futures ([#4728]), and
`futures::{Shared, WeakShared}` let several waiters drive one future without a
separate task ([#5267]). Dropping a `channel::ring` receiver releases its unread
items and waker, and the channel runs waker callbacks outside its lock so a
callback that drops a sender cannot deadlock ([#5499]).
`sampling::WeightedIndex` draws indices in proportion to adjustable `u64`
weights, uniformly, or without replacement ([#5494], [#5510]).

`handles::Table` is a multimap from hashes to caller-owned handles whose lookup
candidates must be checked against the original keys ([#5268]). It gained
`reserve`, `prefetch`, `find_or_insert`, and `handles::partition` for splitting
hashes among tables ([#5435]). `ordered::Map::from_parts`, `map_values`, and
`map_values_into`, with fallible variants, assemble or transform maps while
preserving key order ([#4895]). `range::contains_cyclic` replaces the ordered
Any database's `span_contains` ([#4818]).

`DurationExt` gained a required `as_millis_u64` ([#4829]).
`IpAddrExt::is_global` now rejects `192.88.99.2`, `100:0:0:1::/64`, `3fff::/20`,
and `5f00::/16` and accepts `2001:1::3` ([#5427]). The unused `sequence::Error`
and `hostname::Error::InvalidUtf8` are removed ([#5376]).

### Cryptography

The `Hasher` trait takes a `Strategy` for `hash_pair` and the new `hash_many`,
which hashes independent messages in input order, and gained a defaulted
`hash_across` for strategy-driven hashing of one multipart message ([#4783],
[#5188]). Pass `&Sequential` for serial execution, and request intra-message
parallelism through `Blake3::hash_across` now that the `blake3-parallel` feature
is gone ([#5188]). `Sha256::hash_many` uses AVX-512 for equal-length batches
where available, the new `Sha512` accelerates batches with AVX-512 or AArch64
SHA-512 instructions, and the new `Keccak256` hashes with Ethereum's Keccak
padding ([#4783], [#5132], [#4825]). `Digested<T>` pairs a shared value with its
digest, built by awaiting `Digested::compute(value, &strategy)` or through
`precomputed` with a digest already computed from that exact value, and
`Digestible::digest_across` is the strategy-aware hook ([#5201]).

Signature batches moved from the removed `ed25519::Batch` and `bls12381::Batch`
builders to `PublicKey::verify_batch`, which borrows namespaces, messages, keys,
and signatures through a projection to `BatchEntry` that must return the same
entry for the same index ([#5135]). `Transcript::add_to_batch` and
`Summary::add_to_batch` went with the builders, so batch a summary signature as
a `BatchEntry` with an empty namespace and the summary bytes as its message
([#5135]). The curve25519 types now implement the shared `PrivateKey`, `Signer`,
`PublicKey`, `Verifier`, and `BatchVerifier` traits, replacing their own
`signing::BatchVerifier` ([#5132]). They reject an empty batch or one with more
than `u32::MAX` entries before projecting ([#5288]), `key_exchange::PublicKey`
gained hex `Debug` and `Display` ([#4675]), and signing, verification, and
X25519 are faster on the SIMD and portable backends ([#5132], [#5154], [#5155]).

`certificate::Scheme::me` returns `Option<Membership>`, where `Signer` carries
signing material and `Member` is a committee position without it ([#5433]). Use
`Membership::index` when any membership suffices and `Membership::signer` before
signing ([#5433]). The `impl_certificate_*` macros add `Scheme::member`
constructors for such members, and the direct `Generic::me` helpers are
`signer_index` ([#5433]). `Scheme::optimistic_assemble` is a new required method
that tries to authenticate a certificate from pending and already verified
attestations before verifying the pending ones individually, returning their
verification results on failure, and the public `verify_then_assemble` and
`optimistic_assemble` helpers implement it ([#4800]). A successful result
authenticates the certificate, not every pending attestation ([#4800]).
`Generic` helpers accept `Subject` values directly, dropping their digest and
strategy type parameters, and `feldman_desmedt::SignedDealerLog` is
parameterized by the public key with an unchanged encoding ([#5350]).
`certificate::Verifier::max_certificate_size` bounds a certificate for a
participant count ([#4716]).

The handshake moved to `handshake::sake`: `Context::new` takes a
`sake::Version`, `dial_end` and `listen_end` return the secret `Transcript`
instead of the removed `SendCipher` and `RecvCipher`, and the former
`Error::HandshakeFailed` splits into `sake::Error::{InvalidSignature,
InvalidEphemeralKey, InvalidConfirmation}` ([#5018]). `Version::V0` is
byte-identical to the v2026.9.0 handshake, while `V1` commits both identities
before every signature, which closes a key-substitution gap for schemes such as
ECDSA ([#5018]). The new `Cipher` trait, with `ChaCha20Poly1305` as its
implementation, seals and opens an ordered message sequence, consuming the
cipher and returning it only on success ([#5018]).

The Golden DKG `Output` no longer encodes its revealed-player set, so neither
release decodes an output serialized by the other, and `golden::Info::round`
exposes the configured round ([#5376]).
`bls12381::primitives::Error::{NoInverse, DuplicateEval}` are removed ([#5376]).

Reed-Solomon's `NoSimd` engine is `Scalar`, `Ssse3` is removed, and
`DefaultEngine` picks the new AVX-512/GFNI `Avx512` engine, then AVX2, then
scalar on x86 ([#4981], [#5064]). A `reed_solomon::Plan` captures the recovery
work for fixed shard counts and received index sets, `Decoder::decode_with_plan`
and `decode_with_recovery_plan` reuse it across contents and widths, and a
mismatch returns `Error::PlanMismatch` without discarding received shards
([#4981]). Construction and reset reject working buffers larger than one
allocation with `Error::InvalidShardSize`, `RateEncoder::validate` and
`RateDecoder::validate` are required, and shard bytes are unchanged ([#4981]).
Small low-rate recovery and `commonware-math` polynomial recovery are faster
([#4835], [#4832]).

### Merkle Trees and Proofs

MMR and MMB roots now commit to their tree family and bagging policy, including
empty and single-peak trees, so every root changes along with the QMDB and
authenticated-bitmap commitments derived from them ([#5310]). Stored leaf and
node digests are unchanged, so this does not require rebuilding node journals,
but pinned roots must be recomputed, witnesses that embed roots regenerated, and
producers and verifiers of these commitments, including Solidity consumers,
upgraded together ([#5310]). Custom families provide `Family::DOMAIN`, and
`Bagging::domain` exposes the policy byte ([#5310]). Authenticated bitmap roots
with a trailing partial chunk additionally bind the total bit length, so a
partial-chunk proof cannot be relocated to another claimed chunk count
([#4954]).

Multiproofs require strictly increasing, unique locations ([#5323], [#5327]).
MMR and MMB creation returns `DuplicateLocation` or `UnsortedLocation` and
verification rejects reordered or repeated input it used to accept, including
through QMDB's multiproof helpers ([#5327]), and BMT multiproofs return
`UnsortedPosition` instead of sorting internally ([#5323]). Sort location and
element pairs together and request each location once, and proof encodings are
unchanged ([#5323], [#5327]).

`merkle::{RangePlan, ElementPlan, multi_proof_positions}` expose the node reads
a proof needs so a storage adapter can fetch them first and build from one
snapshot ([#5162]). `merkle::verification::multi_proof` drops its `bagging`
argument, and the verification functions infer the digest type instead of taking
it explicitly ([#5162], [#5352]). `Mem::apply_batch` and the authenticated
journal check the structure's size and peak digests against the batch's recorded
chain states and reject incompatible history with `StaleBatch` before mutating,
and merkleized batch `root` methods no longer take the base structure ([#4691]).
Root-folding iterators require `DoubleEndedIterator` ([#4661]). Full and compact
persisted trees replace `with_mem(f)` with `mem()`, which returns `&Mem`
([#4579]). `merkle::Proof::max_encode_size(digests)` and
`bmt::Proof::max_encode_size(siblings)` bound an encoded proof by its digest
count ([#4716]).

Persisted full Merkle trees gained `init_at_most` with an absolute leaf cap,
validate and persist required pins before discarding history, and report a
failed `start_sync` through a later `sync` even when nothing was appended
([#4910]). `init_sync` persists locally recovered boundary pins before removing
their source nodes, and an interrupted `init_sync` should be retried with the
authoritative range and pins ([#4961]). Keep `Config::metadata_partition` fixed:
a pruned node journal opened without its boundary metadata is treated as an
interrupted destroy and cleared ([#5303]). `UnmerkleizedBitMap::dirty_chunks`
was removed without replacement ([#4632]).

### Runtime I/O

Linux gained a native runtime: `iouring::Runner` and `iouring::Config` replace
`tokio::Runner` and `tokio::Config` for applications that want io_uring, which
requires Linux 6.1 or newer, and the tokio runtime no longer selects io_uring
backends through features ([#4674], [#5461]). `Config::with_worker_threads`
selects 1 to 64 workers, two by default including the calling thread, with
dedicated and blocking tasks on additional threads and idle workers stealing
queued tasks ([#5141], [#5243]). `with_global_queue_interval` sets how often a
busy worker checks the global queue, and `with_ring_config` and
`with_idle_spinner` configure ring capacity and idle spinning ([#4674],
[#5141]). Keep task polls short so that a worker's I/O and timers can progress
([#4858]).

The runner reports active requests through one `runtime_pending_operations`
gauge instead of the old `runtime_iouring_network_pending_operations` and
`runtime_iouring_storage_pending_operations` series ([#4674]). Worker startup
failures reach the panic hook, and under `panic = "abort"` they abort the
process even with `with_catch_panics(true)` ([#5451]).

`Blob` no longer requires `Clone`: share an open through `Arc`, and drop every
owner before reopening the same name or the open fails with
`Error::BlobAlreadyOpen`, although removing the blob allows a new one at that
name ([#4933]). Reopening within a run waits for the previous open's outstanding
I/O and makes the returned contents durable, dropping a blob never syncs it, and
tokio and io_uring retain a failed durability operation across opens within one
runtime, while a fresh runtime clears that record but still requires storage
recovery ([#4933]). On macOS, storage startup synchronizes the root directory
and the first open or scan of an inherited partition synchronizes its entries
([#4909]). `Storage::scan` and partition removal distinguish a missing partition
from other I/O failures, and `Storage::open_versioned` requires a nonempty
version range ([#4887]).

External `Blob` implementors gain two defaulted methods: `read_many` reads a
list of ranges and streams indexed results as they complete, and
`start_read_many` returns a handle whose buffers follow input order once the
reads are accepted ([#5190], [#5232]). Batched page-cache reads submit missing
pages together, overlapping readers can join in-flight reads, and tokio uses
Linux native AIO for eligible uncached batches ([#5190], [#5267]). On Linux,
`ReadOptions::DONT_CACHE` attempts `O_DIRECT` in both the tokio and io_uring
backends, falling back to buffered reads when direct I/O cannot serve a request
([#5343]). Callers need no alignment changes, but a direct open holds an extra
descriptor and a returned view can retain a page-aligned allocation larger than
the requested range ([#5343]).

The new `BLOB_PAGE_SIZE` constant (4096) names the storage page, and metadata
images no larger than it are overwritten in one write with their encoding
unchanged ([#5164]).

The tokio runtime registers cancellation before a task can run and observes
panics through shutdown, including panics while dropping a task's future or an
undelivered output, which resolve a waiting handle with `Error::Closed`
([#5034]). A synchronous spawn factory that panics now closes its supervision
node and the `runtime_tasks_running` gauge on both tokio and deterministic
runtimes ([#4674]). `Runner::start` enters the tokio runtime while constructing
the root future, so the factory can create tokio timers ([#5291]).
`Handle::abort_on_drop` wraps a spawned task in an `AbortOnDrop` guard that
cancels the task when dropped and offers `abort`, `join`, and an ordered
`join_all` ([#4567]).

Deterministic event and storage audits use CRC32C instead of SHA-256:
`storage_audit` and the mock storage `audit` return four bytes and
`Auditor::state` returns eight hex digits, so pinned audit values must be
re-pinned ([#5269]). Concurrent syncs on the deterministic memory backend can no
longer publish an older snapshot over newer durable data ([#4888]), and sleep
and pacing futures refresh their wakers when moved between tasks ([#4859]).
`telemetry::metrics::add_attribute` returns `()` instead of reporting whether
the key was new ([#5380]). `Registered::detached` creates a metric handle
without a registry entry, and `telemetry::metrics::Batched` accumulates counter
and gauge updates and publishes them after a configured number of updates and on
drop ([#5121], [#5434]).

### Storage Ownership and Recovery

Live `rewind` is gone from every journal ([#4910]). The contiguous, segmented,
and authenticated journals and `Oversized` select a shorter history during
initialization instead: drop existing handles and reopen through `init_at_most`,
which takes a logical size for contiguous journals (pruned positions included),
a section and byte end for segmented ones, and an index-byte end for `Oversized`
([#4910]). `Glob::rewind` and `Glob::rewind_section` are removed without a
public replacement ([#4910]). The bound is a cap, a partial boundary record
rounds down, and a successful bounded open durably discards the suffix before
returning a writer, so a later crash cannot resurrect it ([#4910], [#4961]).
Bounded opens skip blobs and sections above the cap where the format allows and
repair torn boundary pages before reading the retained prefix ([#4961],
[#5304]). Suffix removal can begin before a bounded open fails, so an error does
not promise the original suffix survives ([#4961]).

Authenticated journal backings own their recovery: `Backing::init` is replaced
by `recover` and an associated `Recovery` type implementing `BackingRecovery`,
custom backings add `clear` and `span` and need a `Sync` configuration, and
`from_components` takes a `NonZeroU64` apply batch size and rejects a Merkle
tree ahead of its operation journal instead of rewinding it ([#4910], [#4961],
[#4977]). `Oversized::init_with_metadata` takes its context by value ([#4961]),
and `init_with_metadata_at_most` returns a replay to drain and finish with
`finish_tracked` ([#4910]).

`Contiguous::replay` takes an explicit `Range<u64>` and yields `Batch<T>` values
with a `start` position and `items`, so replace `replay(start, ..)` with
`replay(start..journal.bounds().end, ..)` and iterate each batch for position
and item pairs ([#5232]). Batches are nonempty, consecutive, and never cross a
blob boundary, and reads stay in flight while earlier batches decode ([#5232]).
`Contiguous::Item` requires `Sync`, `read` no longer returns a `Sync` future,
and `oversized::Record` requires `CodecFixedShared` ([#5352]). Archive `put`
variants, `MultiArchive::put_multi` variants, and `Freezer::put` borrow their
values, and archive values require `CodecShared` ([#4692]).

`Metadata::destroy` removes the older copy first after observing any pending
sync failure, so an interrupted destroy cannot revive a superseded generation
([#5304]). The contiguous fixed journal records the existing clear-to-zero
intent before removing data and immutable archives remove commit metadata before
their backing stores, so for these two stores an interrupted destroy reopens
through ordinary recovery or empty and can be retried ([#5303]). Contiguous
journals report pending checkpoint or offset sync failures before destroying
([#5304]), and `Oversized::init_with_checkpoint` clears value sections orphaned
by an interrupted prune ([#5304]).

Keep each store's layout settings fixed ([#5268], [#5303]). Immutable archive
initialization rejects a committed partial-section bitmap whose length disagrees
with `items_per_section`, and ordinal initialization rejects a complete section
longer than `items_per_blob` ([#5303]). The prunable archive validates that each
replayed record's index selects its own section ([#5268]). Ordinal recovery
removes discarded sections before opening them, so a torn discarded section
cannot block startup, and clears uncommitted records in batches ([#5004],
[#5303]).

The prunable archive indexes records by section and key handle, removes pruned
keys immediately, and reports a `keys_tracked` gauge counting retained records
(repeated keys included), replacing the `index_keys`, `index_items`, and
`index_pruned_total` series of its former `index` child ([#5268]). A sparse
section can allocate a position vector through its highest offset, so size
sections with that cost in mind ([#5268]). The full Merkle tree's child metric
contexts are `journal` and `metadata` instead of `merkle_journal` and
`merkle_metadata` ([#4961]).

The queue splits into a consuming `Queue` writer and a `Reader` returned
together by `Queue::init`, replacing `queue::shared` and its cloneable writer:
dequeue through `Reader::try_recv` or `recv`, acknowledge through `ack` or
`ack_up_to`, call synchronous `reset` to return to the acknowledgement floor,
and append through `enqueue` or `enqueue_bulk` ([#5041]). `enqueue` and `append`
borrow their item ([#5380]). Commit publishes appends, sync samples the reader's
acknowledgement floor for durable pruning, `Error::Unavailable` is gone because
`recv` drains published items before returning `None` after a failed writer, and
both handles must be dropped before reopening ([#5041]).

Journal replay and appends copy less and reuse zstd contexts without changing
stored encodings ([#4672], [#4719], [#4808], [#4821], [#4847], [#4943], [#4944],
[#4959]). Keep compression's `None` or `Some(_)` choice for existing data
([#4847], [#4944]).

### Marshal

Marshal reports a processed position as `Processed::{Block, Absent}`:
`Floor::height` and `Mailbox::get_processed_height` are replaced by `processed`
and `get_processed`, `get_anchor` returns the position with its stored backing
block, and `Absent(H)` is backed by the floor block at `H + 1` ([#4979]).
`Floor::round` is `cutoff`, returning `Cutoff::{Round, Epoch}` with an inclusive
`covers` ([#5445]). Marshal persists the cutoff in its application metadata
partition and keeps the newest finalization at or below the processed height
across pruning, so an applied `Start::Floor` stays superseded after restart and
provider retirement ([#5295], [#5314]). An epoch cutoff also suppresses later
finalizations of a processed epoch-boundary block, which relies on consistent
epoch mappings across validators ([#5445]). The added metadata entries are
readable by v2026.9.0, which does not use them ([#5314]).

Late finalizations for retained, already processed blocks are stored durably
instead of dropped ([#5379]), pending floor anchors are also satisfied from the
local buffer ([#5004]), and restart opens only epoch caches with existing
partitions ([#5315]). Finalization-by-height and notarized-round deliveries
without the required epoch coverage return `Outcome::Ignored` without
validation, credit, or blame and retire without retry, so keep epocher and
provider coverage for history still needed to advance, and the marshal resolver
`Handler::deliver` returns `oneshot::Receiver<Outcome>` ([#5463]). Cache view
retention spans epoch boundaries conservatively ([#5463]). The marshal resolver
`Config` renames `fetch_retry_timeout` to `fetch_retry_delay` and gains
`fetch_timeout` ([#5510]). `ancestry::BoxedAncestry::new` is public ([#5497]).
An archive read error during a digest lookup stops the actor instead of reading
as a missing block ([#5465]).

`Block` requires `Heightable + Digestible + Encode` with decoding bounds only
where needed, and `Arc` and `Digested` values implement it ([#4692], [#5201]).
Standard marshal works on `Digested<B>`, which `Ancestry`, `Update::Block`, and
parent subscriptions carry, `Application::propose` returns a digested block, and
buffer lookups return `V::Block` without an outer `Arc` ([#4692], [#5201]).
Custom block stores receive the digest and a borrowed block in `Blocks::put`,
and `Certificates::put` borrows the finalization ([#4692]). Custom variants
replace `block_cfg` with asynchronous `decode_block`, implement both `restore`
and `restore_across`, replace `stored_commitment` with
`stored_parent_commitment` and the inner conversions with `into_shared`, take
`Digested` in `from_application_block` ([#5201]), and implement
`max_backfill_block_size` and `max_buffer_payload_size` ([#4716]).

Coding block fetches reuse an authenticated coding root through
`ExpectedCommitment::{Trusted, Untrusted}`: replace `certified_block` with
`certified` for a block this node certified or its authenticated ancestry, and
use `untrusted` without that evidence, since a notarization alone is
insufficient ([#4686]). The finalized constructors are `finalized_by_height` and
`finalized_by_round` ([#4686]).

Wire `Inline`, `Deferred`, or coding `Marshaled` as Simplex's reporter as well
as its automaton and relay, passing the application's update reporter to the
marshal actor separately ([#5208]). All validators must run the same standard
wrapper within an epoch and switch at an epoch boundary, because `Inline` and
`Deferred` give notarization different verification meanings ([#5067]).
`BoundedBlock`, `simplex::max_payload_size`, and `marshal::max_payload_size`
derive network limits from the committee size and application block bound
([#4716]).

The coding marshal replaces `CodedBlock::new` with asynchronous
`CodedBlock::encode` over a `Digested` block and `new_trusted` with
`precomputed`, removes `CodedBlockCfg` and direct `CodedBlock` decoding in favor
of the variant decoder, and exposes the application value through `inner`,
`inner_shared`, and `inner_digested` ([#5201]). Its shard config drops
`shard_codec_cfg` ([#5035]), renames `block_codec_cfg` to `block_codec_config`,
and derives the shard width from that bound, which every node must configure
identically because an oversized shard blocks its sender ([#4716]). It also
drops `background_channel_capacity` and sizes the decoded-shard mailbox from the
network receiver's `Receiver::capacity` ([#5498]). The new `records:
NonZeroUsize` caps retained commitment records and must be at least `2 * (max(1,
optimistic_views) + 2)` ([#5035], [#5208]).

The engine keeps one reconstruction job per record, checks only the pending
shards needed to reach the threshold, and releases shard state after caching a
block ([#5035]). `Mailbox::retire`, `Retirement`, and `Buffer::retire` are
removed with record eviction, and the `erasure_decode_duration` histogram is
`reconstruction_duration`, which now spans a whole successful reconstruction job
including pending-shard checks ([#5035]). A committee member without a signing
share still receives and gossips its shard ([#5433]).

Buffered broadcast requires `Config::strategy` and sends, gets, and subscribes
to `Digested<M>`, with `broadcast_shared` removed ([#5201]), and both it and the
coding marshal keep pre-record buffers for primaries of every tracked peer set,
so overlap raises memory within the existing per-peer limits ([#5227]). The
collector's p2p engine stops once every mailbox handle is dropped ([#5153]).

### Simplex

Simplex can pipeline a term handoff through `CertifiableAutomaton::prepare`,
which returns a `Handoff` for the incoming leader's first view: `Vote` relays
and votes before the parent certifies, `Stage` relays early and holds the vote,
and the default `Wait` builds after certification ([#5208]). Early voting trusts
the outgoing leader to finish its term without equivocating, and a closed
response forfeits the proposal opportunity ([#5208]). Custom electors declare
`Elector::Mode`: `Scheduled` receives `()` and supports handoffs, `Dynamic`
receives `Option<&S::Certificate>` as before, and `RoundRobinElector` is
scheduled while `RandomElector` is dynamic ([#5208]). Relays must handle
`Plan::Prepare`, and the marshal wrappers forward `prepare` so an application
can opt in ([#5208]). The voter exposes `handoff_events` and `handoff_abandoned`
counter families plus `notarization_latency_from_view_entry` and
`finalization_latency_from_view_entry` histograms ([#5208]). Vote and
certificate encodings and the built-in leader schedules are unchanged ([#5040],
[#5208]).

The voter journals a configured `Floor::Finalized` before participating, so an
intact journal resumes from the highest floor or finalization it holds even when
a later start supplies a lower floor ([#5294]). Vote admission buffers evidence
farther ahead while local certification is pending, including the next term's
early votes, and skipped views report and deduplicate votes with compact signer
state when `track_historical_votes` is false ([#5294]). The voter drops a local
build that conflicts with a certificate already held for the view instead of
relaying it, and `Activity::Certification` is marked verified ([#5294]). The
batcher assembles a certificate optimistically at quorum, retaining valid votes
and blocking identified invalid senders after a fallback ([#4800]). Its
`verified`, `verify_latency`, and `recover_latency` series are replaced by
`processed` and `construct_latency`, with `construct_fallback` counting
fallbacks, and `processed` and `batch_size` include rejected pending votes
([#4800]).

Background certificate repair waits for journal replay to finish and submits its
fetches in batches ([#5372], [#5393]), and resolver delivery no longer panics
under tracing when the queued delivery owns the last parent span ([#5097]).
`simplex::types::VoteTracker` is no longer public ([#4955]), and the unused
`simplex::types::{Backfiller, Request, Response}` are removed without changing
the resolver's wire messages ([#4953]). A peer echo of the configured
`Floor::Finalized` no longer repeats its startup report or triggers a
floor-certificate broadcast ([#4956]). `Monitor::subscribe` returns an
`IndexSubscription` ring receiver that may skip intermediate indices for a slow
subscriber ([#5282]). `Config::fetch_timeout` is a `NonZeroDuration`, and the
new `Config::fetch_retry_delay` sets the pause before an unresolved fetch is
retried ([#5510]).

The `certify` docs now state that certification does not imply finalization and
that a repeated certification after restart leaves the proposal pending until it
resolves ([#5373], [#5454]). `Automaton::verify` must reach the same verdict at
every honest participant for the same context and payload ([#5501]). With stable
leaders, optimistic validation can run it before the parent is fixed, so keep
checks that depend on ancestry pending until it is known or leave them to
`certify` ([#5501]). Aggregation signs and rebroadcasts heights it verified
before joining the signing committee ([#4949]). `Reporters<A, R1, R2>` is
`Reporters<R1, R2>` ([#5068]).

### QMDB

QMDB roots change with the Merkle root format above, and no setting keeps the
v2026.9.0 format ([#5310]). Every family's `init` takes a `max_size:
Option<Location<_>>`: `None` opens the latest state, and `Some(bound)` durably
selects the latest retained commit at or below that operation count, replacing
the removed `rewind` methods ([#4910]). Zero is rejected with
`InvalidInitializationBound`, the recovered commitment should be checked when an
exact checkpoint matters, and the selected commit's replay floor must still be
retained or Any, Current, Immutable, and Store return `HistoricalFloorPruned`
([#4910]). `apply_batch` returns the database alone, so compute an appended
range from the sizes before and after if needed ([#5318]). Partitioned Any and
Current initialization decodes replay in parallel when `init_concurrency`
exceeds three, cancelling initialization aborts its snapshot tasks, and startup
replay reads with `DONT_CACHE` ([#4567], [#4772]).

Immutable and Keyless `merkleize`, including the compact variants, returns
`Result` and rejects a database outside the batch chain or a dropped unapplied
ancestor with `StaleBatch` ([#4932]), and batch reads return `StaleRead` when
the database is outside their chain ([#4531]). Immutable batch reads omit values
below the inherited inactivity floor, and Keyless batch reads return
`BelowInactivityFloor` there ([#4531]). Keyless can return `ItemPruned` above
that floor after recovery or sync when neither the database nor its batch chain
retains the operation ([#4910]). `qmdb::batch_chain` is `qmdb::chain`,
`Bounds::ancestors` holds `Commitment` values, and `AncestorBounds` is gone
([#4531], [#4773]). Keyless batch reads return `LocationOutOfBounds` at or
beyond the batch size, merkleized Keyless batches expose `size`, and `get_many`
returns `LocationOutOfOrder` for duplicate or decreasing locations ([#5276],
[#5362]).

Any and Current merkleization and Store batch application take an explicit
`floor::Policy`: `&mut floor::Proportional` gives the bounded-growth behavior,
`Hold` keeps the inherited floor unless the final state is empty, `Bounded` caps
entries decided and inactive locations skipped, and a custom `Policy` keeps,
replaces, or evicts entries, with policy state provisional until the batch is
applied ([#5133]). Replicas must use the same policy and policy state to produce
identical operations and roots ([#5133]). `any::operation::Update` loses
`STAGES_DELETES` and `STAGES_ANCESTORS`, and `update.cached()` becomes
`Update::cached(|| &update)` ([#5133], [#5459]). Staged Any and Current writes
supply one `Slot::{Keep, Put, Delete}` per staged read, sized by `Staged::len`,
with repeated keys resolved by the last put or delete in slot order and unstaged
mutations applied last ([#5459]).

Ordered Any and Current databases and their merkleized batches gained strict
`get_prev_key` and `get_next_key` lookups that accept absent keys and do not
wrap ([#4818]). `stream_range` takes a standard range and returns a lazy stream
synchronously, delivering read failures as items: replace
`stream_range(start).await?` with `stream_range(start..)`, and use `keys(range)`
for keys only ([#4837]). Ordered indexes and ordered QMDB constructors require
an `OrderedTranslator` whose output preserves byte order ([#5449]). The cap
translators qualify and `Hashed<T>` does not ([#5449]).
`Config::init_cache_size` is `init_cache` on Any, Current, and Store ([#4773]),
partitioned Any and Current implement `sync::Database` ([#4633]), index
`get_many` accepts an iterator and `Unordered::LOOKUP_WARMS_UPDATE` lets a
custom index opt out of warming probes ([#5441]), index `Cursor::{retain, find}`
and `Unordered::{insert_and_retain, retain}` take `FnMut` predicates with
`Cursor::retain` taking its predicate by value ([#5068]), and ordered parallel
snapshot builds publish their index metrics in batches under unchanged names
([#5434]).

Immutable removes pruned positions from its snapshot through the new
`index::immutable` module, dropping its `snapshot_keys` gauge ([#5280]), and no
longer promises a readable value for a key written more than once, which its
contract already forbade ([#5034]). Compact Immutable and Keyless drop their
codec-configuration type parameter while keeping
`CompactConfig::commit_codec_config` ([#5348]), and lose `strategy` and
`last_commit_loc` ([#4579]). Keyless and Store lose `last_commit_loc` as well,
so derive the last commit from `size() - 1` or `bounds().end - 1`, and Store
also drops its public `steps` field and makes `inactivity_floor_loc` private
behind its getter ([#4623]). Any and Current overlap snapshot updates with
journal appends, which requires an `I: 'static` index type on `apply_batch`,
reads move decoded values out instead of cloning, and update-only ordered
batches skip ancestor neighbor scans ([#4677], [#4726], [#4820], [#5441]).

Current proofs come in `constant` and `dynamic` forms: `OperationProof` lives in
`current::proof::constant`, key-value and exclusion proofs in the `constant`
submodule of `current::ordered::proof` or `current::unordered::proof`, and they
verify through their own `verify` without a database type ([#4705]). Dynamic
proofs decode with `(chunk_size, max_digests)`, `required_chunks` identifies the
bitmap chunks a proof needs, and `RangeProof::verify_with_chunk_size` supports
widths chosen at runtime ([#4705]). `verify_proof_and_extract_digests` drops its
explicit digest type argument ([#5352]). `RangeProof::build` and constant
`OperationProof::build` construct proofs from prefetched digests ([#5162]),
proof generation batches its operation reads ([#4885]), and Current keeps
graft-height operation roots in memory so merkleizing an already grafted chunk
needs no storage read ([#4547]).

### Stateful Applications and DKG

`SyncPlan::with_floor` is the asynchronous, consuming `set_floor`, which
persists the selected finalization before marshal starts, and `may_state_sync`,
`sync_height`, and `should_state_sync` are `may_sync`, `completed`, and
`should_sync` ([#4999]). `SyncPlan::partition_prefix` and
`requires_state_sync_floor` are removed, so keep the configured prefix and use
`plan.floor().is_some()` ([#4999]). `SyncPlan::init` takes its context by value
([#4961]). `ManagedDb::init` and `DatabaseSet::init` take an optional expected
sync target and replace the removed rewind operations: a managed database
durably discards state beyond that target before returning and reports
`InitError::TargetMismatch` when the recovered target differs ([#4910]).
Finalization receipts survive live marshal floor changes, redelivered blocks are
applied once, and replacement receipts wait for the same durability barrier as
the original ([#4979]).

`Stateful::init` is `Stateful::new`, and its `Config` gains a `strategy` used to
compute proposal digests once ([#4999], [#5201]). Build `stateful::db::Anchor`
with `Anchor::from_block(&digested)` instead of `From` on a raw block ([#5201]).
`propose_duration` now also observes successful `Vote` and `Stage` handoff
builds ([#5208]). `Stateful` and `Config` derive the signing scheme from
`Application::SigningScheme`, `Application` and `Proposed` lose their blanket
runtime bounds, and `StateSyncSet` moves its digest parameter onto `sync`
([#5349]). An application may implement `prepare`, returning
`Handoff<Proposed<Self, E>>`, to join term handoffs ([#5208]).

`Application::verify` and `Application::apply` are replaced by
`Application::process`, which takes the block's ancestry and a `Finality` of
`Candidate` or `Finalized` and returns the merkleized state, or `None` for an
invalid block ([#5497]). Concurrent requests for one block share a single call,
a successful result is kept as pending state that answers later verifications of
that block, and a failed call is repeated by the next request ([#5497]). A
`Candidate` must pass every rule a vote depends on, while a `Finalized` block
may skip checks that do not affect its state but must still produce it
([#5497]). The stateful actor gained an `ancestor_fetch_duration` histogram, and
`stateful::db::p2p::Config` renames `fetch_retry_timeout` to `fetch_retry_delay`
and gains `fetch_timeout` ([#5497], [#5510]).

The new `glue::transfers` module settles `u64` balance transfers over staged
QMDB batches: implement `Transfer` and `Account`, use `Plan` to settle a block's
body or `Selection` to admit candidates incrementally, and merkleize the
returned slots ([#5435]). Each transfer entry carries a `Change` with a debit,
credit, and optional effect, and a key listed more than once settles as one
change with debits and credits summed and effects applied in the listed order
([#5490]). Debits must fit starting balances and credits become spendable only
in a later batch, and on a refused account effect or overflow `Plan` rejects the
whole body while `Selection` drops the offending candidate ([#5435]). Simulation
definitions provide `EngineDefinition::max_message_size` ([#4716]), custom
monitors use unbounded senders and supply `FinalizationUpdate::height`, and the
harness detects conflicting blocks at the same height or round ([#4949]).

DKG probing takes `Config::floor`, the persisted state-sync finalization, so
discovery cannot select an older epoch on restart, and startup proceeds from the
later of the persisted and sampled floors by round ([#4999]). Boundary
verification waits for a participating actor to finish its dealing window,
`EpochInfoResponse` has only `Available` and `Unavailable` with an unavailable
result leaving verification pending, `Fence::new()` starts with no ready epoch,
`Fence::epoch` and `Gate::epoch` are removed with `Fence::mark` returning `()`,
and a signer that synced past failed ceremonies recovers its newest stored share
when it matches the carried polynomial ([#5328]). The reshare `current_epoch`
and `current_round` gauges also advance while following, and `phase` starts at
Setup ([#5328]). Restore marshal, application, and reshare partitions from the
same point ([#5328]).

The bootstrap engine and reshare actor no longer panic at startup when an
epoch's inclusion window holds fewer blocks than the dealer quorum ([#5265]). A
ceremony instead needs a quorum of dealers to each propose a finalized block
within the window, and a reshare that falls short fails and carries the previous
output forward, so configure epoch length, leader terms, and election together
([#5265]). The registrar receives `SchemeInfo::Member` for a committee member
without a signing share ([#5433]), DKG payloads and `ReshareBlock` use
public-key types in place of signer types ([#5350]), the reshare
`Config::batch_verifier` field and `BV` parameter are gone because the public
key supplies `BatchVerifier` ([#5135]), and boundary catch-up and missing-block
fetches can use any tracked peer, so the next committee can serve a node whose
own committee has departed ([#5325], [#5494]). Payload-size helpers cover
bootstrap, orchestration, resharing, and both probes, and custom `Directory`
implementations supply `max_encode_size` ([#4716]).

The one-shot bootstrap DKG can restart after its share or final block is
persisted and keeps serving laggards, so keep bootstrap engines running until
every participant completes, and use separate secret stores for bootstrap and
resharing, copying only the epoch-zero share ([#4999]). Bootstrap and reshare
configs require explicit `page_cache`, `write_buffer`, `replay_buffer`, and
`mailbox_size` values, and bootstrap also requires `items_per_section`
([#4999]). Keep the previous logical page sizes, 1024 for the bootstrap store
and 4096 for the resharing journal, and bootstrap's previous `items_per_section`
of 10 ([#4999]). The orchestrator's `SimplexConfig` takes `page_cache: CacheRef`
instead of separate page-size and page-count fields ([#4999]), and the
orchestrator `Config` loses `muxer_size` ([#5498]). The orchestrator's
`fetch_timeout` is a `NonZeroDuration` with a new `fetch_retry_delay`, and the
bootstrap config gains both fields ([#5510]).

### Parallelism and SIMD

`Strategy::manual` and `Manual` are removed, and `Strategy::spawn` may run a job
before returning, so code that used `manual().spawn(..)` to force a handoff must
not have the job wait on its caller ([#5442]). A consumer hands its partitioning
to `run_batches`, `try_run_batches`, or `run_tiles`, which supply scoped
`Batches` or `Tiles` (with `map_collect_vec` and `fill_collect_vec`) so the
strategy decides the execution shape, including preparation and result assembly
([#5442]). `Strategy::sort_unstable_by` is new with a default for existing
strategies ([#5459]). The `test-utils` feature adds `mocks::explore`,
`mocks::pooled`, and `mocks::Explorer`, with `explore` comparing serial, most
parallel, and seeded executions of a consumer ([#5442]).

`commonware-parallel` vendors its thread pool and no longer depends on the
`rayon` crate: build pools for `Rayon::with_pool` with
`commonware_parallel::rayon::ThreadPoolBuilder`, and `ThreadPool` and
`ThreadPoolBuildError` now name the vendored types rather than the upstream
crate, and the builder has no `spawn_handler` or `panic_handler` hooks
([#5486]). A spawned strategy future keeps servicing pool work when polled on a
pool worker and stays pending without blocking when polled elsewhere, fixing
waits that could stall dependent work ([#5486]).

`commonware-simd` composes operations through `Simd` and `Operation` with
portable implementations and native AVX2, AVX-512, NEON, and Armv9 backends
([#5204], [#5389]). `dispatch` detects CPU support at runtime with `std` and
relies on compile-time target features without it, falling back to scalar
execution when no native backend applies, `check_consistent` compares the
emulated backends in tests, and `std` does not enable tokio ([#5204], [#5383],
[#5389]). The operation set includes vector-indexed permutations, byte table
lookups, 64-bit rotations and three-input XOR, and same-width casts between 8,
32, and 64-bit lanes ([#5385], [#5386], [#5387], [#5388]).

### State Sync

`Source::serve` returns `Option<Feedback<ResponseOf<Self>>>` in place of a
one-shot sender: `accept` reports a valid response, `reject` asks for another,
and dropping the handle cancels without judging the candidate ([#4113]). The P2P
sync actor keeps handling fetches, cancellations, and database attachment while
local reads are pending, its `pending_requests` gauge and `fetch_requests`
counter count callers rather than distinct keys, `deliveries` records whether a
candidate reached a caller rather than proof acceptance, and `cancel_requests`
is removed ([#4113]).

`max_outstanding_requests` on the storage and glue sync configs is
`NonZeroUsize` and includes the boundary request ([#5148]). `max_retained_roots`
is removed from both: a request keeps its original verification root across
target advances, fetched batches and usable boundary pins survive them, and only
moving the lower bound cancels requests at or below it ([#5044], [#5150]). A
boundary reply no longer overwrites a longer buffered batch at the same location
([#5149]). Target updates and reached-target reports travel over
`channel::ring`, so a slow observer skips superseded values instead of pausing
sync, custom `StateSyncDb` implementations adopt the ring endpoints, and
`SyncEngineConfig::update_channel_size` is gone ([#5282]).

Compact Immutable and Keyless databases serve compact sync at any committed size
whose witness their journal still holds, so `Db::prune` decides which historical
targets remain servable ([#5146]). `qmdb::sync::max_response_size` and
`glue::stateful::db::p2p::max_payload_size` bound a response from the operation
count and encoded operation size ([#4716]).

### Coding

`commonware-coding` removed ZODA along with `PhasedScheme`, `PhasedAsScheme`,
and `ValidatingScheme`, leaving `ReedSolomon` behind the `Scheme` trait
([#5035]). A shard decodes with `(Config, usize)` instead of `CodecConfig`,
where the length is the maximum input size and caps the shard width ([#5035]).
`Scheme::check` takes a `Strategy` ([#5201]), the new defaulted
`Scheme::check_many` checks a slice of shards and returns results in input order
([#4783]), and `Scheme::max_shard_size` bounds an encoded shard for a config and
input length ([#4716]). A checked shard is bound to the hasher that verified it,
not only its digest type ([#5406]), and encoding rejects a payload whose shard
width cannot fit its length prefix or whose codeword exceeds the platform
allocation bound before allocating ([#5287]).

### Resolver

A fetch without targets may use any peer of the latest tracked peer set, primary
or secondary ([#5494]). A targeted fetch uses only its targets in that set, and
a target outside it waits until a later set includes it ([#5325], [#5494]). The
first attempt for a key samples peers in proportion to their throughput scores,
later attempts mix in uniform sampling as unresolved requests accumulate, a
failed send or a rate-limited peer moves on to another eligible peer without
changing scores, and a retry may pick the same peer again ([#5494], [#5510]).
Only a response that resolves a delivered subscriber earns credit, scored as
useful bytes per second, and the `peer_performance` gauge reports that score as
the peer's sampling weight ([#5510]). Request IDs start at a random value on the
first send, so a response delayed from before a restart is unlikely to match a
new request and block an honest peer ([#5412]). The simplex, marshal, and
stateful database resolvers queue peer requests up to their channel's
`Receiver::capacity` instead of `mailbox_size` ([#5498]).

Queued fetches are indexed by key, so coalescing a large pending batch no longer
scans every pending key ([#5340]).
`commonware_resolver::p2p::max_message_size::<Key>(largest_value)`, with
`REQUEST_OVERHEAD` and `MAX_RESPONSE_OVERHEAD`, sizes the resolver's payload for
the p2p limit ([#4716]). `p2p::Engine` drops its sender and receiver type
parameters, which move to `Engine::start` ([#5068]). `Outcome::Complete` is now
`Outcome::Resolved(Resolution::Complete)`, `Resolved(Resolution::Partial)`
reports a valid response that resolved only some delivered subscribers and
retries the key while crediting the peer, and `Ambiguous` is `Unresolved`, which
retries without credit or penalty ([#5510]). The p2p resolver `Config` renames
`timeout` to `fetch_timeout`, now a `NonZeroDuration`, and `fetch_retry_timeout`
to `fetch_retry_delay`, the pause after an unresolved attempt before the key is
retried ([#5510]).

### Solidity Verifiers

The `sol` Foundry project verifies BMT, MMR, and MMB inclusion, range, and
multiproofs with memory and calldata entry points, selecting Keccak256 through
`address(0)` or an external hash target such as the SHA-256 precompile
([#4825]). QMDB libraries verify operation inclusion for Any, Immutable, and
Keyless over MMR or MMB, and active membership, historical inclusion, ranges,
and ordered-key exclusion for Current, taking the operation schema and bitmap
chunk size as trusted inputs ([#4842]). BLS12-381 threshold and multisignature
libraries verify certificates, with Simplex wrappers for notarizations,
nullifications, and finalizations, on chains with EIP-2537 precompiles ([#4825],
[#4845]). Callers supply uncompressed signature coordinates and authenticate the
namespace and subject: threshold verification takes the trusted group key, while
multisignature verification takes an ordered committee of distinct keys whose
proofs of possession were checked at registration, a raw signer bitmap, and a
minimum signer count ([#4825], [#4845]).

### Examples and Deployer

The `commonware-reshare` example is now `commonware-dkg` under `examples/dkg`
([#4999]). Its `setup` only writes configuration, `bootstrap` runs the initial
ceremony for the epoch-zero committee, and `validator` consumes its output, so
run the ceremony, wait for every player to report completion, stop the bootstrap
processes, then start validators ([#4999]). Secret material lives in the
`bootstrap-secrets` and `secrets` runtime partitions instead of `secrets.json`,
the namespace is `_COMMONWARE_EXAMPLES_DKG`, and `node.json` names its key
`signer`, so start a fresh example network rather than migrating reshare data
([#4829], [#4999]). Bridge, chat, flood, log, and dkg select SAKE V1 and CUPS V1
with `ChaCha20Poly1305`, so upgrade communicating example processes together,
including bridge indexers ([#5018]). `deployer` reports an error from a
concurrent AWS batch without waiting for the batch's other operations ([#4728]).

[#4113]: https://github.com/commonwarexyz/monorepo/pull/4113
[#4531]: https://github.com/commonwarexyz/monorepo/pull/4531
[#4547]: https://github.com/commonwarexyz/monorepo/pull/4547
[#4567]: https://github.com/commonwarexyz/monorepo/pull/4567
[#4575]: https://github.com/commonwarexyz/monorepo/pull/4575
[#4579]: https://github.com/commonwarexyz/monorepo/pull/4579
[#4623]: https://github.com/commonwarexyz/monorepo/pull/4623
[#4632]: https://github.com/commonwarexyz/monorepo/pull/4632
[#4633]: https://github.com/commonwarexyz/monorepo/pull/4633
[#4661]: https://github.com/commonwarexyz/monorepo/pull/4661
[#4667]: https://github.com/commonwarexyz/monorepo/pull/4667
[#4672]: https://github.com/commonwarexyz/monorepo/pull/4672
[#4674]: https://github.com/commonwarexyz/monorepo/pull/4674
[#4675]: https://github.com/commonwarexyz/monorepo/pull/4675
[#4677]: https://github.com/commonwarexyz/monorepo/pull/4677
[#4686]: https://github.com/commonwarexyz/monorepo/pull/4686
[#4691]: https://github.com/commonwarexyz/monorepo/pull/4691
[#4692]: https://github.com/commonwarexyz/monorepo/pull/4692
[#4705]: https://github.com/commonwarexyz/monorepo/pull/4705
[#4716]: https://github.com/commonwarexyz/monorepo/pull/4716
[#4719]: https://github.com/commonwarexyz/monorepo/pull/4719
[#4726]: https://github.com/commonwarexyz/monorepo/pull/4726
[#4728]: https://github.com/commonwarexyz/monorepo/pull/4728
[#4771]: https://github.com/commonwarexyz/monorepo/pull/4771
[#4772]: https://github.com/commonwarexyz/monorepo/pull/4772
[#4773]: https://github.com/commonwarexyz/monorepo/pull/4773
[#4783]: https://github.com/commonwarexyz/monorepo/pull/4783
[#4800]: https://github.com/commonwarexyz/monorepo/pull/4800
[#4808]: https://github.com/commonwarexyz/monorepo/pull/4808
[#4818]: https://github.com/commonwarexyz/monorepo/pull/4818
[#4819]: https://github.com/commonwarexyz/monorepo/pull/4819
[#4820]: https://github.com/commonwarexyz/monorepo/pull/4820
[#4821]: https://github.com/commonwarexyz/monorepo/pull/4821
[#4825]: https://github.com/commonwarexyz/monorepo/pull/4825
[#4829]: https://github.com/commonwarexyz/monorepo/pull/4829
[#4832]: https://github.com/commonwarexyz/monorepo/pull/4832
[#4835]: https://github.com/commonwarexyz/monorepo/pull/4835
[#4837]: https://github.com/commonwarexyz/monorepo/pull/4837
[#4842]: https://github.com/commonwarexyz/monorepo/pull/4842
[#4845]: https://github.com/commonwarexyz/monorepo/pull/4845
[#4847]: https://github.com/commonwarexyz/monorepo/pull/4847
[#4854]: https://github.com/commonwarexyz/monorepo/pull/4854
[#4858]: https://github.com/commonwarexyz/monorepo/pull/4858
[#4859]: https://github.com/commonwarexyz/monorepo/pull/4859
[#4885]: https://github.com/commonwarexyz/monorepo/pull/4885
[#4887]: https://github.com/commonwarexyz/monorepo/pull/4887
[#4888]: https://github.com/commonwarexyz/monorepo/pull/4888
[#4894]: https://github.com/commonwarexyz/monorepo/pull/4894
[#4895]: https://github.com/commonwarexyz/monorepo/pull/4895
[#4909]: https://github.com/commonwarexyz/monorepo/pull/4909
[#4910]: https://github.com/commonwarexyz/monorepo/pull/4910
[#4932]: https://github.com/commonwarexyz/monorepo/pull/4932
[#4933]: https://github.com/commonwarexyz/monorepo/pull/4933
[#4943]: https://github.com/commonwarexyz/monorepo/pull/4943
[#4944]: https://github.com/commonwarexyz/monorepo/pull/4944
[#4949]: https://github.com/commonwarexyz/monorepo/pull/4949
[#4953]: https://github.com/commonwarexyz/monorepo/pull/4953
[#4954]: https://github.com/commonwarexyz/monorepo/pull/4954
[#4955]: https://github.com/commonwarexyz/monorepo/pull/4955
[#4956]: https://github.com/commonwarexyz/monorepo/pull/4956
[#4957]: https://github.com/commonwarexyz/monorepo/pull/4957
[#4959]: https://github.com/commonwarexyz/monorepo/pull/4959
[#4961]: https://github.com/commonwarexyz/monorepo/pull/4961
[#4977]: https://github.com/commonwarexyz/monorepo/pull/4977
[#4979]: https://github.com/commonwarexyz/monorepo/pull/4979
[#4981]: https://github.com/commonwarexyz/monorepo/pull/4981
[#4999]: https://github.com/commonwarexyz/monorepo/pull/4999
[#5004]: https://github.com/commonwarexyz/monorepo/pull/5004
[#5018]: https://github.com/commonwarexyz/monorepo/pull/5018
[#5034]: https://github.com/commonwarexyz/monorepo/pull/5034
[#5035]: https://github.com/commonwarexyz/monorepo/pull/5035
[#5040]: https://github.com/commonwarexyz/monorepo/pull/5040
[#5041]: https://github.com/commonwarexyz/monorepo/pull/5041
[#5044]: https://github.com/commonwarexyz/monorepo/pull/5044
[#5061]: https://github.com/commonwarexyz/monorepo/pull/5061
[#5064]: https://github.com/commonwarexyz/monorepo/pull/5064
[#5067]: https://github.com/commonwarexyz/monorepo/pull/5067
[#5068]: https://github.com/commonwarexyz/monorepo/pull/5068
[#5097]: https://github.com/commonwarexyz/monorepo/pull/5097
[#5121]: https://github.com/commonwarexyz/monorepo/pull/5121
[#5129]: https://github.com/commonwarexyz/monorepo/pull/5129
[#5132]: https://github.com/commonwarexyz/monorepo/pull/5132
[#5133]: https://github.com/commonwarexyz/monorepo/pull/5133
[#5134]: https://github.com/commonwarexyz/monorepo/pull/5134
[#5135]: https://github.com/commonwarexyz/monorepo/pull/5135
[#5141]: https://github.com/commonwarexyz/monorepo/pull/5141
[#5146]: https://github.com/commonwarexyz/monorepo/pull/5146
[#5148]: https://github.com/commonwarexyz/monorepo/pull/5148
[#5149]: https://github.com/commonwarexyz/monorepo/pull/5149
[#5150]: https://github.com/commonwarexyz/monorepo/pull/5150
[#5153]: https://github.com/commonwarexyz/monorepo/pull/5153
[#5154]: https://github.com/commonwarexyz/monorepo/pull/5154
[#5155]: https://github.com/commonwarexyz/monorepo/pull/5155
[#5162]: https://github.com/commonwarexyz/monorepo/pull/5162
[#5164]: https://github.com/commonwarexyz/monorepo/pull/5164
[#5188]: https://github.com/commonwarexyz/monorepo/pull/5188
[#5190]: https://github.com/commonwarexyz/monorepo/pull/5190
[#5201]: https://github.com/commonwarexyz/monorepo/pull/5201
[#5204]: https://github.com/commonwarexyz/monorepo/pull/5204
[#5208]: https://github.com/commonwarexyz/monorepo/pull/5208
[#5227]: https://github.com/commonwarexyz/monorepo/pull/5227
[#5230]: https://github.com/commonwarexyz/monorepo/pull/5230
[#5232]: https://github.com/commonwarexyz/monorepo/pull/5232
[#5243]: https://github.com/commonwarexyz/monorepo/pull/5243
[#5265]: https://github.com/commonwarexyz/monorepo/pull/5265
[#5267]: https://github.com/commonwarexyz/monorepo/pull/5267
[#5268]: https://github.com/commonwarexyz/monorepo/pull/5268
[#5269]: https://github.com/commonwarexyz/monorepo/pull/5269
[#5275]: https://github.com/commonwarexyz/monorepo/pull/5275
[#5276]: https://github.com/commonwarexyz/monorepo/pull/5276
[#5277]: https://github.com/commonwarexyz/monorepo/pull/5277
[#5280]: https://github.com/commonwarexyz/monorepo/pull/5280
[#5282]: https://github.com/commonwarexyz/monorepo/pull/5282
[#5285]: https://github.com/commonwarexyz/monorepo/pull/5285
[#5286]: https://github.com/commonwarexyz/monorepo/pull/5286
[#5287]: https://github.com/commonwarexyz/monorepo/pull/5287
[#5288]: https://github.com/commonwarexyz/monorepo/pull/5288
[#5291]: https://github.com/commonwarexyz/monorepo/pull/5291
[#5294]: https://github.com/commonwarexyz/monorepo/pull/5294
[#5295]: https://github.com/commonwarexyz/monorepo/pull/5295
[#5301]: https://github.com/commonwarexyz/monorepo/pull/5301
[#5303]: https://github.com/commonwarexyz/monorepo/pull/5303
[#5304]: https://github.com/commonwarexyz/monorepo/pull/5304
[#5310]: https://github.com/commonwarexyz/monorepo/pull/5310
[#5314]: https://github.com/commonwarexyz/monorepo/pull/5314
[#5315]: https://github.com/commonwarexyz/monorepo/pull/5315
[#5318]: https://github.com/commonwarexyz/monorepo/pull/5318
[#5323]: https://github.com/commonwarexyz/monorepo/pull/5323
[#5325]: https://github.com/commonwarexyz/monorepo/pull/5325
[#5327]: https://github.com/commonwarexyz/monorepo/pull/5327
[#5328]: https://github.com/commonwarexyz/monorepo/pull/5328
[#5335]: https://github.com/commonwarexyz/monorepo/pull/5335
[#5340]: https://github.com/commonwarexyz/monorepo/pull/5340
[#5343]: https://github.com/commonwarexyz/monorepo/pull/5343
[#5346]: https://github.com/commonwarexyz/monorepo/pull/5346
[#5348]: https://github.com/commonwarexyz/monorepo/pull/5348
[#5349]: https://github.com/commonwarexyz/monorepo/pull/5349
[#5350]: https://github.com/commonwarexyz/monorepo/pull/5350
[#5352]: https://github.com/commonwarexyz/monorepo/pull/5352
[#5362]: https://github.com/commonwarexyz/monorepo/pull/5362
[#5372]: https://github.com/commonwarexyz/monorepo/pull/5372
[#5373]: https://github.com/commonwarexyz/monorepo/pull/5373
[#5376]: https://github.com/commonwarexyz/monorepo/pull/5376
[#5379]: https://github.com/commonwarexyz/monorepo/pull/5379
[#5380]: https://github.com/commonwarexyz/monorepo/pull/5380
[#5383]: https://github.com/commonwarexyz/monorepo/pull/5383
[#5385]: https://github.com/commonwarexyz/monorepo/pull/5385
[#5386]: https://github.com/commonwarexyz/monorepo/pull/5386
[#5387]: https://github.com/commonwarexyz/monorepo/pull/5387
[#5388]: https://github.com/commonwarexyz/monorepo/pull/5388
[#5389]: https://github.com/commonwarexyz/monorepo/pull/5389
[#5393]: https://github.com/commonwarexyz/monorepo/pull/5393
[#5398]: https://github.com/commonwarexyz/monorepo/pull/5398
[#5403]: https://github.com/commonwarexyz/monorepo/pull/5403
[#5406]: https://github.com/commonwarexyz/monorepo/pull/5406
[#5412]: https://github.com/commonwarexyz/monorepo/pull/5412
[#5427]: https://github.com/commonwarexyz/monorepo/pull/5427
[#5433]: https://github.com/commonwarexyz/monorepo/pull/5433
[#5434]: https://github.com/commonwarexyz/monorepo/pull/5434
[#5435]: https://github.com/commonwarexyz/monorepo/pull/5435
[#5441]: https://github.com/commonwarexyz/monorepo/pull/5441
[#5442]: https://github.com/commonwarexyz/monorepo/pull/5442
[#5445]: https://github.com/commonwarexyz/monorepo/pull/5445
[#5449]: https://github.com/commonwarexyz/monorepo/pull/5449
[#5451]: https://github.com/commonwarexyz/monorepo/pull/5451
[#5454]: https://github.com/commonwarexyz/monorepo/pull/5454
[#5459]: https://github.com/commonwarexyz/monorepo/pull/5459
[#5461]: https://github.com/commonwarexyz/monorepo/pull/5461
[#5463]: https://github.com/commonwarexyz/monorepo/pull/5463
[#5465]: https://github.com/commonwarexyz/monorepo/pull/5465
[#5484]: https://github.com/commonwarexyz/monorepo/pull/5484
[#5486]: https://github.com/commonwarexyz/monorepo/pull/5486
[#5490]: https://github.com/commonwarexyz/monorepo/pull/5490
[#5494]: https://github.com/commonwarexyz/monorepo/pull/5494
[#5497]: https://github.com/commonwarexyz/monorepo/pull/5497
[#5498]: https://github.com/commonwarexyz/monorepo/pull/5498
[#5499]: https://github.com/commonwarexyz/monorepo/pull/5499
[#5501]: https://github.com/commonwarexyz/monorepo/pull/5501
[#5510]: https://github.com/commonwarexyz/monorepo/pull/5510
[#5512]: https://github.com/commonwarexyz/monorepo/pull/5512

## v2026.9.0

<details>
<summary>Rollback Support</summary>

_These instructions do not cover changes to ALPHA primitives._

To retain a path back to v2026.7.1:

**Defer incompatible changes:**

- **V1 blobs:** Set
  `tokio::Config::with_storage_blob_layouts(BlobLayout::V0..=BlobLayout::V0)`
  before the upgraded binary first opens storage. The previous binary cannot
  read V1 blobs, and this release has no V1-to-V0 downgrade tool. Narrowing the
  range after V1 blobs exist rejects them instead of converting them ([#4595]).
- **Page-size changes:** Keep each existing store's logical page size.
  Replacing a logical size of 4096 with `buffer::paged::page_size(4096)` changes
  it to 4084 and can truncate existing data. Switching the setting back cannot
  recover discarded data ([#4184]).

**To roll back:**

1. Sync storage, then stop every process using the storage directory.
2. Remove each prunable archive's `metadata_partition`. The archive will
   revalidate its stored values on the next upgrade ([#4610]). For marshal's
   epoch caches (which use the prunable archive), remove
   `{partition_prefix}-cache-{epoch}-{name}-metadata` for each epoch and each of
   `verified`, `notarized`, `certified`, `notarizations`, and `finalizations`
   ([#4610]).
3. Restart with v2026.7.1.

</details>

### Aligned Blob Layout

New runtime storage blobs use a V1 layout whose header is padded to one
4096-byte page, so blob data begins on a storage-page boundary instead of at
byte 8 ([#4184]). The V1 header also carries a CRC32 over its prelude under a
distinct magic, so a creation interrupted before the header became durable is
recognized on reopen and recreated instead of reported as corrupt. Existing V0
blobs stay readable and writable in place and are never rewritten. The change is
one-way for older binaries: a v2026.7.x binary opening a V1 blob fails with
`Error::BlobCorrupt`. To keep a rollback path, before the upgraded binary first
opens storage, restrict the layouts the runtime accepts to those the previous
binary can read.
`tokio::Config::with_storage_blob_layouts(BlobLayout::V0..=BlobLayout::V0)`
accepts and creates only V0, so every blob the upgraded binary writes stays
readable by the previous one (naming the deprecated `V0` variant emits a
deprecation warning unless `#[allow(deprecated)]` is applied). Once the previous
binary is no longer a rollback target, redeploy with the default
`BlobLayout::ALL` to start creating V1 blobs ([#4595]).

The range governs both the tokio and io_uring storage backends. An existing blob
whose layout falls outside the configured range fails to open with the new
`Error::BlobLayoutMismatch` and is left untouched, so never narrow the range to
`V1..=V1` on a directory that still holds V0 blobs, or back to `V0..=V0` once
the default has created V1 blobs. The application-owned blob version is now the
`BlobVersion` newtype, so `Storage::open_versioned` takes and returns
`BlobVersion` instead of `u16` ([#4595]). Every V1 blob occupies at least one
4096-byte header page, so partitions holding many small blobs use more space.
The deterministic runtime also creates V1 blobs, so tests that pin storage audit
digests need re-pinning ([#4184]).

The aligned data offset only pays off when the page cache's physical pages are
aligned as well. A physical page is the logical page plus a 12-byte checksum
record, so the logical page size passed to `CacheRef::new` or
`CacheRef::from_pooler` must make the physical page a divisor or a multiple of
4096: `commonware_runtime::buffer::paged::page_size(4096)` returns the matching
logical size (4084 bytes) ([#4184]). Any page size remains correct, and the
runtime logs at debug level when pages do not align ([#4604]).
`CacheRef::page_size()` now returns `NonZeroU16` instead of `u64` ([#4616]).

Changing the page size of an existing store is a destructive format change:
pages written under the old size fail their integrity check, and reopening for
writing truncates the blob back to the last page that validates, which is
normally the empty blob. Every paged store in the storage crate (journals,
archives, the cache, the queue, the freezer, the persisted Merkle tree, and
QMDB) is built on this page cache, so existing stores must keep their page size,
and the alignment benefit is available only to stores whose blobs were created
as V1 with an aligned page size, through a rebuild or a fresh state sync.

### Toolchain and Platform Support

The workspace moved to the Rust 2024 edition ([#4214]) and the minimum supported
Rust version is now 1.95.0 ([#4258]). Windows is no longer a supported target:
the non-Unix storage backend and Windows CI are gone, and the README documents
Linux and macOS as the supported platforms, with Linux recommended for
production ([#4378]). prometheus-client moved from 0.24 to 0.25, so code that
registers custom metrics through `commonware_runtime::Metrics` must move with it
([#4258]). `commonware-cryptography` gained a `bls12381` feature, enabled by
`std`, that gates the `blst` dependency and the `bls12381` module, so
`default-features = false` builds must enable it explicitly to keep BLS12-381
support ([#4261]). The `commonware-sync` example crate was removed in favor of
the glue crate's stateful wrapper ([#4375]).

### Runtime I/O

Blob reads and writes take option bitsets. `Blob::read_at` and `read_at_buf`
gained a `ReadOptions` parameter with a best-effort `DONT_CACHE` hint, and the
journals' `replay` methods accept read options so startup replay can bypass the
OS page cache ([#4514]). `Blob::write_at` gained a `WriteOptions` parameter
(`SYNC` and `DONT_CACHE`) and `write_at_sync` was removed: call
`write_at(offset, bufs, WriteOptions::SYNC)` instead, with the on-disk page
format unchanged ([#4323]). External `Blob` implementors must adopt both
signatures.

Both filesystem storage backends now take an exclusive advisory lock on a
`.hold` file in the storage directory and share it with every blob handle and
dispatched operation, so a new run on the same directory waits, with a warning,
until every operation of the previous run has landed, including work whose
future was dropped or that was still running when the process died ([#4646]).
The exclusion holds only within one machine on a filesystem with real advisory
locks, and a filesystem that rejects the lock fails storage construction.
`Runner::start` creates the storage directory itself, so setup steps that
require an empty directory must run before it.
`tokio::Config::with_maximum_buffer_size` is gone ([#4646]).

The tokio runner also owns its spawned tasks: after the root future returns,
`Runner::start` aborts the task tree and waits for every task to drain before
returning. Deterministic crash recovery now retains unsynced writes and resizes
according to the configured `write_rate` and `resize_rate` policies and still
discards them under the default `FaultConfig` ([#4501]). `f64` rates are
replaced by the exact `commonware_utils::Probability` type (built with the
`probability!` macro) in `deterministic::FaultConfig`, `p2p::simulated::Link`,
and `tokio::tracing::Config`, with `write_rate` and `resize_rate` now holding
`WriteConfig` and `ResizeConfig`, and
`p2p::simulated::Error::InvalidSuccessRate` removed ([#4501], [#4588]). The
deterministic executor no longer panics when the next alarm belongs to a dropped
sleep ([#4408]). Outbound TCP connects are bounded by
`tokio::Config::with_connect_timeout`, which defaults to 10 seconds ([#4266]).

### Buffers and Parallelism

`BufferPoolConfig` models its layout as an explicit set of power-of-two size
classes, each with its own buffer limit, and its fields are private behind
builders and accessors ([#4249]). `with_min_size` and `with_max_size` are
replaced by `with_size_class_range(min, max, max_buffers)`,
`with_thread_cache_capacity` is `with_max_thread_cache_capacity`, and
`with_budget_bytes` now rescales the existing shape under a strict byte ceiling
and panics when the budget cannot cover one buffer of every class. `IoBufMut` is
a fixed-capacity buffer: writes past `capacity()` panic instead of growing, so
allocate the full expected capacity up front, and conversions from `Vec<u8>`,
`BytesMut`, and `Bytes` into `IoBufMut` always copy ([#4061]). The
`buffer_pool_exhausted_total_total` and `buffer_pool_oversized_total_total`
counters lost their doubled suffix and are now `buffer_pool_exhausted_total` and
`buffer_pool_oversized_total` ([#4061]).

`Strategy::spawn` takes the job size as a new first argument and, on a
multi-worker `Rayon` pool, runs a job inline on the calling task when
measurements show it cheaper than the pool round trip. Jobs that block on the
caller must go through `strategy.manual().spawn(..)`, which always hands off on
a multi-worker pool ([#4423]). `Manual::new` was removed, so a `Strategy`
implemented outside `commonware-parallel` can no longer build the `Manual<Self>`
that `manual` must return. A `mocks` module behind the new `test-utils` feature
(`mocks::inline` and `mocks::pending`) replaces hand-rolled test strategies
([#4423]). `commonware_utils::futures::Pool` and `AbortablePool` gained a
lifetime parameter so pooled futures may borrow, and writing `Pool<'static, T>`
in fields keeps the previous behavior ([#4478]).

### Cryptography and Encoding

The BETA `Hasher` trait was reshaped ([#4156], [#4187]). `hash(parts: &[&[u8]])`
is a required multi-part one-shot, `hash_pair` hashes two messages at once, and
`finalize(self)` returns the reset hasher together with the digest. `new`,
`reset`, and the `Clone` supertrait are gone, and `Sha256`, `Blake3`, and
`Crc32` no longer implement `Clone`, so code that cloned a hasher must construct
a new one with `Default`. Digests are unchanged. The storage Merkle `Hasher`
gained the required `node_digest_pair` ([#4187]). `Transcript::new` and `resume`
take a `Version`: `V0` is the previous framing and `V1` uses reversed length
varints, a framing that is injective over arbitrary packet histories ([#4394]).
ZODA and the Golden DKG moved to V1, so ZODA shards from v2026.7.0 must be
re-encoded and Golden participants must upgrade together, while the
Feldman-Desmedt DKG and the handshake stay on V0 and remain compatible.
Bulletproofs take the caller's `Transcript`, but the `Circuit` and
`SparseMatrix` encodings changed, so circuit proofs from v2026.7.0 no longer
verify. `handshake::Context::new` takes the namespace bytes instead of a
transcript.

Certificate schemes bind their fault model: `certificate::Verifier` gained a
`Faults` associated type, the `M: Faults` generic parameters on
`verify_certificate*`, `assemble`, `Sharing::required`, and the threshold
`recover*` functions are gone, and the `impl_certificate_*!` macros take the
fault model as a third argument ([#4346]). BLS threshold signers and verifiers,
including simplex's threshold VRF scheme, panic when the public polynomial's
threshold does not equal the fault model's quorum.

Assembly and aggregation take non-empty inputs and return typed errors
([#4592]). `Scheme::assemble` takes `NonEmpty<I>` and returns `Result<_,
AssemblyError>`, as do simplex's `Notarization::from_notarizes`,
`Nullification::from_nullifies`, and `Finalization::from_finalizes`, and
aggregation's `Certificate::from_acks`. `Verifier::verify_certificates` takes
`NonEmpty<I>`, `Signers::from` is `Signers::new(u32, ..)` and returns `Result`,
`tle::encrypt` returns `Result` and fails on an identity master public key,
identity signatures are rejected at every verification boundary, and empty
batches now fail verification. The Feldman-Desmedt DKG replaced `Verdict` with
typed error enums, and `Info::new` takes a `Reveal` mode: `Reveal::V1` computes
the reveal threshold from the contributor set, and choosing it changes the round
summary, so all participants must agree and upgrade together, while the
deprecated `Reveal::V0` with either `Mode` stays byte-identical to v2026.7.0.
`sharing::Mode` no longer implements `Default` ([#4592]).

A new `commonware-cryptography-curve25519` crate (ALPHA) provides in-house
Ed25519 signing and verification and X25519 key exchange, with batch
verification on AVX-512, NEON, and portable backends, while the existing
`ed25519` module stays on `curve25519-dalek` ([#4467]).
`BloomFilter::optimal_hashers` returns `NonZeroU8` ([#4342]).

`commonware-codec` removed its impls for the `std::ops::Range*` types (use
`commonware_utils::range::NonEmptyRange` or explicit endpoints) ([#4314]) and
for `()` ([#4395]), now bounds collection pre-allocation by the bytes remaining
so malformed lengths fail with `EndOfBuffer` instead of allocating ([#4167]),
and gained `Mode` and `Modes`, a forward-extensible encoding for protocol mode
selectors, while `commonware-utils` gained `iter::NonEmpty` with the
`non_empty!` macro ([#4588]).

### Storage Ownership and Recovery

Every async mutating method on the storage types now consumes `self` and returns
`Self` (or `(Self, T)`) only on success: the contiguous and segmented journals,
the authenticated journal, the persisted Merkle tree, all QMDB families, the
queue, both archives, the cache, freezer, metadata, and ordinal stores ([#4246],
[#4279]). A failed or cancelled mutation consumes the handle, so recovery is a
fresh `init`. Callers rebind after each await (`db = db.commit().await?`),
external implementors of `Mutable`, `DbAny`, `Archive`, `MultiArchive`, and
`sync::Journal` change receivers, `journal::authenticated::Inner` is `Backing`,
`Journal::snapshot` returns `(Self, Reader)`, `Freezer::put` returns `(Self,
Cursor)`, and segmented `replay` returns an owned `Replay` reader that hands the
journal back through `finish()` once drained.

The Any, Current, Immutable, and Keyless databases and both compact variants
gained a non-consuming `validate_batch(&batch)` precheck for rejecting a bad
batch without losing the database ([#4246]). The shared queue's `size`,
`ack_floor`, `read_position`, `is_empty`, and `reset` now return `Result` and
fail with `queue::Error::Unavailable` after a failed or interrupted mutation
([#4246]). Archive and cache puts below the prune floor now succeed silently,
and `AlreadyPrunedTo` is gone ([#4279]).

Pipelined durability shipped as `start_sync(self) -> Result<(Self, Handle<()>),
Error>` on the contiguous journals, the authenticated journal, metadata, the
persisted Merkle tree, and every QMDB database including the compact variants
([#4116], [#4247], [#4310], [#4324]). Awaiting the handle gives `commit()`'s
guarantee while the database stays readable, each call tries to advance the
recovery watermark to the last size proven durable so startup replay stays
bounded (only `sync()` guarantees a current watermark), and a `start_sync_calls`
counter is reported separately from `commit_calls`. `Mutable` and `DbAny`
implementors must provide the method. A contiguous journal's blob rollover now
seals the filled blob and starts its fsync after the previous rollover's fsync
completes, so every filled blob older than the last sealed one survives a crash
without an explicit commit, and `Writer::seal` returns the sync handle alongside
the `Sealed` view (`Sealed::sync` is gone) ([#4116]).

Recovery from partial writes was reworked across the journals and archives.
Contiguous journal init now scans the two newest blobs for torn pages,
truncating above the recovery watermark and failing with `Corruption` when a
blob no longer backs items it acknowledged durable ([#4116], [#4615]). The
`Oversized` journal makes truncations durable before value offsets can be
reused, closing a bug where a crash after a rewind could return another record's
value with a passing checksum, and the freezer fails init instead of proceeding
below its checkpoint ([#4294], [#4616]).

A mandatory `replay_buffer` field sizes recovery reads on the contiguous fixed
and variable journals, the oversized journal, the full Merkle config, and the
queue, including the journal and Merkle configs nested in QMDB configs ([#4615],
[#4616]). The prunable archive gained a mandatory `metadata_partition` for
per-section validation markers, which must be unique per instance (marshal
derives one for each per-epoch cache archive, and applications name the archives
they hand to marshal), and existing archives reopen through the same path with
every retained entry value-validated on the first open ([#4610]). A metadata
store whose two copies are both invalid now fails init with
`metadata::Error::Corruption` instead of starting empty ([#4610]).

Dead error variants were removed: `journal::Error::{Journal, UnexpectedSize,
UsizeTooSmall, MissingBlob}`, `archive::Error::{AlreadyPrunedTo,
RecordTooLarge}`, `merkle::Error::{MissingDigest, Runtime, MissingGraftedLeaf}`,
`ordinal::Error::Codec`, and the whole `cache::Error` enum, so the cache's
methods now return `journal::Error` ([#4279], [#4450], [#4465], [#4624]).
`merkle::Readable` was slimmed to `size` and `get_node`, dropping `type Error`,
`pruning_boundary`, `leaves`, and `bounds` ([#4471]), the Merkle `Storage` trait
gained a defaulted `get_nodes` batched read ([#4465]),
`UnmerkleizedBatch::add_leaf_digests` is public ([#4494]), and `index::Factory`
moved its translator into an associated `type Translator`, dropping the `T`
parameter from `qmdb::any::init` ([#4453]). `bmt::MAX_LEVELS` dropped from 255
to 32, the true bound, so adversarial proof encodings can no longer demand
oversized allocations ([#4341]).

The Immutable QMDB's rebuilt snapshot now retains every location of a repeated
key, matching the live path, so a rewind across the newest write no longer makes
`get` return `None` for a key the journal still holds. Existing databases are
fixed on the next open, and `init_cache_size` was removed from the Immutable
config ([#4644]). Batch chains whose committed ancestors were dropped before a
descendant was merkleized now apply with the correct root ([#4402]), and
detached merkleize workers no longer panic when a caller cancels ([#4461]).
Applying a merkleized batch to an in-memory `Mmr` or `Mmb` pruned past a leaf
the batch overwrites now installs the overwrite into the pinned node instead of
panicking or leaving a stale root, so prune and apply commute for merkleized
batches ([#4658]).

### QMDB

Snapshot reconstruction on `init` runs in parallel for the partitioned indexes
([#4121]). A mandatory `init_concurrency` field on the Any and Current configs
sets the number of build tasks and is typed by the index through a new `B` type
parameter on `Config` (`NonZeroUsize` for partitioned indexes, `()` otherwise),
a mandatory `init_buffer` field on the Any, Current, Immutable, and Store
configs sizes the replay read buffer, and contexts passed to `any::init` and to
the Any and Current `Db::init` constructors must implement `Spawner`. The
snapshot-build cache holds at most one entry per live key, so `init_cache_size`
on the Any, Current, and Store configs can be sized to the live key count
([#4521]).

Batch applicability is checked against a `Commitment` (size plus root) rather
than size alone, so a descendant of an equal-size sibling batch is rejected with
`StaleBatch` instead of grafting onto the wrong state. `Bounds` and
`AncestorBounds` carry commitments and `StaleBatch` is now a unit variant
([#4380]). A correctness bug in ordered batch chains was fixed: a child
merkleized against a pending parent that deleted a key could diverge its root
and active-key count from the committed-parent path and in the worst case prune
live operations, so deployments pipelining ordered batches on unapplied parents
should upgrade ([#4627]).

Merkleized batches export their artifacts: every batch type has `operations()`,
and all but Current have `proof(&db)` and `pinned_nodes(&db)`, which together
verify with `qmdb::verify_proof_and_pinned_nodes` so a consumer holding only the
base commitment can rebuild compact state and replay the batch ([#4618],
[#4654]). Capture them before the batch is applied on compact variants or
flushed on journal-backed ones. The Current database exposes `bitmap()` and
`grafted_storage()` for building witnesses outside the crate ([#4355]) and
gained `get_many` ([#4170]).

State sync was collapsed onto one serving abstraction ([#4360]). The `Resolver`
trait and the separate compact-sync protocol (`qmdb::sync::compact` and its glue
actor) are replaced by a `Source` trait that answers typed `Request` and
`Response` messages, implemented on the authenticated journal and forwarded by
every database including the compact ones. `engine::Config::resolver` becomes
`source`, `apply_batch_size` is `NonZeroU64`, `Error::Resolver` is
`Error::Source`, `has_floor` moved to the new `Floored` supertrait of
`Operation`, and `CompactDb::target()` returns `sync::CompactTarget` with a
`size` field. `EngineError` gained `InvalidResponse` and lost `InvalidProof`,
`UnexpectedLeafCount`, `InvalidCompactTarget`, `SyncTargetMovedBackward`,
`AlreadyComplete`, and `PinnedNodes`, and a non-advancing target update is now
discarded instead of failing the sync.

Compact sync is now an ordinary replay sync over the single operation ending at
the target and is entered through `qmdb::sync::sync` with the same engine
`Config` as full sync ([#4360]).

Two formats changed with no migration path (QMDB is ALPHA): the compact witness
journal encoding, so existing compact databases cannot be reopened and must be
re-synced, and the state-sync wire messages, so all peers serving or consuming
QMDB state sync must upgrade together ([#4360]). The sync gauges were renamed:
`leaf_count` and `target_leaf_count` are now `size` and `target_size`,
registered under a `sync` child of the caller's context ([#4360]). Compact
databases also append one witness per applied batch, which made compact
`apply_batch` async ([#4462]).

### Networking

Authenticated p2p networks size their channel mailboxes themselves ([#4404]).
`Network::register(channel, rate)` drops its `backlog` argument.
`discovery::Config`, `lookup::Config`, and `simulated::Config` gain a mandatory
`max_peers_per_set`, which replaces `discovery::Config::max_peer_set_size` and
is a new parameter of the discovery and lookup `recommended` and `local`
constructors (compute it with the new
`authenticated::peer_set_limit(&participants, &me)`). Registering a peer set
whose distinct identities exceed `max_peers_per_set` panics, and the
authenticated networks count the local identity even when it is omitted from the
set. The discovery and lookup configs also gain a mandatory `dial_timeout`
covering resolution, connection, and handshake, which the presets set to 15
seconds ([#4266]).

Each transport exports the largest payload it supports as
`stream::encrypted::MAX_SIZE`, `p2p::authenticated::MAX_SIZE`, and
`p2p::simulated::MAX_SIZE`, and `max_size` on the simulated network now bounds
the payload rather than the framed message and panics at construction when it
exceeds that limit ([#4397], [#4412]). Discovery and lookup share one router, so
`discovery::{Sender, Receiver, Error}` and `lookup::{Sender, Receiver, Error}`
are the same types and separate trait impls for both now conflict ([#4318]). The
`Blocker` trait gained a required `blocked()` method returning a latest-wins
subscription to the set of peers the network currently blocks ([#4645]).

### Resolver

Resolver consumers report a typed `Outcome` instead of a bool ([#4383],
[#4405]). `Consumer` gained an `Outcome` associated type (`type Outcome = bool`
preserves the old behavior) and `deliver` returns a receiver of it: `Invalid`
blocks the peer and retries, `Complete` retires the delivered subscribers,
`Ambiguous` discards a valid response that does not satisfy every subscriber and
re-fetches the key without penalizing the peer, and `Ignored` retires a key the
consumer no longer needs without validating the response.
`commonware_runtime::telemetry::metrics::status::Status` gained an `Ambiguous`
variant, so status-labeled counters can now report it and exhaustive matches
must handle it ([#4383]). The p2p resolver takes its block state from the
network through `Blocker::blocked`, so a peer becomes eligible again once the
network's block duration expires, and the `peers_blocked` gauge is gone
([#4645]). `delivery::Completion::valid` became `outcome: Option<Outcome>`,
`None` when the consumer dropped its verdict sender, which is no longer treated
as invalid ([#4383], [#4645]).

Peers are ranked by an exponential moving average of throughput (higher is
better) instead of response latency, `p2p::Config::initial` is removed, and the
`peer_performance` gauge's value semantics changed accordingly ([#4619]). The
marshal, simplex, and stateful sync `Producer` handlers drop serve requests that
overflow their mailbox instead of queueing them without bound, so a peer whose
request overflows receives an error and retries elsewhere ([#4666]).

### Simplex

Simplex gained stable leaders ([#3352], [#3416]). A leader serves for a term of
consecutive views, nullifications cover the rest of the nullified view's term, a
stall timeout evicts a leader whose term stops finalizing, and participants may
verify proposals and cast notarize votes up to `optimistic_views` views ahead of
certified ancestry within a term. `Elector` implementors must add `terms()`
(return `Terms::rotating()` for per-view rotation), and
`RoundRobin::with_term(term_length, stall_timeout, optimistic_views)` opts in.
Term length is consensus-critical local configuration, and a mismatch is not
detected, so every validator must configure the same `TermLength` and change it
together. The `Random` elector does not support terms. Custom `Elector`
implementations must return the same leader for every certificate that can
unlock a round and must not derive it from a certificate's raw encoding or
signer set unless the scheme guarantees invariance ([#4377]).

Automaton implementations may now receive `propose` or `verify` for a view whose
parent is not yet certified locally and must take dependencies from the supplied
context ([#3416]). `Config::assert` requires `certification_timeout` strictly
greater than `leader_timeout`, and `Engine::new` requires a stable term's
`stall_timeout` to exceed `certification_timeout` ([#3352]).

The `Random` elector is constructed with `Random::new(RandomVersion)`: `V1`
hashes the seed signature before reduction, and the direct mapping `V0` is
deprecated because it can bias selection ([#4589]). The version is
consensus-critical, so all validators must use the same one, and switching
changes the leader schedule, so keep `V0` until a coordinated switch. The view-1
fallback also stopped truncating `epoch + view` to 32 bits, which changes the
view-1 leader only when that sum reaches 2^32 ([#4344]).

`simplex::Config` changed shape. `skip_timeout` is replaced by `skip:
SkipPolicy` (`Enabled { timeout, budget: SkipBudget }` or `Disabled`), where
`timeout` is a `Duration` of leader inactivity rather than the old `ViewDelta`
and `budget` caps how many unfinalized terms may be fast-skipped ([#3352],
[#4554]). `forwarding: ForwardingPolicy` is `forward: ForwardPolicy` ([#4554]).
`activity_timeout` is `view_retention`, as is marshal's `view_retention_timeout`
([#4285]), `fetch_concurrent` is gone ([#4403]), and a mandatory
`track_historical_votes` controls whether full votes are retained after a
certificate exists ([#4374]). When it is `false`, post-certification conflict
reporting is best effort. The glue orchestrator's `SimplexConfig` mirrors these
fields.

Locally constructed votes now reach the batcher and reporter only after the
journal sync completes (the network broadcast already waited for it), so an
unclean shutdown cannot expose a vote that was never durable, and the
`Config::scheme` docs now state that signing schemes must produce deterministic
signatures because Simplex compares encoded votes when detecting equivocation
([#4374]).

The leader no longer broadcasts its proposal's parent certificate on
nullification, and proposal verification instead fetches missing ancestry from
the leader ([#4386]). Certification repair requests a missing parent
notarization from any validator ([#4625]), a nullification gap after a fetched
notarization failed certification is repaired ([#4289]), the batcher adopts a
verified notarization as the round's proposal ([#4347]), and certificates are
authoritative over locally recorded proposals after a leader equivocated
([#4328]). `propose` and `verify` for the next view are dispatched before the
voter's journal sync so block building overlaps the fsync ([#4448]).

The coding marshal's `Commitment` is generic over block, coding scheme, and
hasher (`Commitment<B, C, H>`, and likewise `Shard` and `CodedBlockCfg`), with
typed accessors and every field validated on decode, while encoded bytes are
unchanged ([#4073]). `FixedEpocher::new` panics for an epoch length of one
([#4655]). The ALPHA `ordered_broadcast` module was removed with no replacement
in this release ([#4536]), and `aggregation::Error::NotSigner` was removed
([#4279]). The threshold VRF docs now state that a round's seed is recoverable
from any 2f+1 seed partials before a certificate forms, so applications must
never consume a round's randomness in that same round ([#4330]).

### Marshal

`marshal::core::Actor::init` returns a `Floor` (durable processed height and
round bounds) alongside the mailbox ([#4384]). Variant buffers receive an atomic
`Retirement` (a round floor plus exact commitment retirements):
`Buffer::finalized` is replaced by `Buffer::retire`, and the coding shards
`Mailbox::prune` by `Mailbox::retire` ([#4389]). Atomic retirement fixed several
coding-buffer retention bugs, including commitments rebound across epochs and
stalled re-proposal recovery.

Block subscriptions no longer share a lifetime with the resolver fetch that may
back them, so a subscription closes without delivery only when marshal can no
longer obtain the block from any source ([#4385]). A validator targeted by a
split-header equivocation now certifies and advances instead of reusing a
header-scoped rejection ([#4317]), a fetched parent whose height or digest does
not match ends the ancestry stream instead of panicking ([#4583]), standard
verification registers its block wait before publishing the certification gate
so an evicted buffered block no longer stalls verification ([#4606]), a pending
floor anchor superseded by the round floor is released ([#4643]), and honest
peers are no longer blocked when local provider pruning invalidates a response
after admission ([#4645]).

A leader that restarts after relaying its epoch-boundary re-proposal of the
parent now recovers that re-proposal instead of dropping it, so the view is not
lost when the restart completes before peers' leader timeout ([#4666]).
`Update::Tip` is documented as not being a durability signal, and
`Update::Block` carries that guarantee ([#4602]). The `Block` trait now
documents that encodings must be canonical: every byte sequence the decoder
accepts must satisfy `encode(decode(bytes)) == bytes` ([#4628]).

### Stateful Applications and DKG

The glue crate gained `commonware_glue::dkg` (ALPHA): a one-shot bootstrap DKG
and continuous per-epoch resharing of BLS12-381 threshold shares alongside an
application chain, with a probe for fresh nodes, state-sync planning, and
transport-neutral peer managers for the discovery and lookup networks ([#4131],
[#4311]). The reshare example was rewritten on it ([#4146]). To thread
per-proposal input from the reshare actor into the application,
`commonware_consensus::Application` gained a required `type Input` and `propose`
takes an `input` argument (`type Input = ()` for the marshal wrappers), and
`marshal::ancestry::Ancestry` requires `Clone` ([#4131]). Operators must size
marshal's finalized-block retention to at least one epoch, and `SecretStore`
writes must be durable before their future resolves ([#4131]).
`marshal::ancestry::from_iter` now panics on non-contiguous input, as does the
new `with_prefix` ([#4131], [#4364]).

The stateful wrapper's traits changed shape. On `Application`, `InputProvider`
is `Provider` and must be `Clone`, `type Input` is required, `propose` and
`verify` take `impl Ancestry<Self::Block>` ([#4131]), and `Context` must be
`Clone` ([#4399]). Finalization is a two-stage handoff: a required
`capture(context, block, &batches, readers)` hook runs immediately before a
block's batches are applied and returns a value of the new `type Captured`, and
`finalized`, now required and taking the captured value plus read-only
`Readers`, runs after them ([#4399], [#4641]). Neither hook runs for blocks
already reflected in the database set (the genesis block on a fresh boot, blocks
reconciled at startup, and blocks covered by state sync), so hook heights may
skip after state sync, and both run serially on the actor's mailbox path, so
`capture` must stay cheap.

On `ManagedDb` and `DatabaseSet`, `Merkleized` must be `Clone`, `new_batch` is
synchronous over a `BatchContext`, and `DatabaseSet` gained `Readers` and
`readers` ([#4399]), while `finalize(batch)` split into `apply(batch)` and
`finalize()`, the latter returning a durability handle (a `Barrier` on the set)
([#4384], [#4462]). `Config::input_provider` is `provider` ([#4131]),
`Config::marshal` is `(marshal::core::Mailbox, Floor)` and `PruneConfig` lost
`max_pending_acks`, which glue now reads from the mailbox ([#4384]), and
`SyncEngineConfig::apply_batch_size` is `NonZeroU64` ([#4360]).

`stateful::db::Shared<DB>` is a struct rather than an
`Arc<TracedAsyncRwLock<DB>>` alias, `write()` hands out the database and takes
it back through a `WriteSlot` since `ManagedDb` mutations consume and return
`Self`, and once a mutation fails or is cancelled every later `read()` or
`write()` panics, so a lost database requires a restart ([#4246]). The QMDB sync
resolver's `stateful::db::p2p::standard` and `p2p::compact` modules collapsed
into `stateful::db::p2p::{Actor, Config, Mailbox, ResponseDropped}` ([#4360]).

Verification is now concurrent and fork-scoped, so `Application` clones may be
invoked concurrently and the stateful actor may itself cancel and retry `verify`
and `apply` before finalization or pruning ([#4399]). At most one database sync
is in flight, with later finalizations coalesced behind it ([#4462]), and
`Application::finalized` runs once state is readable rather than durable, so
proposals may build on applied state whose flush is still in flight ([#4384]).
Redelivery after a crash remains possible until a covering sync and marshal's
processed position are durable. `Application::apply` returns
`Option<Merkleized>`, with `None` meaning the block cannot be executed and the
wrapper rejecting the ancestry that depends on it, and an ancestor rebuilt
through `apply` during recovery no longer counts as verified, so verifying a
replayed block still runs `Application::verify` ([#4666]).

### Deployer

`deployer aws create` waits for EC2 capacity instead of failing, rescanning
eligible availability zones every 15 seconds and launching one instance at a
time per region ([#4543]). Deployed instances no longer receive automatic APT
upgrades ([#4597]). SDK retries for EC2 and S3 requests are bounded at 256
attempts (over two hours of backoff) instead of unlimited, which removes a
per-request stall in binaries built against `aws-smithy-runtime` 1.12.1 or newer
([#4670]). Deployment tags and instance names must match `[A-Za-z0-9_-]+`,
instance names must be unique ignoring case and must not be `monitoring`, and
violations are rejected before any AWS resource is created ([#4593]).

[#3352]: https://github.com/commonwarexyz/monorepo/pull/3352
[#3416]: https://github.com/commonwarexyz/monorepo/pull/3416
[#4061]: https://github.com/commonwarexyz/monorepo/pull/4061
[#4073]: https://github.com/commonwarexyz/monorepo/pull/4073
[#4116]: https://github.com/commonwarexyz/monorepo/pull/4116
[#4121]: https://github.com/commonwarexyz/monorepo/pull/4121
[#4131]: https://github.com/commonwarexyz/monorepo/pull/4131
[#4146]: https://github.com/commonwarexyz/monorepo/pull/4146
[#4156]: https://github.com/commonwarexyz/monorepo/pull/4156
[#4167]: https://github.com/commonwarexyz/monorepo/pull/4167
[#4170]: https://github.com/commonwarexyz/monorepo/pull/4170
[#4184]: https://github.com/commonwarexyz/monorepo/pull/4184
[#4187]: https://github.com/commonwarexyz/monorepo/pull/4187
[#4214]: https://github.com/commonwarexyz/monorepo/pull/4214
[#4246]: https://github.com/commonwarexyz/monorepo/pull/4246
[#4247]: https://github.com/commonwarexyz/monorepo/pull/4247
[#4249]: https://github.com/commonwarexyz/monorepo/pull/4249
[#4258]: https://github.com/commonwarexyz/monorepo/pull/4258
[#4261]: https://github.com/commonwarexyz/monorepo/pull/4261
[#4266]: https://github.com/commonwarexyz/monorepo/pull/4266
[#4279]: https://github.com/commonwarexyz/monorepo/pull/4279
[#4285]: https://github.com/commonwarexyz/monorepo/pull/4285
[#4289]: https://github.com/commonwarexyz/monorepo/pull/4289
[#4294]: https://github.com/commonwarexyz/monorepo/pull/4294
[#4310]: https://github.com/commonwarexyz/monorepo/pull/4310
[#4311]: https://github.com/commonwarexyz/monorepo/pull/4311
[#4314]: https://github.com/commonwarexyz/monorepo/pull/4314
[#4317]: https://github.com/commonwarexyz/monorepo/pull/4317
[#4318]: https://github.com/commonwarexyz/monorepo/pull/4318
[#4323]: https://github.com/commonwarexyz/monorepo/pull/4323
[#4324]: https://github.com/commonwarexyz/monorepo/pull/4324
[#4328]: https://github.com/commonwarexyz/monorepo/pull/4328
[#4330]: https://github.com/commonwarexyz/monorepo/pull/4330
[#4341]: https://github.com/commonwarexyz/monorepo/pull/4341
[#4342]: https://github.com/commonwarexyz/monorepo/pull/4342
[#4344]: https://github.com/commonwarexyz/monorepo/pull/4344
[#4346]: https://github.com/commonwarexyz/monorepo/pull/4346
[#4347]: https://github.com/commonwarexyz/monorepo/pull/4347
[#4355]: https://github.com/commonwarexyz/monorepo/pull/4355
[#4360]: https://github.com/commonwarexyz/monorepo/pull/4360
[#4364]: https://github.com/commonwarexyz/monorepo/pull/4364
[#4374]: https://github.com/commonwarexyz/monorepo/pull/4374
[#4375]: https://github.com/commonwarexyz/monorepo/pull/4375
[#4377]: https://github.com/commonwarexyz/monorepo/pull/4377
[#4378]: https://github.com/commonwarexyz/monorepo/pull/4378
[#4380]: https://github.com/commonwarexyz/monorepo/pull/4380
[#4383]: https://github.com/commonwarexyz/monorepo/pull/4383
[#4384]: https://github.com/commonwarexyz/monorepo/pull/4384
[#4385]: https://github.com/commonwarexyz/monorepo/pull/4385
[#4386]: https://github.com/commonwarexyz/monorepo/pull/4386
[#4389]: https://github.com/commonwarexyz/monorepo/pull/4389
[#4394]: https://github.com/commonwarexyz/monorepo/pull/4394
[#4395]: https://github.com/commonwarexyz/monorepo/pull/4395
[#4397]: https://github.com/commonwarexyz/monorepo/pull/4397
[#4399]: https://github.com/commonwarexyz/monorepo/pull/4399
[#4402]: https://github.com/commonwarexyz/monorepo/pull/4402
[#4403]: https://github.com/commonwarexyz/monorepo/pull/4403
[#4404]: https://github.com/commonwarexyz/monorepo/pull/4404
[#4405]: https://github.com/commonwarexyz/monorepo/pull/4405
[#4408]: https://github.com/commonwarexyz/monorepo/pull/4408
[#4412]: https://github.com/commonwarexyz/monorepo/pull/4412
[#4423]: https://github.com/commonwarexyz/monorepo/pull/4423
[#4448]: https://github.com/commonwarexyz/monorepo/pull/4448
[#4450]: https://github.com/commonwarexyz/monorepo/pull/4450
[#4453]: https://github.com/commonwarexyz/monorepo/pull/4453
[#4461]: https://github.com/commonwarexyz/monorepo/pull/4461
[#4462]: https://github.com/commonwarexyz/monorepo/pull/4462
[#4465]: https://github.com/commonwarexyz/monorepo/pull/4465
[#4467]: https://github.com/commonwarexyz/monorepo/pull/4467
[#4471]: https://github.com/commonwarexyz/monorepo/pull/4471
[#4478]: https://github.com/commonwarexyz/monorepo/pull/4478
[#4494]: https://github.com/commonwarexyz/monorepo/pull/4494
[#4501]: https://github.com/commonwarexyz/monorepo/pull/4501
[#4514]: https://github.com/commonwarexyz/monorepo/pull/4514
[#4521]: https://github.com/commonwarexyz/monorepo/pull/4521
[#4536]: https://github.com/commonwarexyz/monorepo/pull/4536
[#4543]: https://github.com/commonwarexyz/monorepo/pull/4543
[#4554]: https://github.com/commonwarexyz/monorepo/pull/4554
[#4583]: https://github.com/commonwarexyz/monorepo/pull/4583
[#4588]: https://github.com/commonwarexyz/monorepo/pull/4588
[#4589]: https://github.com/commonwarexyz/monorepo/pull/4589
[#4592]: https://github.com/commonwarexyz/monorepo/pull/4592
[#4593]: https://github.com/commonwarexyz/monorepo/pull/4593
[#4595]: https://github.com/commonwarexyz/monorepo/pull/4595
[#4597]: https://github.com/commonwarexyz/monorepo/pull/4597
[#4602]: https://github.com/commonwarexyz/monorepo/pull/4602
[#4604]: https://github.com/commonwarexyz/monorepo/pull/4604
[#4606]: https://github.com/commonwarexyz/monorepo/pull/4606
[#4610]: https://github.com/commonwarexyz/monorepo/pull/4610
[#4615]: https://github.com/commonwarexyz/monorepo/pull/4615
[#4616]: https://github.com/commonwarexyz/monorepo/pull/4616
[#4618]: https://github.com/commonwarexyz/monorepo/pull/4618
[#4619]: https://github.com/commonwarexyz/monorepo/pull/4619
[#4624]: https://github.com/commonwarexyz/monorepo/pull/4624
[#4625]: https://github.com/commonwarexyz/monorepo/pull/4625
[#4627]: https://github.com/commonwarexyz/monorepo/pull/4627
[#4628]: https://github.com/commonwarexyz/monorepo/pull/4628
[#4641]: https://github.com/commonwarexyz/monorepo/pull/4641
[#4643]: https://github.com/commonwarexyz/monorepo/pull/4643
[#4644]: https://github.com/commonwarexyz/monorepo/pull/4644
[#4645]: https://github.com/commonwarexyz/monorepo/pull/4645
[#4646]: https://github.com/commonwarexyz/monorepo/pull/4646
[#4654]: https://github.com/commonwarexyz/monorepo/pull/4654
[#4655]: https://github.com/commonwarexyz/monorepo/pull/4655
[#4658]: https://github.com/commonwarexyz/monorepo/pull/4658
[#4666]: https://github.com/commonwarexyz/monorepo/pull/4666
[#4670]: https://github.com/commonwarexyz/monorepo/pull/4670

## v2026.7.1

### Crash Recovery

Runtime storage now recovers a blob whose initial header write was interrupted.
The tokio and io_uring backends reset a partial header to a valid empty blob,
and io_uring makes the new file and its directory entries durable before
starting the header write ([#4256]).

Simplex now re-adds a validator's persisted nullify vote to the in-memory
batcher after a restart and on timeout retries. Validators that restart after
their votes became durable but before a nullification certificate circulated
can reconstruct the certificate and resume consensus instead of stalling
([#4275]).

### Marshal Shutdown

Marshal now exits cleanly when application shutdown drops an in-flight
acknowledgement instead of panicking. The unacknowledged finalized block does
not advance the processed floor, so it is delivered to the application again
after restart ([#4420]).

[#4256]: https://github.com/commonwarexyz/monorepo/pull/4256
[#4275]: https://github.com/commonwarexyz/monorepo/pull/4275
[#4420]: https://github.com/commonwarexyz/monorepo/pull/4420

## v2026.7.0

### Staged Batch Updates in QMDB

QMDB batches gained an explicit staged path for read-then-write workloads
([#4144]). `stage(keys, db)` on an unmerkleized batch loads the requested keys
and returns their values together with a `Staged` handle, `Staged::expand`
appends more reads, and `Staged::merkleize(updates, upserts, metadata, db)`
merkleizes the selected changes (updates reference staged reads by index,
upserts are plain writes), reusing the resolutions captured at read time. The
plain `write`-then-`merkleize` flow and read-only `get_many` are unchanged, and
the same staged surface is exposed through the Any and Current databases and the
glue crate's stateful wrappers.

Merkleization was reworked end to end around the configured
`commonware_parallel::Strategy`: leaf hashing runs through the strategy on every
database type ([#3988]), floor-raise classification and the large sorts run
across the pool ([#4031], [#4195]), the remaining serial bookkeeping is
overlapped with pool work, and, on unordered-key databases, staged reads that
resolve through an uncommitted ancestor's diff stay on the fast path ([#4244]).
The hashing tail runs as a single spawned job against a snapshot of committed
Merkle state, so `merkleize` on the Immutable and Keyless databases (including
their compact forms) is now async, and value types plugged into the qmdb
value-encoding traits must be `'static` ([#4221]). Recovery replay hashes each
batch's leaves across the same strategy ([#4152]).

Startup and observability also improved. The Any, Current, Immutable, and Store
configs gained a mandatory `init_cache_size` field that enables a bounded
location-to-key cache during snapshot rebuild (`None` keeps the previous
behavior) ([#4098]). A new `lookups_requested` counter replaces the per-variant
`keys_requested` and `locations_requested` counters, so dashboards tracking the
old names must move ([#4144]). Commits of the authenticated journal flush
freshly merkleized nodes out of RAM without forcing an fsync, bounding memory
growth between syncs ([#3971]).

### Adaptive Parallelism

The `Rayon` strategy in `commonware-parallel` now decides for itself whether
each operation is worth parallelizing: call sites are tracked by location, size
bucket, and planning parallelism, and both paths are sampled with wall-time
estimates routing later calls to whichever is faster ([#4130]). The losing path
is re-probed on a backoff interval, fallible operations record timings only on
success, and large work always runs parallel ([#4173], [#4201]).

The `Strategy` trait grew accordingly. `Strategy::spawn` submits one CPU-bound
job and returns a future that propagates panics instead of aborting the process
([#4130]), `run` and `try_run` choose between caller-provided serial and
parallel bodies ([#4130], [#4201]), `sort_by` exposes a strategy-aware stable
sort ([#4031]), and `try_fold` and `try_map_collect_vec` cover fallible folds
([#4091]). `manual()` opts explicitly partitioned work out of adaptive decisions
and exposes the configured planning parallelism through `Manual::parallelism`,
replacing the removed `Strategy::parallelism_hint` ([#4130]). External
implementors of `Strategy` must provide the new required methods.

Strategy construction through the runtime changed shape: the `ThreadPooler`
trait is gone, replaced by `Strategizer`, whose `strategy(parallelism)` method
returns a `Rayon` strategy directly and panics if the backing pool cannot be
built ([#4223]). Raw rayon thread pools are no longer exposed by the runtime.
Under the deterministic runtime, pools no longer spawn worker threads:
strategies partition work as configured but execute on the executor thread, and
multi-thread pool requests that previously could abort the process under task
suspension now work ([#4221], [#4223]).

### Journal Ownership and Storage I/O

Contiguous journals are now single-owner writers: append, rewind, prune, commit,
and sync take a mutable reference, and read-side access moves to owned snapshots
that stay readable across concurrent appends and prunes ([#4119]). The runtime's
paged append buffer split into a single-owner `Writer` (renamed from `Append`)
and a cloneable, read-only `Sealed` handle. Accessors that never awaited
anything are now synchronous, including the journals' `size` and `bounds`, the
fixed journal's `pruning_boundary`, and QMDB's `inactivity_floor_loc` and
`sync_boundary` ([#4060], [#4119]). Upgrading is mechanical: hold journals
mutably, replace `reader()` with `snapshot()`, swap `replay`'s argument order to
`(start_pos, buffer)`, and drop `.await` from the now-synchronous accessors. The
storage crate's `Context` trait now also requires `BufferPooler`, which the
shipped runtimes already implement ([#3932]).

Journal I/O got faster in both directions: single-item reads try the page cache
synchronously ([#3952]), batched reads issue their per-blob groups concurrently
([#4181]), the runtime page cache keys its maps with a seeded ahash ([#4004]),
and appends larger than the write buffer stream whole pages directly to the blob
without copying ([#4015]). Appends no longer fsync when crossing blob
boundaries: durability comes only from explicit `commit` or `sync` calls, backed
by a persisted recovery watermark, and fixed journals gained a `commit()` that
guarantees crash survival while leaving replay-based repair to startup
([#3790]). Existing journals are upgraded in place on first open, but callers
that relied on appends becoming durable when a blob filled up must now call
`commit` or `sync`. A metadata-store sync with no pending changes is now a true
no-op ([#3932]).

For observability, the journals' `read_duration` histogram now records only
page-cache misses ([#4022]) (hit rates come from the `cache_hits` and
`cache_misses` counters, now present on variable journals too ([#4144])), and
fixed journals report `commit_calls` and `commit_duration` ([#3790]).

### Crash Recovery

Crash recovery was hardened across the storage crate. The most important fix
makes pruning crash-safe: dirty blobs are made durable before anything is
removed, and the QMDB databases commit buffered operations before pruning to a
floor those operations justify. Previously, a crash after such a prune could
leave a database permanently unopenable ([#4237]). Recovery bugs found by
fuzzing were fixed, including journals left with multiple empty trailing data
sections and an over-strict assertion on an empty oldest section ([#3906],
[#3920]). Size resets are now completed by a write-ahead clear intent, and
recovered data is made durable before recovery metadata advances past it
([#3809], [#3904], [#3928]).

Recovery is also stricter about what it will repair. States that cannot arise
from any valid crash sequence now fail initialization with a corruption error
that preserves the surviving data as evidence, instead of being silently
repaired by rolling back data the journal had already reported durable ([#3936],
[#4240]). Legitimate crash states are still repaired automatically. Journal
arithmetic at the u64 boundary returns a new `SizeOverflow` error instead of
panicking ([#3933]). The legacy fsync-on-rollover recovery path for fixed
journals was removed, so a journal's first open inspects every retained blob
([#3930]). The `destroy` methods are now documented as final teardown that is
not crash-safe, with `init_at_size` as the recoverable reset ([#3941]).

The freezer and ordinal stores changed their initialization APIs to fix a
recovery gap during incremental table resizes ([#4048]). `Freezer::init` now
takes an `Option<Checkpoint>` and `Ordinal::init` an optional map of committed
section bitmaps, replacing `init_with_checkpoint` and `init_with_bits`. Passing
`None` deletes any existing data and starts empty, so callers that want data to
survive a restart must retain the `Checkpoint` returned by `sync` or `close` and
pass it back to `init`. The immutable archive manages the checkpoint and bits in
its own metadata, so archive users need no code changes.

### Authenticated Storage Proofs and Sync

QMDB's proof and verification APIs no longer take a hasher argument: the
`qmdb::verify` free functions and the current variant's proof types and database
methods construct it internally, with the free functions' generic parameters
reordered to `<H, F, Op>` ([#4152]). The grafting verifier is now public as
`qmdb::current::grafting::Verifier` ([#3943]), and the `bmt` binary Merkle tree
module is available in no_std builds ([#4090]).

State sync gained uniform progress reporting: a new `qmdb::sync::Metrics` type
exposes `leaf_count` and `target_leaf_count` gauges for both the engine flow and
compact sync ([#3983]). The engine's `journal_size` and `target_end` gauges are
renamed to match and are no longer registered under an internal `sync`
namespace, so dashboards must move to the new names. Compact sync also gained
the engine flow's target orchestration through new `update_rx`, `finish_rx`, and
`reached_target_tx` config fields (`None` for all three preserves the one-shot
behavior). A merkleized batch's `sync_boundary()` now agrees with what the
database reports after the batch is applied ([#4065]).

Compact QMDB was rebuilt around a single contiguous witness journal ([#4000]).
Compact databases now rewind to any retained commit via `rewind(target)` and
expose an explicit `prune` (the witness journal grows by one entry per sync
until pruned), `current_target()` was renamed to `target()`, and the compact
config now takes the witness journal's configuration directly. This is a full
on-disk format change with no migration path at ALPHA stability: existing
compact state must be rebuilt or re-synced. `commit()` is also no longer an
alias for `sync()`: committed state still survives a crash, but reopening may
replay the journal's tail, so callers that want minimal recovery work on reopen
should keep calling `sync()` ([#4032]).

### Non-Blocking Durability

The runtime `Blob` trait gained `start_sync`, which begins persisting pending
data and returns a `Handle<()>` that resolves once the data is durable, without
blocking the caller on the fsync. `Handle` is now a handle to any asynchronous
result, with new `ready`, `from_receiver`, and `from_future` constructors and a
new `Error::Aborted` variant. Aborting a completion handle only stops waiting,
and bytes written after `start_sync` returns are not covered by the returned
handle ([#4078]).

The primitive is threaded through the storage stack: the buffered writers,
segmented journals, and prunable archive expose `start_sync`, the `Archive`
trait gained `start_sync` and `put_start_sync` and the `MultiArchive` trait
`put_multi_start_sync` (with blocking defaults), and the marshal `Certificates`
and `Blocks` traits mirror them ([#4141], [#4145], [#4151]). Later mutations
wait for an in-flight sync, so newer bytes are never folded into an older
durability barrier. A flush failure while starting a sync is reported only
through the returned handle, so every handle must be observed. To let one sync
result serve multiple waiters, `commonware_runtime::Error` is now `Clone` and
its I/O-carrying variants wrap the underlying error in an `Arc`, a breaking
change for code that constructs or destructures those variants directly
([#4141]).

Durability at the runtime boundary is tightened as well. On startup, the tokio
runtime flushes the filesystem containing the storage directory before user code
runs, so bytes a prior process wrote but never fsynced are durable before
recovery reads them. On Linux this is a single `syncfs` call whose failure
aborts startup. On other platforms the flush is best-effort, so the guarantee is
Linux-only ([#3950]). `Storage::remove` now documents read-after-remove
semantics: previously opened handles remain readable until dropped, and
re-opening a removed name creates a new independent blob ([#3966]).

Two persistence APIs were removed. The `Persistable` trait is gone: `commit`,
`sync`, and `destroy` now live directly on `journal::contiguous::Mutable` and
the `DbAny` trait, and remain inherent methods on the concrete types ([#3991]).
`Glob::close` was removed: call `sync_all` and drop the value instead ([#4114]).

### Consensus Latency

Marshal spends far less time blocked on disk. Block-durability fsyncs are
deferred to overlap consensus voting, with certification as the durability
barrier: a validator still casts a finalize vote only after the block is durably
persisted locally, and a real storage failure is fatal ([#4157]).
Finalized-archive syncs on the finalization and repair paths moved off the
mailbox path ([#4241]), a leader's proposal goes out on the wire before marshal
ingests and persists it ([#4245]), and verification starts its parent-block
fetch immediately from the certified consensus context ([#4212]). The leader's
local certification shortcut in simplex is gone: the leader certifies its own
proposal through the automaton like any other validator ([#4157]).

Blocks flow through marshal as shared values, which is the release's main
breaking change for applications ([#4236]). `Update::Block` now carries
`Arc<B>`, ancestry streams and marshal subscriptions yield Arc-wrapped blocks,
and the buffered broadcast mailbox returns Arc-wrapped messages, gains
`broadcast_shared`, and drops `subscribe_prepared`. The codec crate gained
encode-only `Arc<T>` impls, and p2p's wrapped senders gained `send_ref`.
Applications using the standard or coding marshal wrappers need no changes
beyond handling `Arc`, but direct users of the core mailbox should note that
`proposed` now requests a broadcast-and-persist with explicit recipients and a
durability ack, while the old persist-and-await semantics live on in `verified`
([#4245]). External implementors of the marshal `Variant` and `Certificates`
traits and the storage `MultiArchive` trait must add new methods: `Variant`
gains conversion and payload-validation hooks ([#3935], [#4009], [#4236]), while
`Certificates::has` and `MultiArchive::has_at` are presence checks ([#4157],
[#4241]). `Buffer` implementations need only signature updates for Arc-wrapped
blocks.

Two robustness fixes round out the theme. The coding variant validates the
coding configuration embedded in a notarization certificate against the epoch's
participant count before decoding a backfilled block, and finalized backfill
responses now carry the raw application block validated against the
finalization's trusted commitment. This changes the coding variant's backfill
wire format, so all marshal peers in a coding deployment must upgrade together
([#3935]). Separately, a liveness bug was fixed where a floor-anchor block
arriving through a broadcast-buffer subscription notified subscribers but never
resumed ordered application delivery ([#4008]). Block subscriptions are now
documented as making no durability promise.

Simplex coalesces every write-ahead-log append made in a single event-loop
iteration into one fsync, still ahead of any broadcast. One contract change
follows: a verification or certification verdict is durable only at the end of
the iteration that recorded it, so after an unclean shutdown consensus may
request `verify` or `certify` again for the same payload. Automaton
implementations should treat those requests as single-shot per run rather than
per payload lifetime ([#4222]). The batcher submits batch vote verification and
certificate recovery through the configured parallel strategy as spawned jobs,
and certificates are assembled from owned votes via new `from_owned_notarizes`,
`from_owned_nullifies`, and `from_owned_finalizes` constructors ([#4224]). View
pruning also moved off the proposal critical path, so it overlaps proposal
building and verification instead of delaying them ([#4254]).

### Tracing

Simplex gained end-to-end tracing: every consensus view has a root span,
`simplex.voter.view`, and automaton boundaries (propose, verify, certify) run in
child spans so application-side tracing nests under consensus, with epoch and
view attached as numeric fields via the new `TracedExt` helper. `Fetch` now
carries a span from issuance to delivery and `Delivery` pairs each retained
subscriber with its fetch's span, a breaking change for resolver consumers. The
tokio telemetry `Logging` struct was renamed to `Logs`, and when trace export is
not configured the runtime-provided subscriber now disables span callsites, so
logging-only deployments pay no span overhead ([#4034]).

The same span tree threads through the glue crate down to the inner application,
including QMDB operations, storage blob I/O, and lock acquisitions via the new
`TracedAsyncMutex` and `TracedAsyncRwLock` in `commonware-utils` ([#3998]). The
runtime's per-task span mechanism was removed: the `Tracing` trait with
`with_span` and the `Observer` trait, introduced in v2026.5.0, are gone. Custom
glue database wiring must switch to the new `Shared` alias, QMDB span names
moved to dot-separated form, and metered storage gained `storage_syncs` and
`storage_resizes` counters.

### Stateful Application Lifecycle

The stateful wrapper in `commonware-glue` now manages far more of the state-sync
lifecycle. A new probe actor discovers a trustworthy starting floor directly
from peers: it solicits finalizations, verifies each against the certificate
scheme for its epoch, and adopts the highest finalized round once f + 1 distinct
peers have answered with verifiable finalizations (the threshold is sized by the
adopted finalization's epoch committee). Peers that send invalid finalizations
are blocked ([#3917]). The probe is opt-in and runs on its own p2p channel.

Sync progress is durable: the selected floor finalization is persisted in full,
and a restart resumes an interrupted state sync from the persisted floor instead
of panicking when a freshly probed floor lags behind it. The on-disk encoding of
the in-progress sync metadata changed (glue is ALPHA), so a node that crashed
mid-sync on v2026.5.0 cannot resume that sync after upgrading ([#4239]). Fresh
nodes can read the sync targets of a newly initialized database through
`initial_sync_targets`, backed by new `initial_root` helpers in the QMDB
variants ([#4242]).

Retention is automated: setting the new `prune_config` on the wrapper's
configuration prunes both marshal and the QMDB instances on a cadence while
always retaining the finalized blocks that crash reconciliation may need.
Pruning is off unless the field is set, and external `DatabaseSet` implementors
must implement `prune` ([#3965]). Ordered Current databases are now fully
supported for both batching and state sync ([#3898]). `Application::finalized`
has a firmer contract: once the database set is ready, it runs for every
finalized block after that block's state is durable, with at-least-once delivery
across crashes, so implementations must tolerate redelivery ([#3965]). Blocks
consumed while a peer state sync is still running only update the sync target
and are not reported.

### Cryptography

The workspace moved from rand 0.8 to the rand 0.10 ecosystem, and randomness
sourcing is now explicit: runtime contexts implement `TryRng` and
`TryCryptoRng`, operating-system entropy comes from
`commonware_utils::sys_rng()`, and seeded test randomness from the new `TestRng`
type ([#4183], [#4208]). `Transcript` gained in-house `shuffle` and `sample`
operations so protocol values no longer depend on rand's algorithms ([#4183]).
ZODA's row shuffle now derives a different permutation, so ZODA shards are not
interchangeable between v2026.5.0 and v2026.7.0 and must be re-encoded. Other
seeded values that flow through rand's helpers, including deterministic-runtime
simulations, will also generally differ for the same seed.

The certificate layer separated verification from signing: a new
`certificate::Verifier` trait carries the verification surface, `Scheme` extends
it with signing, and `Provider` returns `Scoped` handles that yield the signing
scheme only when the scope permits it. Provider implementations must wrap their
schemes in `Scoped::scheme` or `Scoped::verifier`, and `Provider::all` is
replaced by `Provider::scheme` ([#3942]). `BatchVerifier::new` now takes a
capacity hint, and the ed25519 batch verifier defers per-signature hashing from
`add` to `verify` and runs it under the caller's parallel strategy, retaining
queued payloads in memory until `verify` ([#4159]).

Reed-Solomon coding was vendored and parallelized: the former reed-solomon-simd
dependency now lives in the tree as `commonware_cryptography::reed_solomon`
([#4092]), and decode splits recovery into independent symbol stripes under the
caller's strategy, with a fast path that reveals reconstructed recovery shards
directly instead of re-encoding ([#4091]). sha2 0.11 enables hardware SHA-256 on
aarch64 automatically (the `sha2-asm` feature is gone) ([#4018]),
`LtHash::checksum` hashes its state in a single batched update ([#4039]), and
the Feldman-Desmedt DKG's `Player::dealer_message` now returns a `Verdict`
(valid, skip, or fault) instead of an `Option`, while
`Dealer::receive_player_ack` rejects bad acknowledgement signatures with an
explicit error ([#4135]).

### ZK Circuits and Golden DKG

The cryptography crate's `zk` module gained an arithmetic circuit abstraction:
circuits are written as ordinary Rust over the new `Var` type, and prover and
verifier derive the same circuit from the same code ([#4019]). The module
includes boolean variables, a `Selector` gadget for constant-table lookups, and
converters that lower circuits into the existing Bulletproofs proof system with
chosen witnesses becoming Pedersen-committed values. The conversion binds every
committed value in the verification equation ([#4111]), and the Bulletproofs
prover folds its generator vectors through the configured parallelism strategy
([#4104]).

The Golden DKG's exponent VRF (eVRF) was reimplemented on this abstraction over
a new in-house Banderwagon group, exposed as the `banderwagon` module at ALPHA
stability, removing the arkworks dependency stack from commonware-cryptography
entirely ([#4095]). With windowed fixed-base scalar multiplication sharing
window selectors across bases, the per-receiver circuit shrank from 8,664
multiplication wires to 2,247 ([#4099]). This is a compatibility break: eVRF
public keys, dealings, and proofs from v2026.5.0 do not interoperate with this
release, so all Golden participants must upgrade together, regenerate and
re-exchange eVRF public keys, rebuild setups, and rerun any in-flight rounds.

One breaking change reaches the BETA-stability BLS12-381 surface: decoding a
`Scalar` is now configured through the new `ScalarReadCfg` enum ([#4095]). Calls
to `Scalar::read` or `Scalar::decode` become `read_cfg` or `decode_cfg`, with
`RejectZero` reproducing the old behavior. Encoded bytes are unchanged, and
private-key decoding still rejects zero.

### Indexes, Caching, and Encoding

The in-memory index structures in `commonware-storage` became denser and safer.
Collision chains moved out of every entry into a side table, cutting resident
memory per key for the flat indexes, and the cursor machinery is now entirely
safe code ([#4025]). The partitioned ordered index was reimplemented as sorted
struct-of-arrays per partition, with a spill guard so adversarial key-flooding
degrades gracefully. The same change fixes a routing bug for variable-length
keys shorter than the partition prefix, which in ordered Current QMDB databases
could let a malicious proof provider forge an exclusion proof for a live key
([#4079]). Colliding values are now appended to their run rather than
prepended, making repeated same-key inserts linear instead of quadratic, and
collision iteration order is now documented as implementation-defined rather
than newest-first ([#4252]). The spill guard also covers cursor-driven
insertions during snapshot rebuild ([#4253]). The `Ordered` trait also lost its
`Iterator` associated type in favor of return-position `impl Iterator`, a
breaking change for implementors ([#3874]).

`commonware-utils` gained `cache::Clock`, a fixed-capacity, no_std-compatible
cache with CLOCK second-chance eviction whose hit path takes a shared reference
([#4055]). Bitmap iteration over set bits proceeds a 64-bit word at a time, with
a newly documented contract that the bitmap must not be mutated during iteration
([#4243]). `commonware-codec` added the `DecodeFixed` trait and a `FixedArray`
derive that generates uniform byte-array conversions for fixed-size types
([#3913]).

### Runtime and Networking

The runtime's new `conformance` module (ALPHA, behind the `arbitrary` feature)
provides a `StorageWorkload` trait and a `StorageConformance` wrapper that runs
a workload under a seeded deterministic runtime and commits a digest of the
resulting storage state ([#4216]). Deterministic audit hashing was also made
unambiguous, so auditor state strings and storage audit digests differ from the
previous release and tests that pin those values need re-pinning. No storage or
wire format changed.

The encrypted stream receiver decrypts uniquely-owned frames in place, saving an
allocation and a full-message copy per received message ([#4011]). OpenSSL is
gone from the dependency tree in favor of rustls, so building crates that use
OTLP trace export or the deployer no longer requires a system OpenSSL
installation. Users who wire the runtime's exported tracer into their own
telemetry setup must move to the opentelemetry 0.32 family and
tracing-opentelemetry 0.33 ([#4117]).

### Deployer

Instance types that expose EC2 NVMe instance-store devices are detected during
create and mounted at `/home/ubuntu`, where the deployed binary and its
configuration live (RAID-0 when the type exposes more than one), with no
configuration required ([#3958]). Instance-store volumes are ephemeral, so
manage such deployments strictly through the create, update, and destroy
lifecycle. New optional `storage_iops` and `storage_throughput` fields provision
EBS IOPS and throughput, validated against per-class limits before any AWS
resources are created ([#3927]). A new `availability_zone_group` field launches
instances sharing a group name into a single availability zone ([#3915]), and a
new `attach` subcommand opens an interactive SSH session with the deployment
that owns a public IP ([#3946]).

The observability stack now runs on Docker: Prometheus, Loki, Pyroscope, Tempo,
Grafana, and node exporter on the monitoring instance, and Promtail and node
exporter on binary instances, run as containers supervised by systemd ([#4027]).
Images are cached in S3 and loaded through pre-signed URLs, so instances never
authenticate against a container registry, but the machine running the deployer
CLI must now have Docker 28 or newer installed ([#4027], [#4197]). The
monitoring instance also gains the tracer trace viewer backed by the local Tempo
([#4027], [#4231]) and a provisioned node exporter dashboard ([#3945]).

Two changes require attention when upgrading. The hosts.yaml delivered to every
instance now records the monitoring instance as a public/private address pair,
so binaries that read it should use the private address for telemetry endpoints
([#3946]). The deployer no longer preloads libjemalloc2 into deployed binaries,
so allocator-sensitive workloads should link jemalloc or mimalloc directly
([#4149]).

[#3790]: https://github.com/commonwarexyz/monorepo/pull/3790
[#3809]: https://github.com/commonwarexyz/monorepo/pull/3809
[#3874]: https://github.com/commonwarexyz/monorepo/pull/3874
[#3898]: https://github.com/commonwarexyz/monorepo/pull/3898
[#3904]: https://github.com/commonwarexyz/monorepo/pull/3904
[#3906]: https://github.com/commonwarexyz/monorepo/pull/3906
[#3913]: https://github.com/commonwarexyz/monorepo/pull/3913
[#3915]: https://github.com/commonwarexyz/monorepo/pull/3915
[#3917]: https://github.com/commonwarexyz/monorepo/pull/3917
[#3920]: https://github.com/commonwarexyz/monorepo/pull/3920
[#3927]: https://github.com/commonwarexyz/monorepo/pull/3927
[#3928]: https://github.com/commonwarexyz/monorepo/pull/3928
[#3930]: https://github.com/commonwarexyz/monorepo/pull/3930
[#3932]: https://github.com/commonwarexyz/monorepo/pull/3932
[#3933]: https://github.com/commonwarexyz/monorepo/pull/3933
[#3935]: https://github.com/commonwarexyz/monorepo/pull/3935
[#3936]: https://github.com/commonwarexyz/monorepo/pull/3936
[#3941]: https://github.com/commonwarexyz/monorepo/pull/3941
[#3942]: https://github.com/commonwarexyz/monorepo/pull/3942
[#3943]: https://github.com/commonwarexyz/monorepo/pull/3943
[#3945]: https://github.com/commonwarexyz/monorepo/pull/3945
[#3946]: https://github.com/commonwarexyz/monorepo/pull/3946
[#3950]: https://github.com/commonwarexyz/monorepo/pull/3950
[#3952]: https://github.com/commonwarexyz/monorepo/pull/3952
[#3958]: https://github.com/commonwarexyz/monorepo/pull/3958
[#3965]: https://github.com/commonwarexyz/monorepo/pull/3965
[#3966]: https://github.com/commonwarexyz/monorepo/pull/3966
[#3971]: https://github.com/commonwarexyz/monorepo/pull/3971
[#3983]: https://github.com/commonwarexyz/monorepo/pull/3983
[#3988]: https://github.com/commonwarexyz/monorepo/pull/3988
[#3991]: https://github.com/commonwarexyz/monorepo/pull/3991
[#3998]: https://github.com/commonwarexyz/monorepo/pull/3998
[#4000]: https://github.com/commonwarexyz/monorepo/pull/4000
[#4004]: https://github.com/commonwarexyz/monorepo/pull/4004
[#4008]: https://github.com/commonwarexyz/monorepo/pull/4008
[#4009]: https://github.com/commonwarexyz/monorepo/pull/4009
[#4011]: https://github.com/commonwarexyz/monorepo/pull/4011
[#4015]: https://github.com/commonwarexyz/monorepo/pull/4015
[#4018]: https://github.com/commonwarexyz/monorepo/pull/4018
[#4019]: https://github.com/commonwarexyz/monorepo/pull/4019
[#4022]: https://github.com/commonwarexyz/monorepo/pull/4022
[#4025]: https://github.com/commonwarexyz/monorepo/pull/4025
[#4027]: https://github.com/commonwarexyz/monorepo/pull/4027
[#4031]: https://github.com/commonwarexyz/monorepo/pull/4031
[#4032]: https://github.com/commonwarexyz/monorepo/pull/4032
[#4034]: https://github.com/commonwarexyz/monorepo/pull/4034
[#4039]: https://github.com/commonwarexyz/monorepo/pull/4039
[#4048]: https://github.com/commonwarexyz/monorepo/pull/4048
[#4055]: https://github.com/commonwarexyz/monorepo/pull/4055
[#4060]: https://github.com/commonwarexyz/monorepo/pull/4060
[#4065]: https://github.com/commonwarexyz/monorepo/pull/4065
[#4078]: https://github.com/commonwarexyz/monorepo/pull/4078
[#4079]: https://github.com/commonwarexyz/monorepo/pull/4079
[#4090]: https://github.com/commonwarexyz/monorepo/pull/4090
[#4091]: https://github.com/commonwarexyz/monorepo/pull/4091
[#4092]: https://github.com/commonwarexyz/monorepo/pull/4092
[#4095]: https://github.com/commonwarexyz/monorepo/pull/4095
[#4098]: https://github.com/commonwarexyz/monorepo/pull/4098
[#4099]: https://github.com/commonwarexyz/monorepo/pull/4099
[#4104]: https://github.com/commonwarexyz/monorepo/pull/4104
[#4111]: https://github.com/commonwarexyz/monorepo/pull/4111
[#4114]: https://github.com/commonwarexyz/monorepo/pull/4114
[#4117]: https://github.com/commonwarexyz/monorepo/pull/4117
[#4119]: https://github.com/commonwarexyz/monorepo/pull/4119
[#4130]: https://github.com/commonwarexyz/monorepo/pull/4130
[#4135]: https://github.com/commonwarexyz/monorepo/pull/4135
[#4141]: https://github.com/commonwarexyz/monorepo/pull/4141
[#4144]: https://github.com/commonwarexyz/monorepo/pull/4144
[#4145]: https://github.com/commonwarexyz/monorepo/pull/4145
[#4149]: https://github.com/commonwarexyz/monorepo/pull/4149
[#4151]: https://github.com/commonwarexyz/monorepo/pull/4151
[#4152]: https://github.com/commonwarexyz/monorepo/pull/4152
[#4157]: https://github.com/commonwarexyz/monorepo/pull/4157
[#4159]: https://github.com/commonwarexyz/monorepo/pull/4159
[#4173]: https://github.com/commonwarexyz/monorepo/pull/4173
[#4181]: https://github.com/commonwarexyz/monorepo/pull/4181
[#4183]: https://github.com/commonwarexyz/monorepo/pull/4183
[#4195]: https://github.com/commonwarexyz/monorepo/pull/4195
[#4197]: https://github.com/commonwarexyz/monorepo/pull/4197
[#4201]: https://github.com/commonwarexyz/monorepo/pull/4201
[#4208]: https://github.com/commonwarexyz/monorepo/pull/4208
[#4212]: https://github.com/commonwarexyz/monorepo/pull/4212
[#4216]: https://github.com/commonwarexyz/monorepo/pull/4216
[#4221]: https://github.com/commonwarexyz/monorepo/pull/4221
[#4222]: https://github.com/commonwarexyz/monorepo/pull/4222
[#4223]: https://github.com/commonwarexyz/monorepo/pull/4223
[#4224]: https://github.com/commonwarexyz/monorepo/pull/4224
[#4231]: https://github.com/commonwarexyz/monorepo/pull/4231
[#4236]: https://github.com/commonwarexyz/monorepo/pull/4236
[#4237]: https://github.com/commonwarexyz/monorepo/pull/4237
[#4239]: https://github.com/commonwarexyz/monorepo/pull/4239
[#4240]: https://github.com/commonwarexyz/monorepo/pull/4240
[#4241]: https://github.com/commonwarexyz/monorepo/pull/4241
[#4242]: https://github.com/commonwarexyz/monorepo/pull/4242
[#4243]: https://github.com/commonwarexyz/monorepo/pull/4243
[#4244]: https://github.com/commonwarexyz/monorepo/pull/4244
[#4245]: https://github.com/commonwarexyz/monorepo/pull/4245
[#4252]: https://github.com/commonwarexyz/monorepo/pull/4252
[#4253]: https://github.com/commonwarexyz/monorepo/pull/4253
[#4254]: https://github.com/commonwarexyz/monorepo/pull/4254

## v2026.5.0

### Synchronous Messaging

The new `commonware-actor` crate provides a bounded mailbox abstraction with
caller-defined overflow handling ([#3739]) and is now used by many actor-style
components.

The mailbox has a bounded ready queue and a separate overflow queue. When the
ready queue is full, each message type's `Policy` decides whether to retain,
coalesce, replace, or discard pending work ([#3739], [#3789]). This makes
backpressure behavior an explicit part of each actor's API instead of being
spread across ad hoc channel wrappers.

Users will see this in `p2p`, `resolver` ([#3795], [#3791]), `broadcast`,
`collector`, `simplex` ([#3768]), `marshal`, and the examples ([#3785],
[#3806]). Many public handles that previously returned futures or response
oneshots now synchronously enqueue work and return `Feedback` values ([#3739]):

- `Ok`: accepted within ready capacity.
- `Backoff`: handled through overflow, but the caller is applying pressure.
- `Closed`: the actor is no longer accepting work.

For lossy ingress paths, APIs can return `Unreliable<Feedback>` ([#3849]), where
`Rejected` means the work was not semantically handled and the caller must retry
or treat the submission as failed.

Actor ingress behavior is now uniform, bounded, and inspectable ([#3866],
[#3802]). Application code that previously assumed fire-and-forget sends should
now check whether submission was accepted.

### Runtime Identity and Observability

Runtime context identity now exposes the existing supervision tree more
directly:

- `Supervisor::child("name")` creates a supervised child context and extends the
  metric name prefix ([#3680]).
- `Supervisor::with_attribute("key", value)` attaches Prometheus labels and
  tracing attributes without creating a new metric-name segment ([#3680]).
- `Tracing::with_span()` opts the next spawned task into a tracing span
  ([#3680]).
- `Metrics::register()` returns a registered metric handle, and dropping the
  last handle unregisters the metric ([#3648]).
- Metric label derive macros now resolve through `commonware-runtime`, so
  downstream crates can derive metric labels without depending directly on
  `prometheus-client` ([#3648]).

Earlier versions already supervised task hierarchies, but context cloning and
metric label builders could hide when a new child identity was being created.
Static component names should be modeled with `child()`; dynamic dimensions such
as epoch, round, shard, or peer should be modeled with `with_attribute()`
([#3680]).

The runtime trait surface was also split more clearly ([#3680]):

- `Supervisor` owns task identity.
- `Spawner` builds on supervision and controls task placement.
- `Tracing` controls spans.
- `Metrics` controls metric registration and encoding.
- `Observer` groups tracing and metrics when both are required.

This is a user-visible migration point for code that used `with_label`,
`with_scope`, or relied on context cloning to imply a new child task identity
([#3680], [#3648]).

### Stateful Consensus Glue

The new `commonware-glue` crate provides default constructions that span
multiple primitives. Its first major component is `glue::stateful`, a wrapper
for stateful applications built on consensus and QMDB ([#3381]).

The wrapper owns the common bookkeeping that every stateful consensus
application otherwise has to reimplement:

- Before propose or verify, fork unmerkleized database batches from the parent
  block's pending state, or from committed database state if the parent is
  finalized.
- Cache merkleized speculative state by block digest.
- Apply the winning fork on finalization and prune pending entries from dead
  forks.
- Lazily rebuild missing pending state after restart by walking the block DAG
  through marshal and replaying certified blocks ([#3381], [#3764]).
- Coordinate startup between marshal sync and one-time QMDB state sync ([#3381],
  [#3896]).

The same module includes database-set traits, QMDB resolver actors, sync plans,
and simulation support for multi-validator stateful tests ([#3381]). This gives
application authors a concrete path for combining consensus, marshal, QMDB, and
state sync without hand-wiring all of the lifecycle edges.

### Consensus Startup and Recovery

Marshal startup and recovery became more explicit:

- Marshal can start from a configurable finalized floor instead of always from
  genesis ([#3828], [#3855]). This is the consensus-side counterpart to state
  sync: nodes can retain and serve only the block history needed above the
  floor.
- The `Mailbox` implements block-provider behavior for parent walking and lazy
  recovery, so stateful wrappers can fetch ancestors through the same marshal
  surface ([#3764], [#3835]).
- Backfill and subscription behavior is more explicit around digest-based and
  commitment-based lookup, including local-only wait behavior and peer fetch
  fallbacks ([#3796]).
- Deferred verification now works with the shared marshal core, and the older
  `VerifyingApplication` split has been removed ([#3754]).

Simplex also exposes a clearer startup floor:

- `Floor::Genesis` starts a fresh epoch from the genesis payload ([#3828]).
- `Floor::Finalized` starts from an already-finalized proposal and verifies the
  supplied finalization certificate ([#3828]).

Application-facing Simplex semantics were tightened around startup and recovery.
`propose` may decline work by dropping its response, but `verify` and `certify`
are stable validity decisions rather than backpressure signals ([#3753]). If an
application is waiting for data, those requests should stay pending. Once a
locally proposed payload is notarized, Simplex treats it as certifiable without
calling back into `certify` ([#3543]); `certify` remains the hook for payloads
learned from other validators.

### Subscriber-Aware Fetching

The resolver API is now subscriber-aware ([#3796]). A single peer-visible fetch
key can serve multiple local subscribers, and the resolver retains a fetch while
at least one subscriber is still wanted by the latest `retain` predicate
([#3796], [#3867]).

The `Consumer::deliver` call now receives a `Delivery` containing both the
peer-visible key and the retained subscriber set ([#3796]). This separates peer
validity from local demand: the key validates the response, while subscribers
determine which local waiters should observe it.

The new `resolver::opaque` actor brings the same request lifecycle to
application-provided async fetchers that do not need peer-specific routing
([#3867]). It coalesces duplicate keys, retries transient misses, prunes stale
subscribers, and redelivers accepted responses to subscribers that attached
while validation was still in flight.

Resolver demand is now more composable: duplicate requests can be coalesced
([#3796], [#3867]), late subscribers can attach to in-flight validation
([#3691], [#3867]), and stale subscribers can be pruned without tearing down
unrelated demand for the same key ([#3796]).

### Authenticated Storage and Sync

Merkle bagging policy is now separated from family topology ([#3667],
[#3693]).

QMDB exposes more of its lifecycle in the type system and batch API:

- `any`, `current`, `immutable`, and `keyless` variants gained broader support
  for MMR and MMB families ([#3626], [#3593]).
- Commit operations carry inactivity floors ([#3588], [#3624]). The floor is
  authenticated in the operation log and governs what can be pruned and what
  must be replayed during reconstruction.
- Merkle and QMDB configuration now carries an explicit
  `commonware_parallel::Strategy` ([#3674], [#3751]). Use `Sequential` for
  previous serial behavior, or a parallel strategy such as `Rayon` to
  parallelize batch work.
- Storage journals and QMDB variants gained `read_many` and `get_many` paths
  that reduce repeated storage lookups for callers that need multiple positions,
  locations, or keys ([#3574], [#3637]).
- QMDB metrics were expanded around state, reads, operations, sync, and
  durability behavior ([#3721], [#3663]).
- Lower-level storage indexes moved to retain-style predicates. The public API
  now uses `retain` and `insert_and_retain` ([#3879]), cursor values no longer
  require `Eq` ([#3877]), and colliding values are exposed newest-first
  ([#3760]).

For replay sync, `current` verifies operation batches against the ops root. The
new `OpsRootWitness` links that ops root back to a trusted canonical `current`
root when callers need that authentication ([#3610], [#3717], [#3743]).

Compact is a new authenticated storage mode for applications that need the
latest committed state and future appendability, but do not need to retain or
serve full operation history ([#3650]).

Instead of persisting every historical Merkle node, `merkle::compact` persists
the compact frontier: the committed leaf count and pinned peaks needed to
recover the current root and continue appending after restart ([#3650]). The
compact QMDB variants, `qmdb::immutable::CompactDb` and
`qmdb::keyless::CompactDb`, mirror the normal batch flow (`new_batch ->
merkleize -> apply_batch -> sync`) while intentionally omitting historical
read/proof APIs such as `get`, `proof`, and `bounds` ([#3650]).

Compact nodes can still participate in authenticated state transfer. On every
durable sync, compact QMDB persists a witness for the final commit operation
([#3650], [#3699]). Compact sync uses that witness, the target root, leaf count,
frontier pins, and final commit proof to reconstruct the latest committed
compact state directly ([#3650], [#3892]). It does not replay the full
historical operation log.

Compact sync lets a node join at a proven committed root, materialize only the
append frontier, and continue from there without downloading or storing the
full operation history ([#3650]).

### Runtime I/O Durability

- `Blob::write_at_sync` writes bytes at an offset and durably persists that
  specific write ([#3840]). This is not a global durability barrier for earlier
  unsynced operations.
- The io_uring event loop now parks on a futex when idle and wakes through
  eventfd while blocked in `submit_and_wait` ([#3606]).
- io_uring storage operations are serialized where needed to avoid unsafe
  overlapping filesystem behavior ([#3869]).
- The I/O buffer pool has a lower-overhead freelist ([#3546], [#3767]) and
  exposes system page size and cache-line size helpers ([#3860]).
- Runtime network sinks and streams are poisoned after send/receive errors or
  cancellation of a partially progressed operation ([#3501]). After that point,
  later calls return `Closed` instead of pretending the object is reusable.

### Cryptography Building Blocks

The BLS12-381 DKG module now separates the original Feldman-Desmedt construction
from a new Golden DKG implementation ([#3704], [#3854]):

- `feldman_desmedt` remains the simpler synchronous, two-round construction
  ([#3854]).
- `golden` adds an asynchronous, one-round DKG and resharing protocol with
  public verification and optional resharing from a previous output ([#3704]).

The Golden path introduces an eVRF setup and carries explicit safety
requirements around log agreement, round-number reuse, reshare dealer
membership, and use of the authenticated output quorum ([#3704]).

The new `cryptography::zk` module adds Bulletproof-related infrastructure and a
Pedersen-to-plain proof that links a transparent commitment and a Pedersen
commitment to the same hidden value ([#3704]). These are ALPHA building blocks
for higher level protocols that need proof composition.

Ed25519 internals are now vendored rather than relying directly on the upstream
crate ([#3616]). The vendored implementation keeps ZIP215 semantics, uses
`curve25519-dalek`, removes unneeded dependencies, zeroizes additional signing
material, and lets the batch verifier reuse pre-decompressed verification keys
([#3617]).

The generic `BatchVerifier` API is now strategy-aware, enabling parallel batch
verification where the chosen `commonware-parallel` strategy supports it
([#3749]).

### Encoding, Formatting, and Utilities

- `commonware-formatting` is now a dedicated crate for formatting and parsing
  encoded data, including the hex helpers previously exposed from
  `commonware-utils` and allocation-free hex display wrappers ([#3696]).
- `commonware-codec` gained byte-container specialization hooks so generic
  container implementations can bulk-copy byte-oriented data without abandoning
  generic fallbacks ([#3673]).
- `commonware-utils` includes a Roaring bitmap implementation ([#3687]) and
  channel reservation helpers for reserving bounded-channel capacity while
  retaining ownership of the unsent value ([#3683]).
- `commonware-math` exposes synthetic linear combinations for building symbolic
  group expressions that are later evaluated with an MSM strategy ([#3704]).
- Coding APIs were tightened around canonical Reed-Solomon decoding ([#3758])
  and caller-provided ZODA namespaces ([#3409]).

[#3381]: https://github.com/commonwarexyz/monorepo/pull/3381
[#3409]: https://github.com/commonwarexyz/monorepo/pull/3409
[#3501]: https://github.com/commonwarexyz/monorepo/pull/3501
[#3543]: https://github.com/commonwarexyz/monorepo/pull/3543
[#3546]: https://github.com/commonwarexyz/monorepo/pull/3546
[#3574]: https://github.com/commonwarexyz/monorepo/pull/3574
[#3588]: https://github.com/commonwarexyz/monorepo/pull/3588
[#3593]: https://github.com/commonwarexyz/monorepo/pull/3593
[#3606]: https://github.com/commonwarexyz/monorepo/pull/3606
[#3610]: https://github.com/commonwarexyz/monorepo/pull/3610
[#3616]: https://github.com/commonwarexyz/monorepo/pull/3616
[#3617]: https://github.com/commonwarexyz/monorepo/pull/3617
[#3624]: https://github.com/commonwarexyz/monorepo/pull/3624
[#3626]: https://github.com/commonwarexyz/monorepo/pull/3626
[#3637]: https://github.com/commonwarexyz/monorepo/pull/3637
[#3648]: https://github.com/commonwarexyz/monorepo/pull/3648
[#3650]: https://github.com/commonwarexyz/monorepo/pull/3650
[#3663]: https://github.com/commonwarexyz/monorepo/pull/3663
[#3667]: https://github.com/commonwarexyz/monorepo/pull/3667
[#3673]: https://github.com/commonwarexyz/monorepo/pull/3673
[#3674]: https://github.com/commonwarexyz/monorepo/pull/3674
[#3680]: https://github.com/commonwarexyz/monorepo/pull/3680
[#3683]: https://github.com/commonwarexyz/monorepo/pull/3683
[#3687]: https://github.com/commonwarexyz/monorepo/pull/3687
[#3691]: https://github.com/commonwarexyz/monorepo/pull/3691
[#3693]: https://github.com/commonwarexyz/monorepo/pull/3693
[#3696]: https://github.com/commonwarexyz/monorepo/pull/3696
[#3699]: https://github.com/commonwarexyz/monorepo/pull/3699
[#3704]: https://github.com/commonwarexyz/monorepo/pull/3704
[#3717]: https://github.com/commonwarexyz/monorepo/pull/3717
[#3721]: https://github.com/commonwarexyz/monorepo/pull/3721
[#3739]: https://github.com/commonwarexyz/monorepo/pull/3739
[#3743]: https://github.com/commonwarexyz/monorepo/pull/3743
[#3749]: https://github.com/commonwarexyz/monorepo/pull/3749
[#3751]: https://github.com/commonwarexyz/monorepo/pull/3751
[#3753]: https://github.com/commonwarexyz/monorepo/pull/3753
[#3754]: https://github.com/commonwarexyz/monorepo/pull/3754
[#3758]: https://github.com/commonwarexyz/monorepo/pull/3758
[#3760]: https://github.com/commonwarexyz/monorepo/pull/3760
[#3764]: https://github.com/commonwarexyz/monorepo/pull/3764
[#3767]: https://github.com/commonwarexyz/monorepo/pull/3767
[#3768]: https://github.com/commonwarexyz/monorepo/pull/3768
[#3785]: https://github.com/commonwarexyz/monorepo/pull/3785
[#3789]: https://github.com/commonwarexyz/monorepo/pull/3789
[#3791]: https://github.com/commonwarexyz/monorepo/pull/3791
[#3795]: https://github.com/commonwarexyz/monorepo/pull/3795
[#3796]: https://github.com/commonwarexyz/monorepo/pull/3796
[#3802]: https://github.com/commonwarexyz/monorepo/pull/3802
[#3806]: https://github.com/commonwarexyz/monorepo/pull/3806
[#3828]: https://github.com/commonwarexyz/monorepo/pull/3828
[#3835]: https://github.com/commonwarexyz/monorepo/pull/3835
[#3840]: https://github.com/commonwarexyz/monorepo/pull/3840
[#3849]: https://github.com/commonwarexyz/monorepo/pull/3849
[#3854]: https://github.com/commonwarexyz/monorepo/pull/3854
[#3855]: https://github.com/commonwarexyz/monorepo/pull/3855
[#3860]: https://github.com/commonwarexyz/monorepo/pull/3860
[#3866]: https://github.com/commonwarexyz/monorepo/pull/3866
[#3867]: https://github.com/commonwarexyz/monorepo/pull/3867
[#3869]: https://github.com/commonwarexyz/monorepo/pull/3869
[#3877]: https://github.com/commonwarexyz/monorepo/pull/3877
[#3879]: https://github.com/commonwarexyz/monorepo/pull/3879
[#3892]: https://github.com/commonwarexyz/monorepo/pull/3892
[#3896]: https://github.com/commonwarexyz/monorepo/pull/3896
