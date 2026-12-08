//! Reshare [`Actor`] driving background proactive Vinaigrette resharing, quorum
//! [`ReshareCertificate`] collection, atomic final-block handoff, durable secret
//! management, scheme registration, and epoch [`Fence`] advancement.

use super::mailbox::{EpochInfoResponse, Mailbox, Message, VerifyResponse};
use crate::dkg::{
    ParticipantsProvider,
    fence::Fence,
    network::Directory,
    types::EpochOutcome,
    vinaigrette::{
        Registrar, ReshareBlock, SecretStore,
        ceremony::run_p2p_reshare,
        types::{
            EpochInfo, Payload, ReshareCertificate, SchemeInfo, cpk_hash, reshare_ack_payload,
            validate_dealer_mask, validate_participants_set,
        },
    },
};
use bytes::{BufMut, Bytes};
use commonware_actor::mailbox;
use commonware_codec::{
    Buf, Copying, Decode as _, Encode as _, EncodeSize, Error as CodecError, RangeCfg, Read,
    ReadExt as _, Write,
};
use commonware_consensus::{
    Heightable as _,
    simplex::scheme::vinaigrette::mpc::ROUND_TIMEOUT,
    types::{Epoch, Epocher as _, FixedEpocher, Height},
};
use commonware_cryptography::{
    Signature, Signer, Verifier as _,
    vinaigrette::{MacKeySize, Params, distributed::DistributedKeyShare},
};
use commonware_macros::{select, select_loop};
use commonware_p2p::{
    Blocker, Receiver, Recipients, Sender,
    utils::mux::{MuxHandle, Muxer},
};
use commonware_runtime::{
    Clock, ContextCell, Handle, Metrics, Spawner, Storage, spawn_cell,
    telemetry::metrics::{Counter, Gauge, GaugeExt as _, MetricsExt as _},
};
use commonware_storage::metadata::{self, Metadata};
use commonware_utils::{
    Acknowledgement, Faults, acknowledgement::Exact, channel::mpsc, fixed_bytes, ordered::Set,
    sequence::FixedBytes,
};
use rand_core::CryptoRng;
use std::{
    collections::BTreeMap,
    marker::PhantomData,
    num::{NonZeroU32, NonZeroU64, NonZeroUsize},
    time::Duration,
};
use tracing::{debug, info, warn};

const ACTIVE_EPOCH_KEY: FixedBytes<1> = fixed_bytes!("00");
const READY_CERT_KEY: FixedBytes<1> = fixed_bytes!("01");
const RESHARE_META_SUFFIX: &str = "_vinaigrette_reshare";
const RESHARE_SESSION_TAG: u64 = 0x5649_4E41_0000_0000;
const MAX_RESHARE_ATTEMPTS: usize = 8;
const RESHARE_RETRY_BACKOFF: Duration = Duration::from_millis(500);
const ACK_REGOSSIP_INTERVAL: Duration = Duration::from_millis(500);

/// Mux subchannel stride per epoch: offset `0` is the ack/cert gossip subchannel, and
/// offsets `1..=MAX_RESHARE_ATTEMPTS` are per-attempt MPC subchannels.
#[cfg(test)]
pub(crate) const SUBCHANNELS_PER_EPOCH: u64 = 16;
#[cfg(not(test))]
const SUBCHANNELS_PER_EPOCH: u64 = 16;

/// Wire message exchanged on the per-epoch reshare ack/cert subchannel.
#[cfg_attr(test, derive(Clone, Debug))]
pub(crate) enum AckWire<Sig: Signature> {
    Ack {
        player_idx: u32,
        dealer_mask: Vec<u8>,
        signature: Sig,
    },
    Cert {
        dealer_mask: Vec<u8>,
        certificate: ReshareCertificate<Sig>,
    },
}

impl<Sig: Signature> Write for AckWire<Sig> {
    fn write(&self, writer: &mut impl BufMut) {
        match self {
            Self::Ack {
                player_idx,
                dealer_mask,
                signature,
            } => {
                0u8.write(writer);
                player_idx.write(writer);
                dealer_mask.write(writer);
                signature.write(writer);
            }
            Self::Cert {
                dealer_mask,
                certificate,
            } => {
                1u8.write(writer);
                dealer_mask.write(writer);
                certificate.write(writer);
            }
        }
    }
}

impl<Sig: Signature> EncodeSize for AckWire<Sig> {
    fn encode_size(&self) -> usize {
        match self {
            Self::Ack {
                player_idx,
                dealer_mask,
                signature,
            } => 1 + player_idx.encode_size() + dealer_mask.encode_size() + signature.encode_size(),
            Self::Cert {
                dealer_mask,
                certificate,
            } => 1 + dealer_mask.encode_size() + certificate.encode_size(),
        }
    }
}

impl<Sig: Signature> Read for AckWire<Sig> {
    type Cfg = NonZeroU32;

    fn read_cfg(reader: &mut impl Buf, max: &Self::Cfg) -> Result<Self, CodecError> {
        let mask_cfg = (RangeCfg::new(0..=(max.get() as usize).div_ceil(8)), ());
        match u8::read(reader)? {
            0 => Ok(Self::Ack {
                player_idx: u32::read(reader)?,
                dealer_mask: Vec::<u8>::read_cfg(reader, &mask_cfg)?,
                signature: Sig::read(reader)?,
            }),
            1 => Ok(Self::Cert {
                dealer_mask: Vec::<u8>::read_cfg(reader, &mask_cfg)?,
                certificate: ReshareCertificate::read_cfg(reader, max)?,
            }),
            tag => Err(CodecError::InvalidEnum(tag)),
        }
    }
}

/// Internal event delivered from an epoch's background ceremony worker to [`Actor`].
enum CeremonyEvent<P: Params, Sig: Signature> {
    /// Local player completed proactive resharing; actor must durably save pending share
    /// before acking the player worker to sign and broadcast its `ReshareAck`.
    PendingShare {
        next_epoch: Epoch,
        dealer_mask: Vec<u8>,
        share: Box<DistributedKeyShare<P>>,
        saved: commonware_utils::channel::oneshot::Sender<()>,
    },
    /// A valid quorum [`ReshareCertificate`] was assembled or received for `next_epoch`.
    CertificateReady {
        next_epoch: Epoch,
        dealer_mask: Vec<u8>,
        certificate: ReshareCertificate<Sig>,
    },
}

#[derive(Clone)]
struct ReadyCertificate<Sig: Signature> {
    next_epoch: Epoch,
    dealer_mask: Vec<u8>,
    certificate: ReshareCertificate<Sig>,
}

impl<Sig: Signature> Write for ReadyCertificate<Sig> {
    fn write(&self, writer: &mut impl BufMut) {
        self.next_epoch.write(writer);
        self.dealer_mask.write(writer);
        self.certificate.write(writer);
    }
}

impl<Sig: Signature> EncodeSize for ReadyCertificate<Sig> {
    fn encode_size(&self) -> usize {
        self.next_epoch.encode_size()
            + self.dealer_mask.encode_size()
            + self.certificate.encode_size()
    }
}

impl<Sig: Signature> Read for ReadyCertificate<Sig> {
    type Cfg = NonZeroU32;

    fn read_cfg(reader: &mut impl Buf, max: &Self::Cfg) -> Result<Self, CodecError> {
        let mask_cfg = (RangeCfg::new(0..=(max.get() as usize).div_ceil(8)), ());
        Ok(Self {
            next_epoch: Epoch::read(reader)?,
            dealer_mask: Vec::<u8>::read_cfg(reader, &mask_cfg)?,
            certificate: ReshareCertificate::read_cfg(reader, max)?,
        })
    }
}

struct ActiveCeremony {
    handle: Handle<()>,
}

impl Drop for ActiveCeremony {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

struct ReshareMetrics {
    active_epoch: Gauge,
    ceremonies_succeeded_total: Counter,
    ceremonies_failed_total: Counter,
    epoch_transitions_total: Counter,
}

impl ReshareMetrics {
    fn new<E: Metrics>(context: &E) -> Self {
        Self {
            active_epoch: context.gauge("active_epoch", "currently active Vinaigrette epoch"),
            ceremonies_succeeded_total: context.counter(
                "ceremonies_succeeded_total",
                "total Vinaigrette proactive reshare quorum certificates collected",
            ),
            ceremonies_failed_total: context.counter(
                "ceremonies_failed_total",
                "total Vinaigrette epochs finalized with EpochOutcome::Failure",
            ),
            epoch_transitions_total: context.counter(
                "epoch_transitions_total",
                "total Vinaigrette epoch transitions finalized",
            ),
        }
    }
}

/// Bounded per-epoch acknowledgement/certificate tracker.
///
/// Enforces at most one `dealer_mask` per new-committee `player_idx` so a Byzantine player
/// cannot flood distinct masks to cause unbounded memory growth (`acks_by_mask.len() <=
/// players.len()`). Any equivocating second `dealer_mask` from the same player is blocked.
struct AckTracker<C, F, S, Blk, P>
where
    C: Signer,
    F: Faults + 'static,
    S: Sender<PublicKey = C::PublicKey>,
    Blk: Blocker<PublicKey = C::PublicKey>,
    P: Params,
{
    next_epoch: Epoch,
    old_len: usize,
    players: Set<C::PublicKey>,
    cpk_digest: [u8; 32],
    namespace: Vec<u8>,
    max_participants: NonZeroU32,
    quorum: usize,
    all_recipients: Vec<C::PublicKey>,
    acked_mask_by_player: BTreeMap<u32, Vec<u8>>,
    acks_by_mask: BTreeMap<Vec<u8>, BTreeMap<u32, C::Signature>>,
    local_ack_wire: Option<Bytes>,
    cert_wire: Option<Bytes>,
    ack_tx: S,
    blocker: Blk,
    event_tx: mpsc::UnboundedSender<CeremonyEvent<P, C::Signature>>,
    _marker: PhantomData<fn() -> F>,
}

impl<C, F, S, Blk, P> AckTracker<C, F, S, Blk, P>
where
    C: Signer,
    F: Faults + 'static,
    S: Sender<PublicKey = C::PublicKey>,
    Blk: Blocker<PublicKey = C::PublicKey>,
    P: Params,
{
    const fn has_cert(&self) -> bool {
        self.cert_wire.is_some()
    }

    fn seed_ready_cert(&mut self, ready: &ReadyCertificate<C::Signature>) {
        let wire = AckWire::Cert {
            dealer_mask: ready.dealer_mask.clone(),
            certificate: ready.certificate.clone(),
        };
        self.cert_wire = Some(wire.encode());
    }

    fn regossip(&mut self) {
        if let Some(buf) = self.cert_wire.as_ref().or(self.local_ack_wire.as_ref()) {
            let _ = self.ack_tx.send(
                Recipients::Some(self.all_recipients.clone()),
                buf.clone(),
                true,
            );
        }
    }

    fn handle_wire(&mut self, from: &C::PublicKey, bytes: &[u8]) {
        let Ok(msg) = AckWire::<C::Signature>::decode_cfg(Copying(bytes), &self.max_participants)
        else {
            return;
        };
        match msg {
            AckWire::Ack {
                player_idx,
                dealer_mask,
                signature,
            } => {
                let Some(expected_pk) = self.players.get(player_idx as usize) else {
                    return;
                };
                if expected_pk != from || !validate_dealer_mask::<F>(self.old_len, &dealer_mask) {
                    return;
                }
                let payload = reshare_ack_payload(
                    &self.namespace,
                    self.next_epoch,
                    &self.cpk_digest,
                    &self.players,
                    &dealer_mask,
                );
                if !expected_pk.verify(&self.namespace, &payload, &signature) {
                    return;
                }
                if let Some(prev_mask) = self.acked_mask_by_player.get(&player_idx) {
                    if prev_mask != &dealer_mask {
                        commonware_p2p::block!(
                            self.blocker,
                            from.clone(),
                            "equivocating vinaigrette reshare ack dealer_mask"
                        );
                    }
                    return;
                }
                self.acked_mask_by_player
                    .insert(player_idx, dealer_mask.clone());
                self.record_verified_ack(player_idx, dealer_mask, signature);
            }
            AckWire::Cert {
                dealer_mask,
                certificate,
            } => {
                if self.has_cert() || !validate_dealer_mask::<F>(self.old_len, &dealer_mask) {
                    return;
                }
                if !certificate.verify::<C::PublicKey, F>(
                    &self.namespace,
                    self.next_epoch,
                    &self.cpk_digest,
                    &self.players,
                    &dealer_mask,
                ) {
                    return;
                }
                debug!(
                    next_epoch = %self.next_epoch,
                    "received valid quorum ReshareCertificate from peer"
                );
                let wire = AckWire::Cert {
                    dealer_mask: dealer_mask.clone(),
                    certificate: certificate.clone(),
                };
                let encoded = wire.encode();
                self.cert_wire = Some(encoded.clone());
                let _ =
                    self.ack_tx
                        .send(Recipients::Some(self.all_recipients.clone()), encoded, true);
                let _ = self.event_tx.send(CeremonyEvent::CertificateReady {
                    next_epoch: self.next_epoch,
                    dealer_mask,
                    certificate,
                });
            }
        }
    }

    fn record_local_ack(&mut self, player_idx: u32, dealer_mask: Vec<u8>, signature: C::Signature) {
        if self.acked_mask_by_player.contains_key(&player_idx) {
            return;
        }
        let wire = AckWire::Ack {
            player_idx,
            dealer_mask: dealer_mask.clone(),
            signature: signature.clone(),
        };
        let encoded = wire.encode();
        self.local_ack_wire = Some(encoded.clone());
        let _ = self
            .ack_tx
            .send(Recipients::Some(self.all_recipients.clone()), encoded, true);
        self.acked_mask_by_player
            .insert(player_idx, dealer_mask.clone());
        self.record_verified_ack(player_idx, dealer_mask, signature);
    }

    fn record_verified_ack(
        &mut self,
        player_idx: u32,
        dealer_mask: Vec<u8>,
        signature: C::Signature,
    ) {
        if self.has_cert() {
            return;
        }
        let entry = self.acks_by_mask.entry(dealer_mask.clone()).or_default();
        entry.insert(player_idx, signature);
        if entry.len() >= self.quorum {
            let sigs: Vec<(u32, C::Signature)> =
                entry.iter().map(|(&idx, sig)| (idx, sig.clone())).collect();
            if let Some(certificate) = ReshareCertificate::new(sigs) {
                let wire = AckWire::Cert {
                    dealer_mask: dealer_mask.clone(),
                    certificate: certificate.clone(),
                };
                let encoded = wire.encode();
                self.cert_wire = Some(encoded.clone());
                let _ =
                    self.ack_tx
                        .send(Recipients::Some(self.all_recipients.clone()), encoded, true);
                let _ = self.event_tx.send(CeremonyEvent::CertificateReady {
                    next_epoch: self.next_epoch,
                    dealer_mask,
                    certificate,
                });
            }
        }
    }
}

/// Configuration for the Vinaigrette reshare [`Actor`].
pub struct Config<C, PP, SS, Reg, B>
where
    C: Signer,
    PP: ParticipantsProvider<PublicKey = C::PublicKey>,
    SS: SecretStore,
    Reg: Registrar<Params = SS::Params, PublicKey = C::PublicKey>,
    B: Blocker<PublicKey = C::PublicKey>,
{
    /// Local validator's identity signer used to authenticate `ReshareAck` messages.
    pub signer: C,
    /// Constant Classic UOV compact public key (`P::CPK_BYTES`) for this chain.
    pub cpk: Vec<u8>,
    /// Domain-separation namespace for `ReshareCertificate` signatures.
    pub namespace: Vec<u8>,
    /// Initial [`EpochInfo`] (Epoch 0 genesis, or `state_sync::Plan::startup_info(genesis)`
    /// when coordinating state-synced startup with [`super::super::orchestrator::EngineActor`]).
    pub initial_info: EpochInfo<C::PublicKey, C::Signature, PP::Directory>,
    /// External committee and transport-directory provider for future epochs.
    pub participants_provider: PP,
    /// Durable secret store holding per-epoch active and pending Vinaigrette key shares.
    pub secret_store: SS,
    /// Scheme registrar called before marking each epoch ready on `fence`.
    pub registrar: Reg,
    /// Epoch readiness fence consumed by the consensus orchestrator.
    pub fence: Fence,
    /// P2P blocker notified when a peer behaves maliciously during proactive resharing.
    pub blocker: B,
    /// Number of blocks per epoch (must match [`super::Application`] and the orchestrator).
    pub blocks_per_epoch: NonZeroU64,
    /// Upper bound on committee size accepted by codecs and participant providers.
    pub max_participants: NonZeroU32,
    /// Per-verifier Carter-Wegman MAC key size for newly generated epoch shares.
    pub mac_key_size: MacKeySize,
    /// Mailbox buffer capacity.
    pub mailbox_size: NonZeroUsize,
    /// Stable storage partition prefix for durable reshare actor metadata.
    pub partition_prefix: String,
}

/// Continuous proactive resharing actor for Classic UOV Vinaigrette.
///
/// Parameterized over `F: Faults` (e.g. `N3f1` or `N5f1`) defining committee quorum and
/// resharing fault bounds.
pub struct Actor<E, B, C, F, PP, SS, Reg, Blk, A = Exact>
where
    E: Clock + CryptoRng + Metrics + Spawner + Storage,
    B: ReshareBlock<PublicKey = C::PublicKey, Signature = C::Signature, Directory = PP::Directory>,
    C: Signer,
    F: Faults + 'static,
    PP: ParticipantsProvider<PublicKey = C::PublicKey>,
    SS: SecretStore,
    Reg: Registrar<Params = SS::Params, PublicKey = C::PublicKey>,
    Blk: Blocker<PublicKey = C::PublicKey>,
    A: Acknowledgement,
{
    context: ContextCell<E>,
    mailbox: mailbox::Receiver<Message<B, C, A>>,
    signer: C,
    cpk: Vec<u8>,
    cpk_digest: [u8; 32],
    namespace: Vec<u8>,
    initial_info: EpochInfo<C::PublicKey, C::Signature, PP::Directory>,
    participants_provider: PP,
    secret_store: SS,
    registrar: Reg,
    fence: Fence,
    blocker: Blk,
    epocher: FixedEpocher,
    max_participants: NonZeroU32,
    mac_key_size: MacKeySize,
    partition_prefix: String,
    metrics: ReshareMetrics,
    _marker: PhantomData<fn() -> F>,
}

impl<E, B, C, F, PP, SS, Reg, Blk, A> Actor<E, B, C, F, PP, SS, Reg, Blk, A>
where
    E: Clock + CryptoRng + Metrics + Spawner + Storage,
    B: ReshareBlock<PublicKey = C::PublicKey, Signature = C::Signature, Directory = PP::Directory>,
    C: Signer,
    F: Faults + 'static,
    PP: ParticipantsProvider<PublicKey = C::PublicKey>,
    SS: SecretStore,
    Reg: Registrar<Params = SS::Params, PublicKey = C::PublicKey>,
    Blk: Blocker<PublicKey = C::PublicKey>,
    A: Acknowledgement,
{
    /// Creates a new Vinaigrette reshare actor and its [`Mailbox`].
    pub fn new(context: E, cfg: Config<C, PP, SS, Reg, Blk>) -> (Self, Mailbox<B, C, A>) {
        assert_eq!(
            cfg.cpk.len(),
            <SS::Params as Params>::CPK_BYTES,
            "cpk length must match P::CPK_BYTES"
        );
        let cpk_digest = cpk_hash(&cfg.cpk);
        assert_eq!(
            cfg.initial_info.cpk_hash, cpk_digest,
            "initial_info.cpk_hash must match cpk"
        );
        let metrics = ReshareMetrics::new(&context);
        let (sender, receiver) = mailbox::new(context.child("mailbox"), cfg.mailbox_size);
        (
            Self {
                context: ContextCell::new(context),
                mailbox: receiver,
                signer: cfg.signer,
                cpk: cfg.cpk,
                cpk_digest,
                namespace: cfg.namespace,
                initial_info: cfg.initial_info,
                participants_provider: cfg.participants_provider,
                secret_store: cfg.secret_store,
                registrar: cfg.registrar,
                fence: cfg.fence,
                blocker: cfg.blocker,
                epocher: FixedEpocher::new(cfg.blocks_per_epoch),
                max_participants: cfg.max_participants,
                mac_key_size: cfg.mac_key_size,
                partition_prefix: cfg.partition_prefix,
                metrics,
                _marker: PhantomData,
            },
            Mailbox::new(sender),
        )
    }

    /// Starts the reshare actor over one P2P `(Sender, Receiver)` channel (internally
    /// multiplexed by epoch subchannels).
    pub fn start<S, R>(mut self, network: (S, R)) -> Handle<()>
    where
        S: Sender<PublicKey = C::PublicKey>,
        R: Receiver<PublicKey = C::PublicKey>,
    {
        spawn_cell!(self.context, self.run(network))
    }

    async fn run<S, R>(mut self, network: (S, R))
    where
        S: Sender<PublicKey = C::PublicKey>,
        R: Receiver<PublicKey = C::PublicKey>,
    {
        let partition = format!("{}{RESHARE_META_SUFFIX}", self.partition_prefix);
        let mut meta: Metadata<E, FixedBytes<1>, Vec<u8>> = Metadata::init(
            self.context.child("reshare_meta"),
            metadata::Config {
                partition,
                codec_config: ((..).into(), ()),
            },
        )
        .await
        .expect("failed to initialize vinaigrette reshare metadata");

        let mut active_info: EpochInfo<C::PublicKey, C::Signature, PP::Directory> =
            match meta.get(&ACTIVE_EPOCH_KEY) {
                Some(bytes) => {
                    let persisted =
                        EpochInfo::decode_cfg(Copying(bytes.as_slice()), &self.max_participants)
                            .expect("failed to decode persisted vinaigrette EpochInfo");
                    if self.initial_info.epoch > persisted.epoch {
                        // Caller supplied newer state-sync material.
                        let info = self.initial_info.clone();
                        meta.remove(&READY_CERT_KEY);
                        meta.put(ACTIVE_EPOCH_KEY, info.encode().to_vec());
                        meta = meta
                            .sync()
                            .await
                            .expect("failed to sync vinaigrette reshare meta");
                        info
                    } else {
                        persisted
                    }
                }
                None => {
                    let info = self.initial_info.clone();
                    meta.put(ACTIVE_EPOCH_KEY, info.encode().to_vec());
                    meta = meta
                        .sync()
                        .await
                        .expect("failed to sync vinaigrette reshare meta");
                    info
                }
            };

        assert_eq!(
            active_info.cpk_hash, self.cpk_digest,
            "persisted EpochInfo cpk_hash does not match configured cpk"
        );

        // Reload any durably persisted quorum ReshareCertificate for active_info.epoch.next()
        // so a mid-epoch restart never loses a collected certificate or proposes spurious Failure.
        let mut ready_cert: Option<ReadyCertificate<C::Signature>> =
            meta.get(&READY_CERT_KEY).and_then(|bytes| {
                let rc = ReadyCertificate::<C::Signature>::decode_cfg(
                    Copying(bytes.as_slice()),
                    &self.max_participants,
                )
                .ok()?;
                let expected_next = active_info.epoch.next();
                if rc.next_epoch == expected_next
                    && validate_dealer_mask::<F>(active_info.participants.len(), &rc.dealer_mask)
                    && rc.certificate.verify::<C::PublicKey, F>(
                        &self.namespace,
                        expected_next,
                        &self.cpk_digest,
                        &active_info.players,
                        &rc.dealer_mask,
                    )
                {
                    Some(rc)
                } else {
                    None
                }
            });

        // Register startup epoch scheme and open the fence before launching background work.
        let my_pk = self.signer.public_key();
        let mut active_share = self.secret_store.get_active_share(active_info.epoch).await;
        let startup_scheme = SchemeInfo::new(
            &my_pk,
            active_info.participants.clone(),
            self.cpk.clone(),
            active_share.clone(),
        );
        self.registrar
            .register(active_info.epoch, startup_scheme)
            .await;
        self.fence.mark(active_info.epoch);
        let _ = self.metrics.active_epoch.try_set(active_info.epoch.get());
        info!(
            epoch = %active_info.epoch,
            has_share = active_share.is_some(),
            has_persisted_cert = ready_cert.is_some(),
            "vinaigrette reshare actor started"
        );

        let (net_tx, net_rx) = network;
        let (muxer, mut mux_handle) =
            Muxer::new(self.context.child("reshare_muxer"), net_tx, net_rx);
        let _muxer_handle = muxer.start();

        let (event_tx, mut event_rx) =
            mpsc::unbounded_channel::<CeremonyEvent<SS::Params, C::Signature>>();
        let mut active_ceremony: Option<ActiveCeremony> = self
            .spawn_epoch_ceremony(
                &mut mux_handle,
                &active_info,
                active_share.clone(),
                ready_cert.clone(),
                event_tx.clone(),
            )
            .await;

        select_loop! {
            self.context,
            on_stopped => {},
            event = event_rx.recv() => {
                let Some(event) = event else { continue; };
                match event {
                    CeremonyEvent::PendingShare { next_epoch, dealer_mask, share, saved } => {
                        if next_epoch == active_info.epoch.next() {
                            self.secret_store
                                .put_pending_share(next_epoch, dealer_mask, *share)
                                .await;
                        }
                        let _ = saved.send(());
                    }
                    CeremonyEvent::CertificateReady { next_epoch, dealer_mask, certificate } => {
                        if next_epoch == active_info.epoch.next() && ready_cert.is_none() {
                            info!(%next_epoch, sigs = certificate.signatures().len(), "collected quorum ReshareCertificate");
                            let rc = ReadyCertificate {
                                next_epoch,
                                dealer_mask,
                                certificate,
                            };
                            meta.put(READY_CERT_KEY, rc.encode().to_vec());
                            meta = meta
                                .sync()
                                .await
                                .expect("failed to persist vinaigrette ready ReshareCertificate");
                            self.metrics.ceremonies_succeeded_total.inc();
                            ready_cert = Some(rc);
                        }
                    }
                }
            },
            msg = self.mailbox.recv() => {
                let Some(msg) = msg else { break; };
                match msg {
                    Message::EpochInfo { span, height, ancestry: _, response } => {
                        let _guard = span.enter();
                        let reply = self
                            .build_next_epoch_info(height, &active_info, ready_cert.as_ref())
                            .await;
                        let _ = response.send(reply);
                    }
                    Message::VerifyEpochInfo { span, height, payload, response } => {
                        let _guard = span.enter();
                        let reply = self
                            .verify_next_epoch_info(height, payload, &active_info, ready_cert.as_ref())
                            .await;
                        let _ = response.send(reply);
                    }
                    Message::Finalized { span, block, response } => {
                        let _guard = span.enter();
                        let height = block.height();
                        let last = self
                            .epocher
                            .last(active_info.epoch)
                            .expect("active epoch must be covered by epocher");
                        if height < last {
                            response.acknowledge();
                            continue;
                        }
                        assert!(
                            height == last,
                            "finalized block {height} skipped final block {last} of epoch {}",
                            active_info.epoch
                        );
                        let next_info = match block.inner().payload() {
                            Some(Payload::EpochInfo(info)) => info,
                            None => panic!("final block {height} missing vinaigrette EpochInfo"),
                        };
                        let expected_next = active_info.epoch.next();
                        assert_eq!(
                            next_info.epoch,
                            expected_next,
                            "final block EpochInfo epoch mismatch"
                        );
                        assert_eq!(
                            next_info.cpk_hash,
                            self.cpk_digest,
                            "final block EpochInfo cpk_hash mismatch"
                        );

                        // Stop the completed epoch's background ceremony before switching epochs.
                        drop(active_ceremony.take());
                        ready_cert = None;

                        // Atomically promote pending share on Success or carry forward on Failure.
                        let next_share = match next_info.outcome {
                            EpochOutcome::Success => {
                                if next_info.participants.position(&my_pk).is_some() {
                                    let pending = self
                                        .secret_store
                                        .get_pending_share(expected_next, &next_info.dealer_mask)
                                        .await;
                                    if let Some(ref s) = pending {
                                        self.secret_store
                                            .put_active_share(expected_next, s.clone())
                                            .await;
                                    }
                                    pending
                                } else {
                                    None
                                }
                            }
                            EpochOutcome::Failure => {
                                self.metrics.ceremonies_failed_total.inc();
                                if let Some(ref prev) = active_share {
                                    self.secret_store
                                        .put_active_share(expected_next, prev.clone())
                                        .await;
                                }
                                active_share.clone()
                            }
                        };

                        // Persist the new epoch artifact durably and clear prior READY_CERT_KEY
                        // before registering and acking.
                        meta.remove(&READY_CERT_KEY);
                        meta.put(ACTIVE_EPOCH_KEY, next_info.encode().to_vec());
                        meta = meta
                            .sync()
                            .await
                            .expect("failed to sync next vinaigrette EpochInfo");

                        let scheme_info = SchemeInfo::new(
                            &my_pk,
                            next_info.participants.clone(),
                            self.cpk.clone(),
                            next_share.clone(),
                        );
                        self.registrar.register(expected_next, scheme_info).await;
                        self.fence.mark(expected_next);
                        let _ = self.metrics.active_epoch.try_set(expected_next.get());
                        self.metrics.epoch_transitions_total.inc();
                        response.acknowledge();

                        if let Some(prune_floor) = active_info.epoch.previous() {
                            self.secret_store.prune(prune_floor).await;
                        }

                        active_info = next_info;
                        active_share = next_share;
                        info!(
                            epoch = %active_info.epoch,
                            outcome = ?active_info.outcome,
                            has_share = active_share.is_some(),
                            "advanced vinaigrette reshare actor to next epoch"
                        );
                        active_ceremony = self
                            .spawn_epoch_ceremony(
                                &mut mux_handle,
                                &active_info,
                                active_share.clone(),
                                None,
                                event_tx.clone(),
                            )
                            .await;
                    }
                }
            },
        }

        drop(active_ceremony.take());
    }

    async fn build_next_epoch_info(
        &mut self,
        height: Height,
        active: &EpochInfo<C::PublicKey, C::Signature, PP::Directory>,
        ready: Option<&ReadyCertificate<C::Signature>>,
    ) -> EpochInfoResponse<C, PP::Directory> {
        let Some(last) = self.epocher.last(active.epoch) else {
            return EpochInfoResponse::Unavailable;
        };
        if height != last {
            return EpochInfoResponse::Unavailable;
        }
        let next_epoch = active.epoch.next();
        let lookahead_epoch = next_epoch.next();
        let next_players = self
            .participants_provider
            .participants(lookahead_epoch)
            .await;
        validate_participants_set(&next_players, self.max_participants);

        let (outcome, participants, dealer_mask, certificate) = match ready {
            Some(rc) if rc.next_epoch == next_epoch => (
                EpochOutcome::Success,
                active.players.clone(),
                rc.dealer_mask.clone(),
                Some(rc.certificate.clone()),
            ),
            _ => (
                EpochOutcome::Failure,
                active.participants.clone(),
                Vec::new(),
                None,
            ),
        };
        let players = active.next_players.clone();
        let all_peers = Set::from_iter_dedup(
            participants
                .iter()
                .chain(players.iter())
                .chain(next_players.iter())
                .cloned(),
        );
        let directory = self
            .participants_provider
            .directory(next_epoch, all_peers.clone())
            .await;
        assert!(
            directory.matches(&all_peers),
            "ParticipantsProvider::directory must match the exact peer union"
        );
        let info = EpochInfo {
            outcome,
            epoch: next_epoch,
            cpk_hash: self.cpk_digest,
            participants,
            players,
            next_players,
            dealer_mask,
            certificate,
            directory,
        };
        EpochInfoResponse::Available(Some(Payload::EpochInfo(info)))
    }

    async fn verify_next_epoch_info(
        &mut self,
        height: Height,
        payload: Option<Payload<C::PublicKey, C::Signature, PP::Directory>>,
        active: &EpochInfo<C::PublicKey, C::Signature, PP::Directory>,
        ready: Option<&ReadyCertificate<C::Signature>>,
    ) -> VerifyResponse {
        let Some(last) = self.epocher.last(active.epoch) else {
            return VerifyResponse::Unavailable;
        };
        if height != last {
            return VerifyResponse::Unavailable;
        }
        let Some(Payload::EpochInfo(candidate)) = payload else {
            return VerifyResponse::Invalid;
        };
        let next_epoch = active.epoch.next();
        if candidate.epoch != next_epoch
            || candidate.cpk_hash != self.cpk_digest
            || candidate.players != active.next_players
        {
            return VerifyResponse::Invalid;
        }
        let expected_next_players = self
            .participants_provider
            .participants(next_epoch.next())
            .await;
        if candidate.next_players != expected_next_players {
            return VerifyResponse::Invalid;
        }
        let all_peers = candidate.all_peers();
        let expected_directory = self
            .participants_provider
            .directory(next_epoch, all_peers.clone())
            .await;
        if !candidate.directory.matches(&all_peers) || candidate.directory != expected_directory {
            return VerifyResponse::Invalid;
        }

        match candidate.outcome {
            EpochOutcome::Success => {
                if candidate.participants != active.players {
                    return VerifyResponse::Invalid;
                }
                if !validate_dealer_mask::<F>(active.participants.len(), &candidate.dealer_mask) {
                    return VerifyResponse::Invalid;
                }
                let Some(cert) = &candidate.certificate else {
                    return VerifyResponse::Invalid;
                };
                if !cert.verify::<C::PublicKey, F>(
                    &self.namespace,
                    next_epoch,
                    &self.cpk_digest,
                    &active.players,
                    &candidate.dealer_mask,
                ) {
                    return VerifyResponse::Invalid;
                }
                VerifyResponse::Valid
            }
            EpochOutcome::Failure => {
                if candidate.participants != active.participants
                    || !candidate.dealer_mask.is_empty()
                    || candidate.certificate.is_some()
                {
                    return VerifyResponse::Invalid;
                }
                // If we already hold a valid quorum certificate for the completed reshare,
                // reject a spurious Failure proposal so the next honest leader commits Success.
                if ready.is_some_and(|rc| rc.next_epoch == next_epoch) {
                    return VerifyResponse::Invalid;
                }
                VerifyResponse::Valid
            }
        }
    }

    async fn spawn_epoch_ceremony<S>(
        &mut self,
        mux: &mut MuxHandle<S>,
        active: &EpochInfo<C::PublicKey, C::Signature, PP::Directory>,
        old_share: Option<DistributedKeyShare<SS::Params>>,
        persisted_cert: Option<ReadyCertificate<C::Signature>>,
        event_tx: mpsc::UnboundedSender<CeremonyEvent<SS::Params, C::Signature>>,
    ) -> Option<ActiveCeremony>
    where
        S: Sender<PublicKey = C::PublicKey>,
    {
        let my_pk = self.signer.public_key();
        let is_old = active.participants.position(&my_pk).is_some();
        let my_new_pos = active.players.position(&my_pk);
        if !is_old && my_new_pos.is_none() {
            return None;
        }
        let base_subchannel = active.epoch.get().saturating_mul(SUBCHANNELS_PER_EPOCH);
        let Ok((ack_tx, mut ack_rx)) = mux.register(base_subchannel).await else {
            return None;
        };
        // Pre-register every attempt subchannel for this epoch before spawning so messages
        // from slightly-ahead peers on any attempt are buffered instead of dropped by Muxer.
        let mut attempt_channels = Vec::with_capacity(MAX_RESHARE_ATTEMPTS);
        for attempt in 0..MAX_RESHARE_ATTEMPTS {
            let sub = base_subchannel.saturating_add(1 + attempt as u64);
            let Ok(pair) = mux.register(sub).await else {
                return None;
            };
            attempt_channels.push(pair);
        }

        let all_participants = Set::from_iter_dedup(
            active
                .participants
                .iter()
                .chain(active.players.iter())
                .cloned(),
        );
        let old_indices: Vec<usize> = active
            .participants
            .iter()
            .map(|pk| all_participants.position(pk).expect("old member in union"))
            .collect();
        let new_indices: Vec<usize> = active
            .players
            .iter()
            .map(|pk| all_participants.position(pk).expect("new member in union"))
            .collect();
        let my_global_idx = all_participants.position(&my_pk).expect("self in union");
        let epoch_u64 = active.epoch.get();
        let next_epoch = active.epoch.next();
        let old_len = active.participants.len();
        let players = active.players.clone();
        let all_recipients: Vec<C::PublicKey> = all_participants.iter().cloned().collect();
        let cpk = self.cpk.clone();
        let cpk_digest = self.cpk_digest;
        let namespace = self.namespace.clone();
        let signer = self.signer.clone();
        let blocker = self.blocker.clone();
        let mac_key_size = self.mac_key_size;
        let max_participants = self.max_participants;
        let quorum = F::quorum(players.len()) as usize;

        let ctx = self
            .context
            .child("epoch_ceremony")
            .with_attribute("epoch", active.epoch);
        let handle = ctx.spawn(move |worker_ctx| async move {
            let mut tracker = AckTracker::<C, F, _, _, SS::Params> {
                next_epoch,
                old_len,
                players: players.clone(),
                cpk_digest,
                namespace: namespace.clone(),
                max_participants,
                quorum,
                all_recipients,
                acked_mask_by_player: BTreeMap::new(),
                acks_by_mask: BTreeMap::new(),
                local_ack_wire: None,
                cert_wire: None,
                ack_tx,
                blocker: blocker.clone(),
                event_tx: event_tx.clone(),
                _marker: PhantomData,
            };

            let mut skip_mpc = false;
            if let Some(ref ready) = persisted_cert {
                tracker.seed_ready_cert(ready);
                tracker.regossip();
                skip_mpc = true;
            }

            if !skip_mpc {
                let mut local_player_done = false;
                for (attempt, (mpc_tx, mpc_rx)) in attempt_channels.into_iter().enumerate() {
                    if tracker.has_cert() || local_player_done {
                        break;
                    }
                    let session_id = RESHARE_SESSION_TAG ^ epoch_u64 ^ ((attempt as u64) << 24);
                    let mpc_ctx = worker_ctx
                        .child("mpc")
                        .with_attribute("attempt", attempt as u64);
                    let mpc_fut = run_p2p_reshare::<_, C::PublicKey, SS::Params, F, F, _, _, _>(
                        mpc_ctx,
                        session_id,
                        all_participants.clone(),
                        &old_indices,
                        &new_indices,
                        my_global_idx,
                        old_share.as_ref(),
                        &cpk,
                        mac_key_size,
                        mpc_tx,
                        mpc_rx,
                        blocker.clone(),
                    );
                    futures::pin_mut!(mpc_fut);

                    let mut gossip_sleep = Box::pin(worker_ctx.sleep(ACK_REGOSSIP_INTERVAL));
                    let attempt_result = loop {
                        select! {
                            res = &mut mpc_fut => {
                                break res;
                            },
                            recv = ack_rx.recv() => {
                                let Ok((from, bytes)) = recv else { return; };
                                tracker.handle_wire(&from, bytes.as_ref());
                                if tracker.has_cert() {
                                    break Err(commonware_consensus::simplex::scheme::vinaigrette::mpc::P2pError::ReshareKeyMismatch);
                                }
                            },
                            _ = &mut gossip_sleep => {
                                tracker.regossip();
                                gossip_sleep = Box::pin(worker_ctx.sleep(ACK_REGOSSIP_INTERVAL));
                            },
                        }
                    };

                    if tracker.has_cert() {
                        break;
                    }

                    match attempt_result {
                        Ok(out) => {
                            if let (Some(share), Some(player_pos)) = (out.share, my_new_pos) {
                                let dealer_mask = out.dealer_mask;
                                let (saved_tx, saved_rx) =
                                    commonware_utils::channel::oneshot::channel();
                                let _ = event_tx.send(CeremonyEvent::PendingShare {
                                    next_epoch,
                                    dealer_mask: dealer_mask.clone(),
                                    share: Box::new(share),
                                    saved: saved_tx,
                                });
                                // Wait for durable persistence BEFORE signing our ReshareAck.
                                if saved_rx.await.is_ok() {
                                    let payload = reshare_ack_payload(
                                        &namespace,
                                        next_epoch,
                                        &cpk_digest,
                                        &players,
                                        &dealer_mask,
                                    );
                                    let signature = signer.sign(&namespace, &payload);
                                    tracker.record_local_ack(
                                        player_pos as u32,
                                        dealer_mask,
                                        signature,
                                    );
                                    local_player_done = true;
                                }
                            } else if my_new_pos.is_none() && attempt + 1 < MAX_RESHARE_ATTEMPTS {
                                // Old-only dealer: wait for the new committee to finish and
                                // gossip AckWire::Cert; only re-deal on the next attempt
                                // subchannel if no certificate arrives before retry backoff.
                                let redeal_wait =
                                    ROUND_TIMEOUT + RESHARE_RETRY_BACKOFF + Duration::from_millis(200);
                                let mut wait_sleep = Box::pin(worker_ctx.sleep(redeal_wait));
                                loop {
                                    select! {
                                        _ = &mut wait_sleep => {
                                            break;
                                        },
                                        recv = ack_rx.recv() => {
                                            let Ok((from, bytes)) = recv else { return; };
                                            tracker.handle_wire(&from, bytes.as_ref());
                                            if tracker.has_cert() {
                                                break;
                                            }
                                        },
                                    }
                                }
                            }
                        }
                        Err(err) => {
                            warn!(
                                %next_epoch,
                                attempt,
                                ?err,
                                "vinaigrette proactive reshare attempt failed"
                            );
                            if attempt + 1 < MAX_RESHARE_ATTEMPTS {
                                let mut backoff = Box::pin(worker_ctx.sleep(RESHARE_RETRY_BACKOFF));
                                loop {
                                    select! {
                                        _ = &mut backoff => {
                                            break;
                                        },
                                        recv = ack_rx.recv() => {
                                            let Ok((from, bytes)) = recv else { return; };
                                            tracker.handle_wire(&from, bytes.as_ref());
                                            if tracker.has_cert() {
                                                break;
                                            }
                                        },
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Continue servicing acks and periodically re-gossiping our Ack/Cert until the
            // epoch finalizes and this task is stopped.
            let mut gossip_sleep = Box::pin(worker_ctx.sleep(ACK_REGOSSIP_INTERVAL));
            loop {
                select! {
                    recv = ack_rx.recv() => {
                        let Ok((from, bytes)) = recv else { break; };
                        tracker.handle_wire(&from, bytes.as_ref());
                    },
                    _ = &mut gossip_sleep => {
                        tracker.regossip();
                        gossip_sleep = Box::pin(worker_ctx.sleep(ACK_REGOSSIP_INTERVAL));
                    },
                }
            }
        });

        Some(ActiveCeremony { handle })
    }
}
