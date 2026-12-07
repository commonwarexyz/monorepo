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
use bytes::BufMut;
use commonware_actor::mailbox;
use commonware_codec::{
    Buf, Copying, Decode as _, Encode as _, EncodeSize, Error as CodecError, RangeCfg, Read,
    ReadExt as _, Write,
};
use commonware_consensus::{
    Heightable as _,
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
use commonware_runtime::{Clock, ContextCell, Handle, Metrics, Spawner, Storage, spawn_cell};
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
};
use tracing::{debug, info, warn};

const ACTIVE_EPOCH_KEY: FixedBytes<1> = fixed_bytes!("00");
const RESHARE_META_SUFFIX: &str = "_vinaigrette_reshare";
const RESHARE_SESSION_TAG: u64 = 0x5649_4E41_0000_0000;

/// Wire message exchanged on the per-epoch reshare ack/cert subchannel.
enum AckWire<Sig: Signature> {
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

struct ReadyCertificate<Sig: Signature> {
    next_epoch: Epoch,
    dealer_mask: Vec<u8>,
    certificate: ReshareCertificate<Sig>,
}

struct ActiveCeremony {
    handle: Handle<()>,
}

impl Drop for ActiveCeremony {
    fn drop(&mut self) {
        self.handle.abort();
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
    /// Initial [`EpochInfo`] (Epoch 0 genesis or state-synced epoch artifact).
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
        info!(epoch = %active_info.epoch, has_share = active_share.is_some(), "vinaigrette reshare actor started");

        let (net_tx, net_rx) = network;
        let (muxer, mut mux_handle) =
            Muxer::new(self.context.child("reshare_muxer"), net_tx, net_rx);
        let _muxer_handle = muxer.start();

        let (event_tx, mut event_rx) =
            mpsc::unbounded_channel::<CeremonyEvent<SS::Params, C::Signature>>();
        let mut ready_cert: Option<ReadyCertificate<C::Signature>> = None;
        let mut active_ceremony: Option<ActiveCeremony> = self
            .spawn_epoch_ceremony(
                &mut mux_handle,
                &active_info,
                active_share.clone(),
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
                            ready_cert = Some(ReadyCertificate {
                                next_epoch,
                                dealer_mask,
                                certificate,
                            });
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
                                if let Some(ref prev) = active_share {
                                    self.secret_store
                                        .put_active_share(expected_next, prev.clone())
                                        .await;
                                }
                                active_share.clone()
                            }
                        };

                        // Persist the new epoch artifact durably before registering and acking.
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
        let mpc_subchannel = active.epoch.get().saturating_mul(2);
        let ack_subchannel = mpc_subchannel.saturating_add(1);
        let Ok((mpc_tx, mpc_rx)) = mux.register(mpc_subchannel).await else {
            return None;
        };
        let Ok((mut ack_tx, mut ack_rx)) = mux.register(ack_subchannel).await else {
            return None;
        };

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
        let session_id = RESHARE_SESSION_TAG ^ active.epoch.get();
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
        let mpc_ctx = ctx.child("mpc");
        let handle = ctx.spawn(move |_| async move {
            let mpc_fut = run_p2p_reshare::<_, C::PublicKey, SS::Params, F, F, _, _, _>(
                mpc_ctx,
                session_id,
                all_participants,
                &old_indices,
                &new_indices,
                my_global_idx,
                old_share.as_ref(),
                &cpk,
                mac_key_size,
                mpc_tx,
                mpc_rx,
                blocker,
            );
            futures::pin_mut!(mpc_fut);
            let mut mpc_done = false;
            let mut acks_by_mask: BTreeMap<Vec<u8>, BTreeMap<u32, C::Signature>> = BTreeMap::new();
            let mut cert_announced = false;

            loop {
                if mpc_done {
                    let Ok((from, bytes)) = ack_rx.recv().await else {
                        break;
                    };
                    handle_ack_msg::<C, F, _>(
                        &from,
                        bytes.as_ref(),
                        next_epoch,
                        old_len,
                        &players,
                        &cpk_digest,
                        &namespace,
                        max_participants,
                        quorum,
                        &all_recipients,
                        &mut acks_by_mask,
                        &mut cert_announced,
                        &mut ack_tx,
                        &event_tx,
                    );
                } else {
                    select! {
                        res = &mut mpc_fut => {
                            mpc_done = true;
                            match res {
                                Ok(out) => {
                                    if let (Some(share), Some(player_pos)) = (out.share, my_new_pos) {
                                        let dealer_mask = out.dealer_mask;
                                        let (saved_tx, saved_rx) = commonware_utils::channel::oneshot::channel();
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
                                            let player_idx = player_pos as u32;
                                            let wire = AckWire::Ack {
                                                player_idx,
                                                dealer_mask: dealer_mask.clone(),
                                                signature: signature.clone(),
                                            };
                                            let _ = ack_tx.send(
                                                Recipients::Some(all_recipients.clone()),
                                                wire.encode(),
                                                true,
                                            );
                                            record_ack::<C, _>(
                                                player_idx,
                                                dealer_mask,
                                                signature,
                                                next_epoch,
                                                quorum,
                                                &all_recipients,
                                                &mut acks_by_mask,
                                                &mut cert_announced,
                                                &mut ack_tx,
                                                &event_tx,
                                            );
                                        }
                                    }
                                }
                                Err(err) => {
                                    warn!(%next_epoch, ?err, "vinaigrette proactive reshare attempt failed");
                                }
                            }
                        },
                        recv = ack_rx.recv() => {
                            let Ok((from, bytes)) = recv else { break; };
                            handle_ack_msg::<C, F, _>(
                                &from,
                                bytes.as_ref(),
                                next_epoch,
                                old_len,
                                &players,
                                &cpk_digest,
                                &namespace,
                                max_participants,
                                quorum,
                                &all_recipients,
                                &mut acks_by_mask,
                                &mut cert_announced,
                                &mut ack_tx,
                                &event_tx,
                            );
                        },
                    }
                }
            }
        });

        Some(ActiveCeremony { handle })
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_ack_msg<C, F, S>(
    from: &C::PublicKey,
    bytes: &[u8],
    next_epoch: Epoch,
    old_len: usize,
    players: &Set<C::PublicKey>,
    cpk_digest: &[u8; 32],
    namespace: &[u8],
    max_participants: NonZeroU32,
    quorum: usize,
    all_recipients: &[C::PublicKey],
    acks_by_mask: &mut BTreeMap<Vec<u8>, BTreeMap<u32, C::Signature>>,
    cert_announced: &mut bool,
    ack_tx: &mut S,
    event_tx: &mpsc::UnboundedSender<CeremonyEvent<impl Params, C::Signature>>,
) where
    C: Signer,
    F: Faults + 'static,
    S: Sender<PublicKey = C::PublicKey>,
{
    let Ok(msg) = AckWire::<C::Signature>::decode_cfg(Copying(bytes), &max_participants) else {
        return;
    };
    match msg {
        AckWire::Ack {
            player_idx,
            dealer_mask,
            signature,
        } => {
            let Some(expected_pk) = players.get(player_idx as usize) else {
                return;
            };
            if expected_pk != from || !validate_dealer_mask::<F>(old_len, &dealer_mask) {
                return;
            }
            let payload =
                reshare_ack_payload(namespace, next_epoch, cpk_digest, players, &dealer_mask);
            if !expected_pk.verify(namespace, &payload, &signature) {
                return;
            }
            record_ack::<C, S>(
                player_idx,
                dealer_mask,
                signature,
                next_epoch,
                quorum,
                all_recipients,
                acks_by_mask,
                cert_announced,
                ack_tx,
                event_tx,
            );
        }
        AckWire::Cert {
            dealer_mask,
            certificate,
        } => {
            if *cert_announced || !validate_dealer_mask::<F>(old_len, &dealer_mask) {
                return;
            }
            if !certificate.verify::<C::PublicKey, F>(
                namespace,
                next_epoch,
                cpk_digest,
                players,
                &dealer_mask,
            ) {
                return;
            }
            *cert_announced = true;
            debug!(%next_epoch, "received valid quorum ReshareCertificate from peer");
            let wire = AckWire::Cert {
                dealer_mask: dealer_mask.clone(),
                certificate: certificate.clone(),
            };
            let _ = ack_tx.send(
                Recipients::Some(all_recipients.to_vec()),
                wire.encode(),
                true,
            );
            let _ = event_tx.send(CeremonyEvent::CertificateReady {
                next_epoch,
                dealer_mask,
                certificate,
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn record_ack<C, S>(
    player_idx: u32,
    dealer_mask: Vec<u8>,
    signature: C::Signature,
    next_epoch: Epoch,
    quorum: usize,
    all_recipients: &[C::PublicKey],
    acks_by_mask: &mut BTreeMap<Vec<u8>, BTreeMap<u32, C::Signature>>,
    cert_announced: &mut bool,
    ack_tx: &mut S,
    event_tx: &mpsc::UnboundedSender<CeremonyEvent<impl Params, C::Signature>>,
) where
    C: Signer,
    S: Sender<PublicKey = C::PublicKey>,
{
    if *cert_announced {
        return;
    }
    let entry = acks_by_mask.entry(dealer_mask.clone()).or_default();
    entry.insert(player_idx, signature);
    if entry.len() >= quorum {
        let sigs: Vec<(u32, C::Signature)> =
            entry.iter().map(|(&idx, sig)| (idx, sig.clone())).collect();
        if let Some(certificate) = ReshareCertificate::new(sigs) {
            *cert_announced = true;
            let wire = AckWire::Cert {
                dealer_mask: dealer_mask.clone(),
                certificate: certificate.clone(),
            };
            let _ = ack_tx.send(
                Recipients::Some(all_recipients.to_vec()),
                wire.encode(),
                true,
            );
            let _ = event_tx.send(CeremonyEvent::CertificateReady {
                next_epoch,
                dealer_mask,
                certificate,
            });
        }
    }
}
