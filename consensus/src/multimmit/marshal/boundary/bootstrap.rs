//! Durable opening preferences for a successor that can restart before selection.

use super::{HandoffError, Request, TransitionError};
use crate::{
    Epochable as _,
    multimmit::{
        config::LeaderSchedule,
        epoch::{Candidate, Checkpoint},
        marshal::store::record::DurableRecord,
        scheme::Scheme,
        types::{Activity, CertificateId, CodecConfig},
    },
};
use bytes::BufMut;
use commonware_codec::{Buf, EncodeSize, Error as CodecError, RangeCfg, Read, ReadExt as _, Write};
use commonware_cryptography::{Digest, Hasher};
use commonware_storage::Context;

/// Version byte leading every encoded [Record].
const VERSION: u8 = 1;

/// The opening preferences of one validator, bound to its pair of committees.
/// Proofs and bodies stay in the old segment, so the record holds only their IDs.
#[derive(Clone)]
struct Record<D: Digest> {
    binding: D,
    first_by_leader: Vec<Option<CertificateId<D>>>,
    held: Vec<CertificateId<D>>,
}

impl<D: Digest> Write for Record<D> {
    fn write(&self, buf: &mut impl BufMut) {
        VERSION.write(buf);
        self.binding.write(buf);
        self.first_by_leader.write(buf);
        self.held.write(buf);
    }
}

impl<D: Digest> EncodeSize for Record<D> {
    fn encode_size(&self) -> usize {
        VERSION.encode_size()
            + D::SIZE
            + self.first_by_leader.encode_size()
            + self.held.encode_size()
    }
}

impl<D: Digest> Read for Record<D> {
    type Cfg = CodecConfig;

    fn read_cfg(buf: &mut impl Buf, codec: &CodecConfig) -> Result<Self, CodecError> {
        let version = u8::read(buf)?;
        if version != VERSION {
            return Err(CodecError::InvalidEnum(version));
        }
        Ok(Self {
            binding: D::read(buf)?,
            first_by_leader: Vec::read_cfg(buf, &(RangeCfg::exact(codec.participants()), ()))?,
            held: Vec::read_cfg(buf, &(RangeCfg::from(0..=codec.candidate_limit()), ()))?,
        })
    }
}

/// One validator's bounded acquisition state for the opening of an epoch.
///
/// Restore every ID in [Self::held] in order before reopening the same engine
/// partition. Fetch each proof by ID from the old segment and repeat custody
/// checks. In particular, keep the bases of certified parents across restarts.
pub struct Bootstrap<E: Context, D: Digest> {
    record: DurableRecord<E, Record<D>>,
    checkpoint: D,
    leaders: LeaderSchedule,
    limit: usize,
}

impl<H: Hasher, S: Scheme, N: Scheme> Request<'_, H, S, N> {
    /// Open the local acquisition record for this pair of authenticated committees.
    /// Use a separate prefix per validator, as for the handoff record.
    pub async fn bootstrap<E: Context>(
        &self,
        context: E,
        prefix: &str,
    ) -> Result<Bootstrap<E, H::Digest>, HandoffError> {
        let checkpoint = Checkpoint::from_active(self.protocol, self.current)?.digest::<H>();
        let mut hash = H::default();
        hash.update(b"_COMMONWARE_CONSENSUS_MULTIMMIT_BOOTSTRAP")
            .update(checkpoint.as_ref())
            .update(self.next.parameters().profile_commitment().as_ref())
            .update(self.next.suite_keys_commitment().as_ref());
        let binding = hash.finalize().1;
        let codec = self.next.codec_config();
        let n = codec.participants();
        let limit = codec.candidate_limit();
        let mut record = DurableRecord::<_, Record<H::Digest>>::init(
            context,
            format!("{prefix}_opening_{}", self.next.epoch().get()),
            codec,
            None,
        )
        .await?;
        match record.get()? {
            Some(stored) if stored.binding != binding => {
                return Err(TransitionError::Conflict.into());
            }
            Some(_) => {}
            None => record.stage(Record {
                binding,
                first_by_leader: vec![None; n],
                held: Vec::new(),
            })?,
        }
        Ok(Bootstrap {
            record,
            checkpoint,
            leaders: self.next.parameters().leaders().clone(),
            limit,
        })
    }
}

impl<E: Context, D: Digest> Bootstrap<E, D> {
    fn state(&self) -> Result<&Record<D>, HandoffError> {
        Ok(self
            .record
            .get()?
            .expect("opening record must be initialized"))
    }

    /// Acquired IDs, with the original proposal preference first.
    pub fn held(&self) -> Result<&[CertificateId<D>], HandoffError> {
        Ok(&self.state()?.held)
    }

    /// Admit a request from the opening engine's authenticated activity stream.
    /// Reserve the first proposal per leader before starting I/O, even when the
    /// leader might withhold its data. Certified proposals bypass this limit.
    /// Coalesce concurrent requests by ID and retry missing data independently.
    pub async fn needed<S: Scheme>(
        &mut self,
        activity: &Activity<S, D>,
    ) -> Result<Option<CertificateId<D>>, HandoffError> {
        let Activity::CandidateRequired {
            id,
            view,
            certified,
        } = activity
        else {
            return Ok(None);
        };
        let state = self.state()?;
        if state.held.contains(id) {
            return Ok(None);
        }
        if !certified {
            let leader = usize::from(self.leaders.leader(*view));
            if let Some(first) = state.first_by_leader[leader] {
                return Ok((first == *id).then_some(*id));
            }
            let mut updated = state.clone();
            updated.first_by_leader[leader] = Some(*id);
            self.record.put_sync(updated).await?;
        }
        Ok(Some(*id))
    }

    /// Persist the first recovered candidate, then only those admitted by
    /// [Self::needed]. Call after custody and before starting or reopening the
    /// successor. A retry of the same acquisition is idempotent.
    pub async fn remember(&mut self, candidate: &Candidate<D>) -> Result<(), HandoffError> {
        if self.checkpoint != candidate.checkpoint {
            return Err(TransitionError::Conflict.into());
        }
        let state = self.state()?;
        if state.held.contains(&candidate.id()) {
            return Ok(());
        }
        if state.held.len() >= self.limit {
            return Err(TransitionError::Configuration.into());
        }
        let mut updated = state.clone();
        updated.held.push(candidate.id());
        self.record.put_sync(updated).await?;
        Ok(())
    }
}
