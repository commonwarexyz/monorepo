//! Private registration and lease records stored under a single metadata key.

use super::{ForestId, Registration, Seed};
use commonware_codec::{Buf, EncodeSize, Error as CodecError, FixedSize, Read, ReadExt, Write};
use commonware_cryptography::Secret;
use commonware_cryptography_wots_c::{Label, SEED_LEN, Variant, consensus::EpochConfig};
use commonware_utils::Participant;

/// Durable signing cursor persisted in the validator's private metadata partition.
///
/// Keep this partition on exclusive, non-rollback storage alongside the
/// consensus engine journal. Only the active generation retains secret seed
/// material. Retired generations retain only `(ForestId, exclusive_end)` so
/// self-signature recognition works across restarts.
#[derive(Clone)]
pub(super) struct Cursor {
    pub(super) context: ForestId,
    pub(super) owner: Participant,
    pub(super) id: ForestId,
    pub(super) serial: u32,
    pub(super) last_prepared: u32,
    pub(super) end: u32,
    pub(super) seed: Seed,
    pub(super) label: Label,
    pub(super) retired: Vec<(ForestId, u32)>,
}

impl EncodeSize for Cursor {
    fn encode_size(&self) -> usize {
        1 + 2 * ForestId::SIZE + 4 * u32::SIZE + SEED_LEN + Label::SIZE + self.retired.encode_size()
    }
}

impl Write for Cursor {
    fn write(&self, out: &mut impl bytes::BufMut) {
        1u8.write(out);
        self.context.write(out);
        self.owner.get().write(out);
        self.id.write(out);
        self.serial.write(out);
        self.last_prepared.write(out);
        self.end.write(out);
        self.seed.expose(|seed| seed.write(out));
        self.label.write(out);
        self.retired.write(out);
    }
}

impl Read for Cursor {
    type Cfg = usize;

    fn read_cfg(reader: &mut impl Buf, max: &usize) -> Result<Self, CodecError> {
        if u8::read(reader)? != 1 {
            return Err(CodecError::Invalid("Cursor", "version"));
        }
        Ok(Self {
            context: ForestId::read(reader)?,
            owner: Participant::new(u32::read(reader)?),
            id: ForestId::read(reader)?,
            serial: u32::read(reader)?,
            last_prepared: u32::read(reader)?,
            end: u32::read(reader)?,
            seed: Secret::new(<[u8; SEED_LEN]>::read(reader)?),
            label: Label::read(reader)?,
            retired: Vec::read_cfg(reader, &((..=*max).into(), ((), ())))?,
        })
    }
}

/// Single atomic record uniting provisional registration and active lease state.
///
/// Sharing one key guarantees a crash can never leave an independently reusable
/// seed record behind after activation.
#[derive(Clone)]
pub(super) enum Private<E: EpochConfig, V: Variant> {
    Registered(Seed, Registration<E, V>),
    Active(Cursor),
}

impl<E: EpochConfig, V: Variant> Write for Private<E, V> {
    fn write(&self, out: &mut impl bytes::BufMut) {
        match self {
            Self::Registered(seed, entry) => {
                0u8.write(out);
                seed.expose(|raw| raw.write(out));
                entry.write(out);
            }
            Self::Active(cursor) => {
                1u8.write(out);
                cursor.write(out);
            }
        }
    }
}

impl<E: EpochConfig, V: Variant> EncodeSize for Private<E, V> {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Registered(..) => SEED_LEN + Registration::<E, V>::SIZE,
            Self::Active(cursor) => cursor.encode_size(),
        }
    }
}

impl<E: EpochConfig, V: Variant> Read for Private<E, V> {
    type Cfg = ();

    fn read_cfg(reader: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        match u8::read(reader)? {
            0 => Ok(Self::Registered(
                Secret::new(<[u8; SEED_LEN]>::read(reader)?),
                Registration::read(reader)?,
            )),
            1 => Ok(Self::Active(Cursor::read_cfg(
                reader,
                &(u32::MAX as usize),
            )?)),
            _ => Err(CodecError::Invalid("Private", "unknown state")),
        }
    }
}
