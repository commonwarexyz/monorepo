//! Private registration and lease records stored under a single metadata key.

use super::{ForestId, Registration, Seed};
use commonware_codec::{Buf, EncodeSize, Error as CodecError, FixedSize, Read, ReadExt, Write};
use commonware_cryptography::Secret;
use commonware_cryptography_wots_c::{Label, SEED_LEN, Variant, consensus::EpochConfig};
use commonware_utils::Participant;
use rand_core::CryptoRng;

/// Secret and label that determine every key of a forest.
#[derive(Clone)]
pub(super) struct Material {
    pub(super) seed: Seed,
    pub(super) label: Label,
}

impl Material {
    pub(super) fn random(rng: &mut impl CryptoRng) -> Self {
        let mut seed = [0; SEED_LEN];
        let mut label = Label::default();
        rng.fill_bytes(&mut seed);
        rng.fill_bytes(&mut label);
        Self {
            seed: Secret::new(seed),
            label,
        }
    }
}

impl FixedSize for Material {
    const SIZE: usize = SEED_LEN + Label::SIZE;
}

impl Write for Material {
    fn write(&self, out: &mut impl bytes::BufMut) {
        self.seed.expose(|seed| seed.write(out));
        self.label.write(out);
    }
}

impl Read for Material {
    type Cfg = ();

    fn read_cfg(reader: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self {
            seed: Secret::new(<[u8; SEED_LEN]>::read(reader)?),
            label: Label::read(reader)?,
        })
    }
}

/// Durable signing cursor persisted in the validator's private metadata partition.
///
/// Keep this partition on exclusive, non-rollback storage alongside the
/// consensus engine journal. Activating a generation replaces the seed of the
/// previous one. The record holds the successor's secret from the start, so a
/// restart rebuilds the same forest instead of spending another generation.
#[derive(Clone)]
pub(super) struct Cursor {
    pub(super) context: ForestId,
    pub(super) owner: Participant,
    pub(super) id: ForestId,
    pub(super) serial: u32,
    pub(super) end: u32,
    pub(super) seed: Seed,
    pub(super) standby: Material,
}

impl FixedSize for Cursor {
    const SIZE: usize = 1 + 2 * ForestId::SIZE + 3 * u32::SIZE + SEED_LEN + Material::SIZE;
}

impl Write for Cursor {
    fn write(&self, out: &mut impl bytes::BufMut) {
        1u8.write(out);
        self.context.write(out);
        self.owner.get().write(out);
        self.id.write(out);
        self.serial.write(out);
        self.end.write(out);
        self.seed.expose(|seed| seed.write(out));
        self.standby.write(out);
    }
}

impl Read for Cursor {
    type Cfg = ();

    fn read_cfg(reader: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        if u8::read(reader)? != 1 {
            return Err(CodecError::Invalid("Cursor", "version"));
        }
        Ok(Self {
            context: ForestId::read(reader)?,
            owner: Participant::new(u32::read(reader)?),
            id: ForestId::read(reader)?,
            serial: u32::read(reader)?,
            end: u32::read(reader)?,
            seed: Secret::new(<[u8; SEED_LEN]>::read(reader)?),
            standby: Material::read(reader)?,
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
            Self::Active(_) => Cursor::SIZE,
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
            1 => Ok(Self::Active(Cursor::read(reader)?)),
            _ => Err(CodecError::Invalid("Private", "unknown state")),
        }
    }
}
