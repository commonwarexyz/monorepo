//! What the release restarts of the Simplex and Marshal fuzz crates share:
//! the committee of production ed25519 keys a fixture names, and the input of
//! a fuzzed restart, which faults the network until GST.
//!
//! A restart runs in a new process, so the certificate mock's ledger does not
//! cross it: a release scenario runs the production ed25519 scheme and keeps
//! each validator's signing key in its fixture ([`key_fact`]). The keys are
//! adversarial input to a restart: [`Committee::of`] refuses a missing or
//! malformed key and keys out of participant order, before any runtime starts.

use crate::{
    MAX_RAW_BYTES, NAMESPACE, PublicKeyOf, reach,
    seed_gen::SeedSummary,
    simplex::SimplexEd25519,
    storage_fixture::{Fixture, from_hex},
    utils::{Partition, SetPartition},
};
use arbitrary::{Arbitrary, Unstructured};
use commonware_codec::DecodeExt as _;
use commonware_consensus::simplex::scheme::ed25519;
use commonware_cryptography::{Signer as _, ed25519::PrivateKey};
use commonware_p2p::simulated::Link;
use commonware_utils::{
    Probability,
    ordered::{BiMap, Set},
};
use std::time::Duration;

/// A validator's public key.
pub type PublicKey = PublicKeyOf<SimplexEd25519>;

/// A validator's signing scheme.
pub type Scheme = ed25519::Scheme<PublicKey>;

/// One in this many fuzzed restarts is the baseline: no network fault.
pub const BASELINE_ONE_IN: u8 = 4;

/// The lowest latency of a faulted link, in milliseconds.
pub const MIN_LATENCY_MS: u64 = 1;

/// The highest latency of a faulted link, in milliseconds.
pub const MAX_LATENCY_MS: u64 = 500;

/// The highest jitter of a faulted link, in milliseconds.
pub const MAX_JITTER_MS: u64 = 100;

/// The lowest delivery rate of a faulted link, in percent.
pub const MIN_SUCCESS_PERCENT: u8 = 50;

/// The shortest time the network faults last before GST, in milliseconds.
pub const MIN_GST_MS: u64 = 100;

/// The longest time the network faults last before GST, in milliseconds.
pub const MAX_GST_MS: u64 = 10_000;

/// The validators of a release scenario: their signing keys, in participant
/// order, their public keys and their schemes.
pub struct Committee {
    /// The signing keys, in participant order.
    pub keys: Vec<PrivateKey>,
    /// The public keys, in participant order.
    pub participants: Vec<PublicKey>,
    /// The signing scheme of each validator, in participant order.
    pub schemes: Vec<Scheme>,
}

impl Committee {
    /// The committee of `keys`, ordered by public key.
    ///
    /// # Panics
    ///
    /// Panics when two keys are equal.
    pub fn new(mut keys: Vec<PrivateKey>) -> Self {
        keys.sort_by_key(|key| key.public_key());
        let participants: Vec<PublicKey> = keys.iter().map(|key| key.public_key()).collect();
        let set = Set::try_from(participants.clone()).expect("the keys are distinct");
        let roster = BiMap::from(set);
        let schemes = keys
            .iter()
            .map(|key| {
                Scheme::signer(NAMESPACE, roster.clone(), key.clone())
                    .expect("every key is a participant")
            })
            .collect();
        Self {
            keys,
            participants,
            schemes,
        }
    }

    /// The committee of the `validators` keys `fixture` recorded
    /// ([`key_fact`]), which must be in strictly ascending public-key order,
    /// as [`Self::new`] orders them: the facts of a validator are keyed by its
    /// index in that order.
    pub fn of(fixture: &Fixture, validators: usize) -> Result<Self, String> {
        let mut keys = Vec::with_capacity(validators);
        for index in 0..validators {
            let text = fixture
                .fact(&key_fact(index))
                .map_err(|error| error.to_string())?;
            let bytes = from_hex(text).ok_or_else(|| format!("key of validator {index}"))?;
            keys.push(
                PrivateKey::decode(bytes)
                    .map_err(|error| format!("key of validator {index}: {error}"))?,
            );
        }
        for (index, pair) in keys.windows(2).enumerate() {
            if pair[0].public_key() >= pair[1].public_key() {
                return Err(format!(
                    "the keys of validators {index} and {} are not in strictly ascending \
                     public-key order",
                    index + 1
                ));
            }
        }
        Ok(Self::new(keys))
    }
}

/// The fact key of the signing key of the validator at `index`.
pub fn key_fact(index: usize) -> String {
    format!("validator.{index}.key")
}

/// The network faults of a fuzzed restart, which last until GST.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetworkFaults {
    /// The index in [`SetPartition::N4`] of the partition the validators
    /// take; index zero keeps them connected.
    pub partition: usize,
    /// The latency of every link that stays up, in milliseconds.
    pub latency_ms: u64,
    /// The jitter of every link that stays up, in milliseconds.
    pub jitter_ms: u64,
    /// The delivery rate of every link that stays up, in percent.
    pub success_percent: u8,
    /// How long the faults last, in milliseconds.
    pub gst_ms: u64,
}

impl NetworkFaults {
    /// The link of every pair the partition keeps connected.
    pub fn link(&self) -> Link {
        Link {
            latency: Duration::from_millis(self.latency_ms),
            jitter: Duration::from_millis(self.jitter_ms),
            success_rate: Probability::new(u64::from(self.success_percent), 100)
                .expect("a percentage is a probability"),
        }
    }

    /// The partition the validators take until GST.
    pub fn partition(&self) -> Partition {
        match self.partition {
            0 => Partition::Connected,
            index => Partition::Static(SetPartition::N4[index]),
        }
    }
}

/// The input of a fuzzed restart of four validators.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FuzzInput {
    /// The runtime's tape: a copy of the input's first bytes, so short
    /// inputs that read the same fields still differ in their runs.
    pub raw_bytes: Vec<u8>,
    /// The network faults until GST, or none for the baseline.
    pub network: Option<NetworkFaults>,
}

impl Arbitrary<'_> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'_>) -> arbitrary::Result<Self> {
        let raw_bytes = u
            .peek_bytes(u.len().min(MAX_RAW_BYTES))
            .map(<[u8]>::to_vec)
            .unwrap_or_default();
        // The empty input reads zero: the baseline.
        let network = if u.int_in_range(0..=BASELINE_ONE_IN - 1)? == 0 {
            None
        } else {
            Some(NetworkFaults {
                partition: u.int_in_range(0..=SetPartition::N4.len() - 1)?,
                latency_ms: u.int_in_range(MIN_LATENCY_MS..=MAX_LATENCY_MS)?,
                jitter_ms: u.int_in_range(0..=MAX_JITTER_MS)?,
                success_percent: u.int_in_range(MIN_SUCCESS_PERCENT..=100)?,
                gst_ms: u.int_in_range(MIN_GST_MS..=MAX_GST_MS)?,
            })
        };
        Ok(Self { raw_bytes, network })
    }
}

/// The partition a fuzzed restart of `input` takes until GST.
pub fn partition_of(input: &FuzzInput) -> Partition {
    input
        .network
        .as_ref()
        .map_or(Partition::Connected, NetworkFaults::partition)
}

/// Records the modes of `input` that a fuzzed restart records before its
/// run: the partition it takes until GST.
pub fn record_modes(input: &FuzzInput) {
    reach::record_partition(&partition_of(input));
}

/// The seed axes of a release-restart input ([`seed_summary`]): the baseline
/// or a faulted network, and of a faulted one its partition and its links.
pub const SEED_AXES: &[&str] = &[
    "release_baseline",
    "release_faulted",
    "release_partition_connected",
    "release_partition_split",
    "release_links_lossless",
    "release_links_lossy",
];

/// The seed summary of `data` as a release-restart target decodes it, or
/// `None` when it does not decode.
pub fn seed_summary(data: &[u8]) -> Option<SeedSummary> {
    let input: FuzzInput = reach::decode_input(data)?;
    let mut axes = Vec::new();
    match &input.network {
        None => axes.push("release_baseline"),
        Some(faults) => {
            axes.push("release_faulted");
            axes.push(if faults.partition == 0 {
                "release_partition_connected"
            } else {
                "release_partition_split"
            });
            axes.push(if faults.success_percent == 100 {
                "release_links_lossless"
            } else {
                "release_links_lossy"
            });
        }
    }
    Some(SeedSummary::new(
        format!("{:?}", input.network),
        input.raw_bytes,
        axes,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_fixture::{StoredBlob, hex};
    use commonware_codec::Encode as _;
    use std::collections::BTreeMap;

    #[test]
    fn a_committee_round_trips_through_its_key_facts() {
        let committee = Committee::new((0..4).map(PrivateKey::from_seed).collect());
        let facts: BTreeMap<String, String> = committee
            .keys
            .iter()
            .enumerate()
            .map(|(index, key)| (key_fact(index), hex(&key.encode())))
            .collect();
        let blob = StoredBlob {
            partition: "p".to_string(),
            name: vec![0],
            version: 0,
            bytes: vec![1],
        };
        let fixture = Fixture::new("v1", "scenario", 0, facts.clone(), vec![blob]).unwrap();
        let restored = Committee::of(&fixture, 4).unwrap();
        assert_eq!(restored.participants, committee.participants);

        let mut keyless = fixture.clone();
        keyless.facts.remove(&key_fact(1));
        assert!(Committee::of(&keyless, 4).is_err());
        let mut malformed = fixture.clone();
        malformed.facts.insert(key_fact(1), "zz".to_string());
        assert!(Committee::of(&malformed, 4).is_err());

        let mut swapped = fixture.clone();
        let (first, second) = (facts[&key_fact(0)].clone(), facts[&key_fact(1)].clone());
        swapped.facts.insert(key_fact(0), second.clone());
        swapped.facts.insert(key_fact(1), first);
        assert!(Committee::of(&swapped, 4).is_err());
        let mut repeated = fixture;
        repeated.facts.insert(key_fact(0), second);
        assert!(Committee::of(&repeated, 4).is_err());
    }

    /// The empty input is the baseline, and a faulted input names a
    /// partition of four validators and links within their bounds.
    #[test]
    fn the_empty_input_is_the_baseline() {
        let decode =
            |data: &[u8]| reach::decode_input::<FuzzInput>(data).expect("every input decodes");
        assert_eq!(decode(&[]).network, None);
        let faulted = decode(&[1; 64]).network.expect("a faulted input");
        assert!(faulted.partition < SetPartition::N4.len());
        assert!((MIN_SUCCESS_PERCENT..=100).contains(&faulted.success_percent));
        assert!((MIN_GST_MS..=MAX_GST_MS).contains(&faulted.gst_ms));
    }
}
