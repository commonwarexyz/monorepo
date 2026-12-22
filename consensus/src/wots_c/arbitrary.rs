//! `Arbitrary` implementations and codec conformance tests for public wire types.
//!
//! Generated values satisfy structural and bounded-encoding invariants only.
//! Membership and cryptographic signatures are verified separately.

use super::{AuthorityKey, Certificate, Manifest, Proof, Registration, Roots, Signature};
use arbitrary::{Arbitrary, Result, Unstructured};
use commonware_cryptography::certificate::Signers;
use commonware_cryptography_wots_c::{Variant, consensus::EpochConfig};
use commonware_utils::Participant;
use std::sync::Arc;

impl<E: EpochConfig, V: Variant> Arbitrary<'_> for Registration<E, V> {
    fn arbitrary(u: &mut Unstructured<'_>) -> Result<Self> {
        Ok(Self {
            authority: AuthorityKey::arbitrary(u)?,
            roots: Arc::new(Roots::arbitrary(u)?),
        })
    }
}

impl<E: EpochConfig, V: Variant> Arbitrary<'_> for Manifest<E, V> {
    fn arbitrary(u: &mut Unstructured<'_>) -> Result<Self> {
        Ok(Self {
            context: u.arbitrary()?,
            issuer: Participant::new(u.arbitrary()?),
            serial: u.int_in_range(1..=u32::MAX)?,
            roots: Arc::new(Roots::arbitrary(u)?),
            signature: Proof::arbitrary(u)?,
        })
    }
}

impl<E: EpochConfig, V: Variant> Arbitrary<'_> for Signature<E, V> {
    fn arbitrary(u: &mut Unstructured<'_>) -> Result<Self> {
        Ok(Self {
            forest: u.arbitrary()?,
            vote: u.arbitrary()?,
        })
    }
}

impl<E: EpochConfig, V: Variant> Arbitrary<'_> for Certificate<E, V> {
    fn arbitrary(u: &mut Unstructured<'_>) -> Result<Self> {
        let n = u.int_in_range(1..=16)?;
        let mask = u.int_in_range(1..=((1u32 << n) - 1))?;
        let signers = Signers::new(
            n,
            (0..n)
                .filter(|i| mask & (1 << i) != 0)
                .map(Participant::new),
        )
        .expect("distinct members");
        let signatures = (0..signers.count())
            .map(|_| u.arbitrary())
            .collect::<Result<_>>()?;
        Ok(Self {
            signers,
            signatures,
        })
    }
}

#[cfg(test)]
mod conformance {
    use super::*;
    use commonware_codec::{
        Decode, DecodeExt, Encode,
        conformance::{CodecConformance, generate_value},
    };
    use commonware_cryptography_wots_c::TreeLayout;

    type Forest = TreeLayout<64, 11>;

    commonware_conformance::conformance_tests! {
        CodecConformance<Registration<Forest>> => 32,
        CodecConformance<Manifest<Forest>> => 32,
        CodecConformance<Signature<Forest>> => 32,
        CodecConformance<Certificate<Forest>> => 32,
    }

    #[test]
    fn refresh_codecs_are_exact_and_bounded() {
        for seed in 0..16 {
            let manifest = generate_value::<Manifest<Forest>>(seed).encode();
            assert_eq!(
                Manifest::<Forest>::decode(manifest.clone())
                    .unwrap()
                    .encode(),
                manifest
            );
            let certificate = generate_value::<Certificate<Forest>>(seed);
            let encoded = certificate.encode();
            let size = certificate.signers.len();
            assert_eq!(
                Certificate::<Forest>::decode_cfg(encoded.clone(), &size).unwrap(),
                certificate
            );
            assert!(Certificate::<Forest>::decode_cfg(encoded.clone(), &(size - 1)).is_err());
            assert!(
                Certificate::<Forest>::decode_cfg(encoded.slice(..encoded.len() - 1), &size)
                    .is_err()
            );
        }
    }
}
