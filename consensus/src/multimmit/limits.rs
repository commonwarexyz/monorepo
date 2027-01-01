//! Size limits for the payloads the [`Engine`](super::Engine) sends.

use super::{
    actors::resolver::ResolverKey,
    scheme::Scheme,
    types::{CodecConfig, DaCertificate, ViewProof},
};
use commonware_cryptography::Digest;
use commonware_resolver::p2p::max_message_size;

/// Returns an upper bound on the payloads the engine sends under `codec`, or `None` if the bound
/// overflows.
///
/// Marshal sends its own payloads, bounded by
/// [`Limits::max_payload_size`](super::marshal::Limits::max_payload_size).
///
/// # Panics
///
/// Panics if the largest certificate exceeds `u32::MAX` bytes.
pub fn max_payload_size<S: Scheme, D: Digest>(codec: CodecConfig) -> Option<usize> {
    // The data, consensus, and certificate planes each send frames. The resolver requests a view
    // proof or a data-availability certificate and returns one as a response value.
    let frames = codec.encoded_bounds::<S, D>()?;
    let value = ViewProof::<S, D>::max_encode_size(codec)?
        .max(DaCertificate::<S, D>::max_encode_size(codec)?);
    Some(
        frames
            .max_data_frame_bytes()
            .max(frames.max_consensus_frame_bytes())
            .max(frames.max_certificate_frame_bytes())
            .max(max_message_size::<ResolverKey>(value)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        multimmit::{
            mocks::FnDsa,
            types::{ChainId, PathLimits},
        },
        types::{Height, View},
    };
    use commonware_codec::{EncodeSize as _, MaxEncodeSize as _};
    use commonware_cryptography::sha256::Digest as Sha256Digest;
    use commonware_resolver::p2p::MAX_RESPONSE_OVERHEAD;

    #[test]
    fn payloads_cover_every_plane_and_the_resolver() {
        for (participants, chains) in [(1, 1), (6, 6), (50, 50)] {
            let codec = CodecConfig::new(participants, chains, PathLimits::new(4, 1)).unwrap();
            let bound = max_payload_size::<FnDsa, Sha256Digest>(codec).unwrap();
            let frames = codec.encoded_bounds::<FnDsa, Sha256Digest>().unwrap();
            assert!(bound >= frames.max_data_frame_bytes());
            assert!(bound >= frames.max_consensus_frame_bytes());
            assert!(bound >= frames.max_certificate_frame_bytes());

            // A view proof adds its tag to the largest certificate.
            let proof = ViewProof::<FnDsa, Sha256Digest>::max_encode_size(codec).unwrap();
            assert_eq!(proof, frames.max_artifact_bytes() + 1);
            assert!(bound >= proof + MAX_RESPONSE_OVERHEAD);
        }
    }

    #[test]
    fn an_overflowing_bound_is_none() {
        let codec = CodecConfig::new(
            u32::MAX as usize,
            u32::MAX as usize,
            PathLimits::new(u32::MAX, u32::MAX),
        )
        .unwrap();
        assert_eq!(max_payload_size::<FnDsa, Sha256Digest>(codec), None);
    }

    #[test]
    fn widest_resolver_key_meets_its_bound() {
        let widest = [
            ResolverKey::View(View::new(u64::MAX)),
            ResolverKey::Nullification(View::new(u64::MAX)),
            ResolverKey::Certificate {
                chain: ChainId::new(u32::MAX),
                after: Height::new(u64::MAX),
            },
        ]
        .map(|key| key.encode_size())
        .into_iter()
        .max();
        assert_eq!(widest, Some(ResolverKey::MAX_ENCODE_SIZE));
    }
}
