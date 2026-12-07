//! Authenticated post-quantum user-to-validator sessions.
//!
//! Each validator listens on a runtime TCP socket and runs SAKE V1 (ML-KEM-768 + ML-DSA-65 on
//! both sides with keyed suites) over CUPS V1 (ChaCha20-Poly1305) under
//! [`crate::SESSION_NAMESPACE`], wrapped in [`Timeout`].

pub mod client;
pub mod server;
pub mod wire;

use crate::types::ValidatorKey;
use commonware_cryptography::{
    ChaCha20Poly1305, Signer as _,
    ml_dsa::{MlDsa65, PrivateKey as MlDsaPrivateKey},
    ml_kem::MlKem768,
};
use commonware_stream::{
    SakeCupsSuite,
    cups::{self, Cups},
    sake::{self, Sake},
    utils::Timeout,
};
use std::time::Duration;

/// Default clock skew tolerated during session handshakes.
pub const DEFAULT_SYNCHRONY_BOUND: Duration = Duration::from_secs(5);

/// Default maximum age accepted for session handshake messages.
pub const DEFAULT_MAX_HANDSHAKE_AGE: Duration = Duration::from_secs(10);

/// Default deadline for completing a session handshake.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Post-quantum CUPS/SAKE upgrader without a timeout wrapper (shared by p2p and sessions).
pub type CupsUpgrader =
    Cups<Sake<MlDsaPrivateKey<MlDsa65>, MlKem768, ValidatorKey>, ChaCha20Poly1305>;

/// Post-quantum stream upgrader for user-to-validator sessions.
pub type SessionUpgrader = Timeout<CupsUpgrader>;

/// Stream suite used by both sides of a session and p2p link (SAKE V1 keyed + CUPS V1).
pub type SessionSuite = SakeCupsSuite<ValidatorKey>;

/// Returns the fixed keyed suite for SAKE V1 + CUPS V1 connections.
pub const fn session_suite() -> SessionSuite {
    cups::Suite {
        handshake: sake::Suite::Keyed {
            version: Some(sake::Version::V1),
        },
        version: Some(cups::Version::V1),
    }
}

/// Builds a post-quantum [`CupsUpgrader`] authenticated by `signer` with ML-KEM-768 and
/// ChaCha20-Poly1305.
pub fn build_cups(
    signer: MlDsaPrivateKey<MlDsa65>,
    synchrony_bound: Duration,
    max_handshake_age: Duration,
) -> CupsUpgrader {
    let sake = Sake {
        name: signer.public_key(),
        signer,
        kem: MlKem768,
        synchrony_bound,
        max_handshake_age,
        version: sake::Version::V1,
    };
    Cups::new(sake, cups::Version::V1)
}

/// Builds a [`SessionUpgrader`] wrapping [`build_cups`] in `handshake_timeout`.
pub fn build_upgrader(
    signer: MlDsaPrivateKey<MlDsa65>,
    synchrony_bound: Duration,
    max_handshake_age: Duration,
    handshake_timeout: Duration,
) -> SessionUpgrader {
    Timeout::new(
        build_cups(signer, synchrony_bound, max_handshake_age),
        handshake_timeout,
    )
}
