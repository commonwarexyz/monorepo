//! ML-DSA (FIPS 204) keys for every role.
//!
//! Each participant registers one ML-DSA public key alongside its identity. The same key signs
//! ordinary messages, data-availability votes, and nullification shares under separate namespaces.
//! Certificates and aggregates list one signature per signer, so their size grows linearly with
//! the committee. The signer list also lets payment producers count votes toward a receipt.
//!
//! The default proposal policy can include a DA certificate for every chain. See
//! [`ProposalPolicy::TipAnchored`](crate::multimmit::config::ProposalPolicy::TipAnchored) for
//! when a leader can omit those signatures and how this affects placement.
//!
//! Select the parameter set with `V` in [`Scheme<P, V>`](Scheme). [`MlDsa44`], [`MlDsa65`], and
//! [`MlDsa87`] use 2420, 3309, and 4627 bytes per signature, respectively.
//!
//! [`MlDsa44`]: commonware_cryptography_ml_dsa::MlDsa44
//! [`MlDsa65`]: commonware_cryptography_ml_dsa::MlDsa65
//! [`MlDsa87`]: commonware_cryptography_ml_dsa::MlDsa87

super::individual::individual_suite!(
    "ml_dsa",
    commonware_cryptography_ml_dsa,
    impl_certificate_ml_dsa
);
