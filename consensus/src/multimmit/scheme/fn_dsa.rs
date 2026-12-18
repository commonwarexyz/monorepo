//! FN-DSA (Falcon) keys for every role.
//!
//! Each participant registers one FN-DSA key, bound to its identity, that signs for all three
//! roles, each under its own namespace. FN-DSA signatures do not aggregate: aggregates and
//! certificates list one signature per signer (666 bytes each with
//! [`FnDsa512`](commonware_cryptography_fn_dsa::FnDsa512)), so they grow linearly with the
//! committee, and each signature is verified on its own. The suite needs no key registration
//! proofs, trusted dealer, or pairing-friendly curve.

super::individual::individual_suite!(
    "fn_dsa",
    commonware_cryptography_fn_dsa,
    impl_certificate_fn_dsa
);
