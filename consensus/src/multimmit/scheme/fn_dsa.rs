//! FN-DSA (Falcon) keys for every role.
//!
//! Each participant registers one FN-DSA key, bound to its identity, that signs for all three
//! roles, each under its own namespace. Bundles and certificates list one signature per signer
//! and grow linearly with the committee. Each signature is verified separately and takes
//! 666 bytes with [`FnDsa512`](commonware_cryptography_fn_dsa::FnDsa512). The suite needs no
//! key registration proofs, trusted dealer, or pairing-friendly curve.

super::individual::individual_suite!(
    "fn_dsa",
    commonware_cryptography_fn_dsa,
    impl_certificate_fn_dsa
);
