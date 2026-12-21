//! FN-DSA (Falcon) keys for every role.
//!
//! Each participant registers one FN-DSA key alongside its identity. All three roles use the
//! same key under distinct namespaces. Bundles and certificates list one independently
//! verifiable signature per signer. With [`FnDsa512`](commonware_cryptography_fn_dsa::FnDsa512)
//! each signature takes 666 bytes. Participants can generate their keys independently.

super::individual::individual_suite!(
    "fn_dsa",
    commonware_cryptography_fn_dsa,
    impl_certificate_fn_dsa
);
