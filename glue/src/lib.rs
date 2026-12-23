#![doc = include_str!("../README.md")]
#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]
// Verifying Send for the actor tests traverses the QMDB and simulated network types.
#![cfg_attr(test, recursion_limit = "256")]

commonware_macros::stability_scope!(ALPHA {
    #[cfg(not(target_arch = "wasm32"))]
    pub mod checkpoint;
    #[cfg(not(target_arch = "wasm32"))]
    pub mod executor;
    mod probe;
    pub mod stateful;
    pub mod transfers;

    #[cfg(any(test, feature = "test-utils"))]
    pub mod simulate;
});
