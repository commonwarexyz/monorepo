//! Define and exercise invariants.
//!
//! # Status
//!
//! Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.

#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]

commonware_macros::stability_mod!(ALPHA, pub mod minifuzz);

commonware_macros::stability_scope!(ALPHA, cfg(unix) {
    mod abort;
    pub use abort::assert_aborts;
});
