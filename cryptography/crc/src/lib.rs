#![doc = include_str!("../README.md")]
#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]
#![cfg_attr(not(feature = "std"), no_std)]

commonware_macros::stability_scope!(BETA {
    mod crc32c;
    pub use crc32c::{checksum, checksum_parts, extend};
});
