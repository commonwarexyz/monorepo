#![doc = include_str!("../README.md")]
#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]
#![cfg_attr(not(any(feature = "std", test)), no_std)]

commonware_macros::stability_scope!(ALPHA {
    #[cfg(any(test, feature = "fuzz"))]
    pub mod fuzz;
});

commonware_macros::stability_scope!(BETA {
    mod crc32c;
    mod scheme;
    pub use scheme::{Crc32, Digest};
    pub use crc32c::{checksum, checksum_parts, extend};
});
