// no-prefer-dynamic
// compile-flags: --emit=link
#![crate_type = "proc-macro"]

extern crate proc_macro;

use proc_macro::TokenStream;

/// Allows the attribute of the derives of `zeroize`.
#[proc_macro_derive(Marked, attributes(zeroize, other))]
pub fn derive(_: TokenStream) -> TokenStream {
    TokenStream::new()
}
